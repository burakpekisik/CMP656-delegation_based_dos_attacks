"""A single-referral functional path check, separate from load experiments."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import ProjectConfig, load_resolver_config, load_upstream_config, target_policy
from dns_mitigation_lab.lab.loopback import capture_stats, ipv4_dns_sockets, probe_result, tool_versions
from dns_mitigation_lab.lab.smoke import (
    LabError,
    _check_network_available,
    _checked,
    _environment,
    _render,
    _run,
)
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.workloads.dnssim import adapt_inputs, verified_inputs


def prepare_probe(
    inputs: dict[str, bytes], token: str, root: str, authority: str, sink: str | None
) -> tuple[dict, dict]:
    run = f"p{token}-u000001-l"
    phase = {"run_id": run, "phase": "loaded", "benign_namespace": "b-" + run, "attack_namespace": "a-" + run}
    files, metadata = adapt_inputs(inputs, phase, root, authority, sink_ip=sink)
    records = [line for line in files["authority.zone"].splitlines() if line.startswith("attack")]
    if not records:
        raise ValueError("Pinned workload contains no probe referral")
    first = records[0]
    files["authority.zone"] = (
        "\n".join(line for line in files["authority.zone"].splitlines() if not line.startswith("attack"))
        + "\n"
        + first
        + "\n"
    )
    return files, {
        "owner": first.split()[0],
        "nameserver": first.split()[-1],
        "benign_name": files["benign.txt"].split()[0],
        "benign_a": metadata["benign"]["expected_a"],
        "source_referrals": metadata["referrals"],
        "served_referrals": 1,
    }


def udp_questions(text: str, qname: str, target: str, source: str | None = None) -> Counter:
    """Keep real retries/multiplicity; compare the same tagged packets at two observation points."""
    pattern = (
        rf"\bIP ([0-9.]+)\.(\d+) > {re.escape(target)}\.53:\s+(\d+)"
        rf"[^\n]*?\b([A-Z0-9]+)\?\s+{re.escape(qname)}(?:\s|$)"
    )
    records = re.findall(pattern, text, re.I)
    return Counter(
        (ip, int(port), int(identifier), kind.upper())
        for ip, port, identifier, kind in records
        if source is None or ip == source
    )


def valid_benign(text: str, name: str, address: str) -> bool:
    return bool(
        "status: NOERROR" in text
        and re.search(r"flags:[^;]*\bra\b", text)
        and re.search(rf"(?mi)^{re.escape(name)}\s+\d+\s+IN\s+A\s+{re.escape(address)}\s*$", text)
    )


def recursive_result(code: int, text: str, qname: str) -> dict:
    status = re.search(r"status: ([A-Z0-9]+), id: (\d+)", text)
    if (
        code == 0
        and status
        and re.search(r"flags:[^;]*\bqr\b", text)
        and re.search(rf"(?mi)^;{re.escape(qname)}\s+IN\s+A\s*$", text)
    ):
        return {"exit_code": code, "rcode": status[1], "timed_out": False}
    if code == 9 and "timed out" in text.lower():
        return {"exit_code": code, "rcode": None, "timed_out": True}
    raise ValueError("Unrecognized or mismatched recursive probe result")


def corroborate_target(sent: Counter, received: Counter) -> None:
    if not sent or sent != received:
        raise ValueError("Resolver/sink captures do not corroborate the same delegated UDP requests")


def wait_benign(query, output: Path, name: str, address: str) -> None:
    """Tolerate bounded startup/exec timeouts without accepting a missing benign answer."""
    deadline = time.monotonic() + 45
    for _ in range(30):
        accepted = False
        try:
            reply = query()
            text = reply.stdout + reply.stderr
            accepted = reply.returncode == 0 and valid_benign(reply.stdout, name, address)
        except LabError as exc:
            text = "Readiness command failed: " + str(exc)
        with output.open("a") as stream:
            stream.write(text + "\n")
        if accepted:
            return
        if time.monotonic() >= deadline:
            break
        time.sleep(0.2)
    raise LabError("Namespaced benign control did not resolve within the bounded readiness window")


def valid_authoritative(text: str, name: str, address: str) -> bool:
    return bool(
        "status: NOERROR" in text
        and re.search(r"flags:[^;]*\baa\b", text)
        and re.search(rf"(?mi)^{re.escape(name)}\s+\d+\s+IN\s+A\s+{re.escape(address)}\s*$", text)
    )


def wait_authority(query, output: Path, name: str, address: str, seconds: int = 90) -> None:
    """Wait for a large authority zone to load before any resolver can mark it unreachable."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            reply = query()
            text = reply.stdout + reply.stderr
            accepted = reply.returncode == 0 and valid_authoritative(reply.stdout, name, address)
        except LabError as exc:
            text, accepted = "Readiness command failed: " + str(exc), False
        with output.open("a") as stream:
            stream.write(text + "\n")
        if accepted:
            return
        if time.monotonic() >= deadline:
            raise LabError("Authority did not serve the namespaced benign name within its readiness window")
        time.sleep(0.5)


def verify_delegation(
    project: ProjectConfig, resolver_id: str | None = None, mode: str = "isolated-sink"
) -> Path:
    """Send one recursive probe through a one-NS referral, preserving native protections."""
    policy = target_policy(project, mode)
    pins = load_upstream_config(project)
    inputs = verified_inputs(project)
    adapter = create_adapter(load_resolver_config(project, resolver_id), "default") if resolver_id else None
    for image in {pins["image"], adapter.config.image if adapter else pins["image"]}:
        _checked(["docker", "image", "inspect", image])
    _check_network_available(project)
    token = uuid4().hex
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-delegation-") + token[:10]
    run_dir = project.paths_for("smoke").raw / run_id
    config, evidence = run_dir / "config", run_dir / "evidence"
    config.mkdir(parents=True)
    evidence.mkdir()
    # The pinned ordinary zones establish infrastructure; the probe below replaces only served files.
    addresses = _render(project, project.root / "external/dnssim", config, legacy=adapter is None)
    files, case = prepare_probe(
        inputs, token, addresses["root"], addresses["authority"], policy["sink_address"]
    )
    for filename in ("root.zone", "authority.zone"):
        (config / filename).write_text(files[filename])
    (run_dir / "client-query.txt").write_text(case["owner"] + " A\n")
    if adapter:
        adapter.render(config, addresses["root"])
    name = "cmp656-delegation-" + token[:10]
    env = _environment(project, pins, config, evidence, addresses, adapter)
    services = {
        "capture": {
            "entrypoint": [
                "tcpdump",
                "-i",
                "any",
                "--immediate-mode",
                "-U",
                "-s",
                "0",
                "-w",
                "/evidence/resolver.pcap",
                "ip and (port 53 or icmp)",
            ]
        }
    }
    if adapter:
        services["resolver"] = {"entrypoint": adapter.startup_command}
    if policy["sink_address"]:
        services["sink"] = {
            "image": pins["image"],
            "pull_policy": "never",
            "init": True,
            "dns": ["127.0.0.1"],
            "entrypoint": ["sleep", "infinity"],
            "networks": {"lab": {"ipv4_address": policy["sink_address"]}},
        }
        services["sink-capture"] = {
            "image": pins["image"],
            "pull_policy": "never",
            "init": True,
            "network_mode": "service:sink",
            "depends_on": ["sink"],
            "volumes": [f"{evidence}:/evidence"],
            "entrypoint": [
                "tcpdump",
                "-i",
                "any",
                "--immediate-mode",
                "-U",
                "-s",
                "0",
                "-w",
                "/evidence/sink.pcap",
                "ip and (port 53 or icmp)",
            ],
        }
    override = run_dir / "compose.delegation.json"
    override.write_text(json.dumps({"services": services}, indent=2) + "\n")
    compose = [
        "docker",
        "compose",
        "-f",
        str(project.root / "lab/compose.yaml"),
        "-f",
        str(override),
        "-p",
        name,
    ]
    summary = {
        "schema_version": 1,
        "kind": "single-referral-target-verification",
        "status": "running",
        "run_id": run_id,
        "started_at": datetime.now(UTC).isoformat(),
        "compose_project": name,
        "requested_resolver": resolver_id or "dnssim-bundled-bind",
        "profile": "default",
        "target_policy": policy,
        "case": case,
        "addresses": addresses,
        "upstream": pins,
        "study_ready": False,
        "observation_window": {
            "client_dns_timeout_seconds": 12,
            "post_query_seconds": 2,
            "target_attempt_protocol": "udp",
            "outstanding_work_drain": "not-verified",
        },
        "cache_state": "fresh container and unique namespace; no repeated-phase flush",
        "source_sha256": {key: hashlib.sha256(value).hexdigest() for key, value in inputs.items()},
        "input_sha256": {
            str(p.relative_to(project.root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in [
                *sorted((project.root / "src").rglob("*.py")),
                *sorted((project.root / "configs").rglob("*.toml")),
                project.root / "lab/compose.yaml",
            ]
        },
    }
    manifest = run_dir / "summary.json"
    manifest.write_text(json.dumps(summary, indent=2) + "\n")
    error = None

    def call(service, command, timeout=15):
        return _checked(compose + ["exec", "-T", service, *command], env=env, timeout=timeout)

    def decode(filename, label, expression, verbose=False):
        command = [
            "tcpdump",
            "-tt",
            "-nn",
            *(["-vv"] if verbose else []),
            "-r",
            "/evidence/" + filename,
            expression,
        ]
        text = call("client", command)
        (run_dir / (label + ".txt")).write_text(text)
        return text

    try:
        (run_dir / "compose.resolved.json").write_text(
            _checked(compose + ["config", "--format", "json"], env=env)
        )
        _checked(compose + ["up", "-d"], env=env, timeout=90)
        network = json.loads(_checked(["docker", "network", "inspect", name + "_lab"]))[0]
        (run_dir / "network.json").write_text(json.dumps(network, indent=2) + "\n")
        if network["Internal"] is not True:
            raise LabError("Delegation verification requires an internal network")
        identifiers = _checked(compose + ["ps", "-q"], env=env).split()
        containers = json.loads(_checked(["docker", "inspect", *identifiers]))
        (run_dir / "containers.json").write_text(json.dumps(containers, indent=2) + "\n")
        by_service = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in containers}
        for capture, server in (
            ("capture", "resolver"),
            *(([("sink-capture", "sink")]) if policy["sink_address"] else []),
        ):
            if by_service[capture]["HostConfig"]["NetworkMode"] != "container:" + by_service[server]["Id"]:
                raise LabError("Capture namespace does not match its observation point")
        for capture in ("capture", *(["sink-capture"] if policy["sink_address"] else [])):
            for _ in range(30):
                logs = _run(compose + ["logs", "--no-color", capture], env=env)
                if "listening on any" in logs.stdout + logs.stderr:
                    break
                time.sleep(0.1)
            else:
                raise LabError("Capture did not become ready")
        for server, zone, filename in (
            ("root", ".", "root.zone"),
            ("authority", "home.lan", "authority.zone"),
        ):
            (run_dir / (server + "-zone-check.txt")).write_text(
                call(server, ["nsd-checkzone", zone, "/lab/" + filename])
            )
        # Require a genuine benign answer before issuing the intentionally unresolvable probe.
        wait_benign(
            lambda: _run(
                compose
                + [
                    "exec",
                    "-T",
                    "client",
                    "dig",
                    "@" + addresses["resolver"],
                    case["benign_name"],
                    "A",
                    "+time=1",
                    "+tries=1",
                ],
                env=env,
                timeout=5,
            ),
            run_dir / "benign-attempts.txt",
            case["benign_name"],
            case["benign_a"],
        )
        summary["resolver"] = (
            adapter.snapshot(lambda command: call("resolver", command), run_dir)
            if adapter
            else {"version": call("resolver", ["named", "-v"]).strip()}
        )
        image = adapter.config.image if adapter else pins["image"]
        (run_dir / "resolver-image.json").write_text(_checked(["docker", "image", "inspect", image]))
        (run_dir / "tools-version.txt").write_text(tool_versions(by_service["client"]["Id"]))
        if adapter and adapter.config.family == "unbound":
            summary["do-not-query-localhost"] = call(
                "resolver",
                ["unbound-control", "-c", "/lab/unbound.conf", "get_option", "do-not-query-localhost"],
            ).strip()
        if policy["sink_address"]:
            sink = by_service["sink"]
            if sink["NetworkSettings"]["Networks"][name + "_lab"]["IPAddress"] != policy["sink_address"]:
                raise LabError("Controlled target address does not match the declared lab role")
            summary["sink_sockets"] = {}
            for protocol in ("udp", "tcp"):
                table = call("sink", ["cat", "/proc/net/" + protocol])
                (run_dir / ("sink-" + protocol + ".txt")).write_text(table)
                summary["sink_sockets"][protocol] = ipv4_dns_sockets(table, protocol)
                if summary["sink_sockets"][protocol]:
                    raise LabError("The controlled target has an IPv4 DNS listener")
            summary["sink_kernel_icmp"] = {}
            for setting in ("icmp_ratelimit", "icmp_ratemask", "icmp_msgs_per_sec", "icmp_msgs_burst"):
                summary["sink_kernel_icmp"][setting] = call(
                    "sink", ["cat", "/proc/sys/net/ipv4/" + setting]
                ).strip()
            summary["sink_controls"] = []
            for protocol in ("udp", "tcp"):
                qname = f"sink-{protocol}-{token[:10]}.home.lan."
                reply = _run(
                    compose
                    + [
                        "exec",
                        "-T",
                        "client",
                        "dig",
                        "@" + policy["sink_address"],
                        qname,
                        "A",
                        "+norecurse",
                        "+time=1",
                        "+tries=1",
                        "+tcp" if protocol == "tcp" else "+notcp",
                        "+ignore",
                    ],
                    env=env,
                    timeout=5,
                )
                (run_dir / ("sink-control-" + protocol + ".txt")).write_text(reply.stdout + reply.stderr)
                result = probe_result(reply.returncode, reply.stdout + reply.stderr, qname)
                if result["outcome"] not in ("timeout", "connection-refused"):
                    raise LabError("Controlled closed-port probe received a DNS reply")
                summary["sink_controls"].append({"protocol": protocol, "qname": qname, **result})
        command = ["dig", "@" + addresses["resolver"], case["owner"], "A", "+time=12", "+tries=1"]
        reply = _run(compose + ["exec", "-T", "client", *command], env=env, timeout=16)
        (run_dir / "delegation-query.txt").write_text(reply.stdout + reply.stderr)
        summary["client_result"] = {
            "command": command,
            **recursive_result(reply.returncode, reply.stdout, case["owner"]),
        }
        time.sleep(2)
        captures = ["capture", *(["sink-capture"] if policy["sink_address"] else [])]
        _checked(compose + ["stop", "--timeout", "5", *captures], env=env)
        summary["captures"] = {}
        for capture in captures:
            logs = _run(compose + ["logs", "--no-color", "--no-log-prefix", capture], env=env)
            (run_dir / (capture + ".log")).write_text(logs.stdout + logs.stderr)
            summary["captures"][capture] = capture_stats(logs.stdout + logs.stderr)
            filename = "resolver.pcap" if capture == "capture" else "sink.pcap"
            packets = decode(filename, capture + "-packets", "ip")
            if len(packets.splitlines()) != summary["captures"][capture]["captured"]:
                raise LabError("Decoded packet cardinality differs from the capture shutdown counter")
        root_wire = decode(
            "resolver.pcap", "root-wire", f"udp and host {addresses['root']} and port 53", True
        )
        authority_wire = decode(
            "resolver.pcap", "authority-wire", f"udp and host {addresses['authority']} and port 53", True
        )
        summary["referral_observed"] = bool(re.search(re.escape(case["nameserver"]), authority_wire, re.I))
        summary["nameserver_lookup_observed"] = bool(
            re.search(re.escape(case["nameserver"]), root_wire, re.I)
        )
        summary["root_target_address_observed"] = "A " + policy["effective_address"] in root_wire
        if not summary["referral_observed"]:
            raise LabError("Capture does not establish the referral and nameserver-address resolution path")
        if policy["sink_address"] and (
            not summary["root_target_address_observed"] or not summary["nameserver_lookup_observed"]
        ):
            raise LabError("Root capture does not show the declared target address")
        target_wire = decode(
            "resolver.pcap",
            "resolver-target",
            f"udp and dst host {policy['effective_address']} and dst port 53",
        )
        questions = udp_questions(target_wire, case["owner"], policy["effective_address"])
        summary["target_attempts"] = sum(questions.values())
        summary["target_question_types"] = sorted({row[-1] for row in questions})
        if policy["sink_address"]:
            sink_wire = decode(
                "sink.pcap",
                "sink-received",
                f"udp and src host {addresses['resolver']} and dst host {policy['sink_address']} "
                "and dst port 53",
            )
            received = udp_questions(sink_wire, case["owner"], policy["sink_address"], addresses["resolver"])
            corroborate_target(questions, received)
            for point, filename in (("resolver", "resolver.pcap"), ("sink", "sink.pcap")):
                unreachable = decode(
                    filename,
                    point + "-unreachable",
                    f"icmp and src host {policy['sink_address']} and dst host {addresses['resolver']} "
                    "and icmp[0] = 3 and icmp[1] = 3",
                )
                if not unreachable.strip():
                    raise LabError("No port-unreachable evidence for the actual delegated query")
            controls_udp = decode(
                "sink.pcap",
                "sink-control-icmp",
                f"icmp and src host {policy['sink_address']} and dst host {addresses['client']} "
                "and icmp[0] = 3 and icmp[1] = 3",
            )
            controls_tcp = decode(
                "sink.pcap",
                "sink-control-reset",
                f"tcp and src host {policy['sink_address']} and dst host {addresses['client']} "
                "and src port 53 and tcp[13] & 4 != 0",
            )
            if not controls_udp.strip() or not controls_tcp.strip():
                raise LabError("Closed UDP/TCP target controls lack wire corroboration")
            summary["sink_path_verified"] = True
        else:
            summary["sink_path_verified"] = None
        summary["pcap_sha256"] = {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in evidence.glob("*.pcap")
        }
        summary["status"] = "completed"
    except (LabError, ValueError, OSError, KeyError, KeyboardInterrupt) as exc:
        error = exc
        summary.update(status="failed", error=str(exc) or "Interrupted")
    finally:
        try:
            logs = _run(compose + ["logs", "--no-color"], env=env)
            (run_dir / "containers.log").write_text(logs.stdout + logs.stderr)
        except (LabError, OSError) as exc:
            error = error or exc
            summary.update(status="failed", logs_error=str(exc))
        try:
            result = _run(compose + ["down", "--volumes", "--remove-orphans", "--timeout", "5"], env=env)
            (run_dir / "cleanup.log").write_text(result.stdout + result.stderr)
            if result.returncode:
                raise LabError("Delegation probe cleanup failed")
            summary["cleanup"] = "completed"
        except (LabError, OSError) as exc:
            error = error or exc
            summary.update(status="failed", cleanup="failed", cleanup_error=str(exc))
        summary["finished_at"] = datetime.now(UTC).isoformat()
        manifest.write_text(json.dumps(summary, indent=2) + "\n")
    if error:
        raise LabError(f"{error}; evidence preserved at {run_dir}") from error
    return run_dir
