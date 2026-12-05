"""Bounded no-RD listener diagnostics in an isolated resolver network namespace."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import ProjectConfig, load_resolver_config, load_upstream_config
from dns_mitigation_lab.lab.smoke import LabError, _checked, _render, _run, _source
from dns_mitigation_lab.resolvers.factory import create_adapter


def ipv4_dns_sockets(text: str, protocol: str) -> list[dict]:
    """Decode the pinned linux/amd64 proc table, keeping TCP listeners only."""
    lines = text.splitlines()
    if (
        protocol not in ("udp", "tcp")
        or not lines
        or not all(field in lines[0].split() for field in ("local_address", "rem_address", "st"))
    ):
        raise ValueError("Missing or unsupported IPv4 socket table")
    result = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 4 or not re.fullmatch(r"[0-9A-F]{8}:[0-9A-F]{4}", fields[1]):
            raise ValueError("Malformed IPv4 socket row")
        address, port = fields[1].split(":")
        if not re.fullmatch(r"[0-9A-F]{2}", fields[3]):
            raise ValueError("Malformed IPv4 socket state")
        if int(port, 16) == 53 and (protocol == "udp" or fields[3] == "0A"):
            result.append(
                {
                    "address": ".".join(str(x) for x in bytes.fromhex(address)[::-1]),
                    "port": 53,
                    "state": fields[3],
                }
            )
    return result


def probe_result(code: int, output: str, qname: str) -> dict:
    """Client acceptance and an unexpected-source reply are distinct outcomes."""
    status = re.search(r"status: ([A-Z0-9]+), id: (\d+)", output)
    if code == 0:
        if (
            not status
            or not re.search(r"flags:[^;]*\bqr\b", output)
            or re.search(r"flags:[^;]*\brd\b", output)
            or not re.search(rf"(?m)^;{re.escape(qname)}\s+IN\s+A\s*$", output)
        ):
            raise ValueError("Successful dig lacks a matching no-RD DNS response")
        return {"outcome": "dns-response", "rcode": status[1], "dns_id": int(status[2])}
    unexpected = re.search(r"reply from unexpected source: ([0-9.]+)#53", output)
    if unexpected and code == 9:
        return {"outcome": "unexpected-source", "rcode": None, "reply_from": unexpected[1]}
    if code == 9 and "connection refused" in output.lower():
        return {"outcome": "connection-refused", "rcode": None}
    if code == 9 and "timed out" in output.lower():
        return {"outcome": "timeout", "rcode": None}
    raise ValueError("Unrecognized dig failure; cannot infer listener behavior")


def capture_stats(log: str, *, allow_empty: bool = False) -> dict:
    observed = {}
    for name, pattern in (
        ("captured", r"(?m)^(\d+) packets? captured$"),
        ("received_by_filter", r"(?m)^(\d+) packets? received by filter$"),
        ("kernel_drops", r"(?m)^(\d+) packets? dropped by kernel$"),
    ):
        values = re.findall(pattern, log)
        if len(values) != 1:
            raise ValueError("Incomplete or ambiguous tcpdump shutdown counters")
        observed[name] = int(values[0])
    if observed["kernel_drops"] or (not observed["captured"] and not allow_empty):
        raise ValueError("Dropped or empty diagnostic capture")
    interface = re.findall(r"(?m)^(\d+) packets? dropped by interface$", log)
    if len(interface) > 1 or (interface and int(interface[0])):
        raise ValueError("Dropped or ambiguous interface capture")
    observed["interface_drops"] = int(interface[0]) if interface else None
    return observed


def capture_command(image: str, name: str, resolver: str, run_dir: Path, label: str) -> list[str]:
    return [
        "docker",
        "run",
        "-d",
        "--pull=never",
        "--network",
        "container:" + resolver,
        "--name",
        name,
        "--label",
        label,
        "--mount",
        f"type=bind,src={run_dir},dst=/evidence",
        "--entrypoint",
        "tcpdump",
        image,
        "-i",
        "any",
        "--immediate-mode",
        "-U",
        "-s",
        "0",
        "-w",
        "/evidence/dns.pcap",
        "ip and (port 53 or icmp)",
    ]


def tool_versions(diagnostic: str) -> str:
    """Version commands in the original image can write to stderr even on success."""
    outputs = []
    for command in (["dig", "-v"], ["tcpdump", "--version"], ["uname", "-a"]):
        result = _run(["docker", "exec", diagnostic, *command], timeout=10)
        output = result.stdout + result.stderr
        if result.returncode or not output.strip():
            raise LabError(f"Missing diagnostic version evidence for {command[0]}")
        outputs.append(output.rstrip() + "\n")
    return "".join(outputs)


def packet_evidence(execute, run_dir: Path, probe: dict) -> dict:
    """Use the pinned tcpdump decoder/BPF; this is not a general measurement parser."""
    target, protocol = probe["target"], probe["protocol"]
    stem = target + "-" + protocol

    def decode(kind: str, expression: str) -> str:
        output = execute(["tcpdump", "-tt", "-nn", "-r", "/evidence/dns.pcap", expression])
        (run_dir / f"{stem}-{kind}.txt").write_text(output)
        return output

    if protocol == "udp":
        queries = decode("queries", f"udp and dst host {target} and dst port 53")
        matching = [
            line
            for line in queries.splitlines()
            if re.search(rf"\bA\?\s+{re.escape(probe['qname'])}(?:\s|$)", line)
        ]
        if len(matching) != 1:
            raise ValueError("Capture must contain exactly one copy of the unique UDP probe")
        identifier = re.search(r"\.53:\s+(\d+)", matching[0])
        if not identifier:
            raise ValueError("Cannot correlate diagnostic UDP response")
        if probe["outcome"] == "dns-response" and probe["dns_id"] != int(identifier[1]):
            raise ValueError("Accepted DNS identifier does not match the captured unique query")
        replies = decode("replies", f"udp and src port 53 and udp[8:2] = {identifier[1]}")
        icmp = decode("icmp", f"icmp and src host {target} and icmp[0] = 3 and icmp[1] = 3")
        outcome = probe["outcome"]
        if outcome in ("dns-response", "unexpected-source"):
            source = target if outcome == "dns-response" else probe["reply_from"]
            if len(replies.splitlines()) != 1 or f"{source}.53 > " not in replies:
                raise ValueError("Wire reply does not corroborate the client's observed source")
        elif replies.strip():
            raise ValueError("A wire reply prevents classifying this probe as unanswered")
        return {
            "unique_query_copies": 1,
            "reply_packets": len(replies.splitlines()),
            "port_unreachable_packets": len(icmp.splitlines()),
        }
    syn = decode("syn", f"tcp and dst host {target} and dst port 53 and tcp[13] & 0x12 = 2")
    if not syn.strip():
        raise ValueError("Capture does not contain the diagnostic TCP connection attempt")
    synack = decode("synack", f"tcp and src host {target} and src port 53 and tcp[13] & 0x12 = 0x12")
    reset = decode("reset", f"tcp and src host {target} and src port 53 and tcp[13] & 4 != 0")
    if probe["outcome"] == "dns-response" and not synack.strip():
        raise ValueError("Accepted TCP response has no captured handshake")
    return {
        "syn_packets": len(syn.splitlines()),
        "synack_packets": len(synack.splitlines()),
        "reset_packets": len(reset.splitlines()),
    }


def cleanup(names: list[str], run_dir: Path, label: str) -> list[str]:
    """Attempt every removal even if a log read raises or times out."""
    errors = []
    for name in names:
        try:
            logs = _run(["docker", "logs", name], timeout=10)
            (run_dir / (name.rsplit("-", 1)[-1] + ".log")).write_text(logs.stdout + logs.stderr)
        except (LabError, OSError) as exc:
            errors.append(str(exc))
    for name in names:
        try:
            removed = _run(["docker", "rm", "-f", name], timeout=15)
            if removed.returncode and "no such container" not in removed.stderr.lower():
                errors.append(removed.stderr or removed.stdout)
        except LabError as exc:
            errors.append(str(exc))
    try:
        if _checked(["docker", "ps", "-aq", "--filter", "label=" + label]).strip():
            errors.append("Audit containers remain after cleanup")
    except LabError as exc:
        errors.append(str(exc))
    return errors


def audit_loopback(project: ProjectConfig, resolver_id: str | None = None) -> Path:
    """Observe port-53 sockets and four no-RD probes; no authorities or attack streams run."""
    pins = load_upstream_config(project)
    source = _source(project, pins)
    adapter = create_adapter(load_resolver_config(project, resolver_id), "default") if resolver_id else None
    image = adapter.config.image if adapter else pins["image"]
    for selected in {image, pins["image"]}:
        _checked(["docker", "image", "inspect", selected])
    token = uuid4().hex[:10]
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-loopback-") + token
    run_dir = project.paths_for("smoke").raw / run_id
    config = run_dir / "config"
    config.mkdir(parents=True)
    _render(project, source, config, legacy=adapter is None)
    if adapter:
        adapter.render(config, str(project.lab.subnet[2]))
    resolver, diagnostic, capture = [
        f"cmp656-loopback-{token}-{role}" for role in ("resolver", "diagnostic", "capture")
    ]
    label = "org.cmp656.loopback-audit=" + token
    names = [capture, diagnostic, resolver]
    summary = {
        "schema_version": 1,
        "kind": "no-rd-loopback-audit",
        "status": "running",
        "run_id": run_id,
        "started_at": datetime.now(UTC).isoformat(),
        "upstream": pins,
        "requested_resolver": resolver_id or "dnssim-bundled-bind",
        "profile": "default",
        "containers": names,
        "label": label,
        "capture_interface": "any",
        "probes": [],
        "input_sha256": {
            str(path.relative_to(project.root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in [
                *sorted((project.root / "src").rglob("*.py")),
                *sorted((project.root / "configs").rglob("*.toml")),
            ]
        },
    }
    error = None
    try:
        start = adapter.startup_command if adapter else ("named", "-g", "-n", "1", "-c", "/lab/named.conf")
        gid = (config / "control.key").stat().st_gid if (config / "control.key").exists() else os.getgid()
        _checked(
            [
                "docker",
                "run",
                "-d",
                "--pull=never",
                "--network",
                "none",
                "--dns",
                "127.0.0.1",
                "--name",
                resolver,
                "--label",
                label,
                "--group-add",
                str(gid),
                "--mount",
                f"type=bind,src={config},dst=/lab,readonly",
                "--entrypoint",
                start[0],
                image,
                *start[1:],
            ]
        )
        _checked(
            [
                "docker",
                "run",
                "-d",
                "--pull=never",
                "--network",
                "container:" + resolver,
                "--name",
                diagnostic,
                "--label",
                label,
                "--mount",
                f"type=bind,src={run_dir},dst=/evidence,readonly",
                "--entrypoint",
                "sleep",
                pins["image"],
                "infinity",
            ]
        )
        observed = json.loads(_checked(["docker", "inspect", resolver]))[0]
        diag = json.loads(_checked(["docker", "inspect", diagnostic]))[0]
        if (
            observed["HostConfig"]["NetworkMode"] != "none"
            or diag["HostConfig"]["NetworkMode"] != "container:" + observed["Id"]
        ):
            raise LabError("Audit network isolation or diagnostic namespace differs from the requested setup")
        summary["isolation"] = {"resolver_network": "none", "shared_diagnostic_namespace": True}
        (run_dir / "resolver-container.json").write_text(json.dumps(observed, indent=2) + "\n")
        (run_dir / "diagnostic-container.json").write_text(json.dumps(diag, indent=2) + "\n")
        metadata = json.loads(_checked(["docker", "image", "inspect", image]))[0]
        (run_dir / "resolver-image.json").write_text(json.dumps(metadata, indent=2) + "\n")

        def execute(command):
            return _checked(["docker", "exec", resolver, *command], timeout=10)

        def client(command):
            return _checked(["docker", "exec", diagnostic, *command], timeout=10)

        for _ in range(30):
            ready = _run(
                [
                    "docker",
                    "exec",
                    diagnostic,
                    "dig",
                    "@127.0.0.1",
                    "ready.home.lan.",
                    "A",
                    "+norecurse",
                    "+time=1",
                    "+tries=1",
                ],
                timeout=5,
            )
            if ready.returncode == 0 and "status:" in ready.stdout:
                break
            time.sleep(0.1)
        else:
            raise LabError("Resolver loopback control did not become ready")
        summary["resolver"] = (
            adapter.snapshot(execute, run_dir) if adapter else {"version": execute(["named", "-v"]).strip()}
        )
        summary["outgoing_policy"] = {
            "status": "not-fully-inspected",
            "actual_upstream_attempts": "not-tested",
        }
        if adapter and adapter.config.family == "unbound":
            configured = execute(["unbound-checkconf", "-o", "do-not-query-localhost", "/lab/unbound.conf"])
            running = execute(
                ["unbound-control", "-c", "/lab/unbound.conf", "get_option", "do-not-query-localhost"]
            )
            (run_dir / "outgoing-policy.txt").write_text(
                "configured:\n" + configured + "running:\n" + running
            )
            current = re.fullmatch(r"(?:do-not-query-localhost:\s*)?(yes|no)\s*", running)
            if not current or configured.strip() != current[1]:
                raise LabError("Unbound configured/running localhost query policy does not agree")
            summary["outgoing_policy"]["do-not-query-localhost"] = current[1] == "yes"
        elif adapter and adapter.config.family == "powerdns":
            policy = execute(
                ["rec_control", "--config-dir=/lab/powerdns", "get-parameter", "outgoing.dont_query"]
            )
            (run_dir / "outgoing-policy.txt").write_text(policy)
            summary["outgoing_policy"]["native_parameter_evidence"] = "outgoing-policy.txt"
        (run_dir / "tools-version.txt").write_text(tool_versions(diagnostic))
        summary["ipv4_port53"] = {}
        for table in ("udp", "tcp", "udp6", "tcp6"):
            text = client(["cat", "/proc/net/" + table])
            (run_dir / (table + ".txt")).write_text(text)
            if table in ("udp", "tcp"):
                summary["ipv4_port53"][table] = ipv4_dns_sockets(text, table)
        _checked(capture_command(pins["image"], capture, resolver, run_dir, label))
        capture_info = json.loads(_checked(["docker", "inspect", capture]))[0]
        if capture_info["HostConfig"]["NetworkMode"] != "container:" + observed["Id"]:
            raise LabError("Capture does not share the resolver network namespace")
        (run_dir / "capture-container.json").write_text(json.dumps(capture_info, indent=2) + "\n")
        for _ in range(30):
            logs = _run(["docker", "logs", capture])
            if "listening on any" in logs.stdout + logs.stderr:
                break
            time.sleep(0.1)
        else:
            raise LabError("Diagnostic capture did not become ready")
        for target in ("127.0.0.1", "127.0.0.89"):
            for protocol in ("udp", "tcp"):
                qname = f"{protocol}-{target.rsplit('.', 1)[-1]}-{token}.home.lan."
                command = [
                    "dig",
                    "@" + target,
                    qname,
                    "A",
                    "+norecurse",
                    "+time=1",
                    "+tries=1",
                    "+tcp" if protocol == "tcp" else "+notcp",
                    "+ignore",
                ]
                response = _run(["docker", "exec", diagnostic, *command], timeout=5)
                output = response.stdout + response.stderr
                (run_dir / f"{target}-{protocol}.txt").write_text(output)
                summary["probes"].append(
                    {
                        "target": target,
                        "protocol": protocol,
                        "qname": qname,
                        "command": command,
                        "exit_code": response.returncode,
                        **probe_result(response.returncode, output, qname),
                    }
                )
        time.sleep(0.2)
        _checked(["docker", "stop", "--signal", "SIGINT", "--timeout", "5", capture])
        logs = _run(["docker", "logs", capture])
        summary["capture"] = capture_stats(logs.stdout + logs.stderr)
        packets = client(["tcpdump", "-tt", "-nn", "-r", "/evidence/dns.pcap"])
        (run_dir / "packets.txt").write_text(packets)
        if len(packets.splitlines()) != summary["capture"]["captured"]:
            raise LabError("Decoded capture records do not match tcpdump's captured counter")
        for probe in summary["probes"]:
            probe["wire_evidence"] = packet_evidence(client, run_dir, probe)
            if probe["target"] == "127.0.0.1" and probe["outcome"] != "dns-response":
                raise LabError("Positive loopback control did not return a valid DNS response")
        summary["pcap_sha256"] = hashlib.sha256((run_dir / "dns.pcap").read_bytes()).hexdigest()
        summary["status"] = "completed"
    except (LabError, ValueError, OSError, KeyError) as exc:
        error = str(exc)
        summary.update(status="failed", error=error)
    finally:
        problems = cleanup(names, run_dir, label)
        summary["cleanup"] = "failed" if problems else "completed"
        if problems:
            error = error or "; ".join(problems)
            summary.update(status="failed", cleanup_errors=problems)
        summary["finished_at"] = datetime.now(UTC).isoformat()
        (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    if error:
        raise LabError(f"Loopback audit failed: {error}. Evidence: {run_dir}")
    return run_dir
