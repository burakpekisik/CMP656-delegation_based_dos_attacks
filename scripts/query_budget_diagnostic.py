"""Low-rate native binding probes, separate from registered attack-cost measurements (ADR 0045)."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from dns_mitigation_lab.config import load_config, load_resolver_config, load_upstream_config
from dns_mitigation_lab.experiments.campaign import lab_lock_path
from dns_mitigation_lab.lab.loopback import capture_stats
from dns_mitigation_lab.lab.query import CLIENT
from dns_mitigation_lab.lab.smoke import _check_network_available, _checked, _environment, _render, _run
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import read_pcap
from dns_mitigation_lab.resolvers.factory import create_adapter

DEPTHS = (0, 4, 8)
SERIES = {
    "powerdns": {"outgoing.max_qperq": (5, 25, None, 200)},
    "unbound": {"max-sent-count": (1, 4, 16, None, 128), "max-global-quota": (4, 16, None, 800)},
}


def save(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def chain_zones(config: Path, token: str, addresses: dict) -> list[dict]:
    """Alternate child zones between NSD instances so a CNAME cannot be answered in one zone."""
    probes = []
    parent = (config / "authority.zone").read_text().rstrip() + "\n"
    for step in range(9):
        server = "root" if step % 2 == 0 else "authority"
        zone = f"s{step}.{token}.home.lan."
        ns = f"ns{step}.{token}.home.lan."
        parent += f"{zone} 60 IN NS {ns}\n{ns} 60 IN A {addresses[server]}\n"
        records = [
            f"$ORIGIN {zone}",
            f"@ 60 IN SOA {ns} hostmaster.home.lan. 1 60 60 60 60",
            f"@ 60 IN NS {ns}",
        ]
        for repetition in range(1, 6):
            for depth in DEPTHS:
                owner = f"r{repetition}d{depth}"
                if step < depth:
                    records.append(f"{owner} 60 IN CNAME {owner}.s{step + 1}.{token}.home.lan.")
                else:
                    records.append(f"{owner} 60 IN A 127.0.0.212")
                if step == 0:
                    probes.append({"repetition": repetition, "links": depth, "qname": owner + "." + zone})
        filename = f"chain-{step}.zone"
        (config / filename).write_text("\n".join(records) + "\n")
        with (config / f"{server}.conf").open("a") as stream:
            stream.write(f'zone:\n  name: "{zone}"\n  zonefile: "/lab/{filename}"\n')
    (config / "authority.zone").write_text(parent)
    return probes


def expected_answer(reply, qname: str, links: int) -> bool:
    """Follow the actual CNAME owner/target chain rather than accepting any A212 in the packet."""
    if reply.rcode() != dns.rcode.NOERROR or not reply.flags & dns.flags.RA:
        return False
    owner = dns.name.from_text(qname)
    for _ in range(links):
        matches = [r for r in reply.answer if r.name == owner and r.rdtype == dns.rdatatype.CNAME]
        if len(matches) != 1 or len(matches[0]) != 1:
            return False
        owner = matches[0][0].target
    return any(
        r.name == owner and r.rdtype == dns.rdatatype.A and any(a.address == "127.0.0.212" for a in r)
        for r in reply.answer
    )


def captured_probes(directory: Path, summary: dict) -> list[dict]:
    """Corroborate native UDP request/reply tuples and retain per-probe upstream counts."""
    packets = list(read_pcap(directory / "evidence/resolver.pcap"))
    if len(packets) != summary["capture"]["captured"]:
        raise ValueError("PCAP/shutdown cardinality mismatch")
    messages = []
    for packet in packets:
        ip = ipv4(packet)
        if ip.fragmented:
            raise ValueError("Fragmented diagnostic DNS is not supported")
        if ip.protocol != 17:
            continue
        sport, dport, wire = udp(ip)
        if 53 not in (sport, dport):
            continue
        message = dns.message.from_wire(wire)
        messages.append((packet.timestamp_ns, ip.source, ip.destination, sport, dport, message))
    result = []
    addresses = summary["addresses"]
    for index, probe in enumerate(summary["probes"]):
        native = json.loads((directory / f"native-query-{index}.json").read_text())
        clock_error = abs(
            (native["end_wall"] - native["start_wall"])
            - (native["end_monotonic"] - native["start_monotonic"])
        )
        if clock_error > 0.005:
            raise ValueError("Native probe clock disagreement")
        query = dns.message.from_wire(bytes.fromhex(native["query"]))
        incoming = [
            m
            for m in messages
            if m[1:5] == (addresses["client"], addresses["resolver"], native["local"][1], 53)
            and m[5].id == query.id
            and m[5].question == query.question
            and not m[5].flags & dns.flags.QR
        ]
        replies = [
            m
            for m in messages
            if m[1:5] == (addresses["resolver"], addresses["client"], 53, native["local"][1])
            and query.is_response(m[5])
        ]
        if len(incoming) != 1 or len(replies) != (1 if native["status"] == "completed" else 0):
            raise ValueError("Ambiguous or missing diagnostic client packet association")
        lower, upper = native["start_wall"] * 1e9, native["end_wall"] * 1e9
        outgoing = [
            m
            for m in messages
            if lower <= m[0] <= upper
            and m[1] == addresses["resolver"]
            and m[2] in (addresses["root"], addresses["authority"])
            and m[4] == 53
            and not m[5].flags & dns.flags.QR
        ]
        result.append(
            {
                **probe,
                "upstream_udp_queries_during_probe": len(outgoing),
                "native_clock_error_seconds": clock_error,
                "client_packets_matched": True,
            }
        )
    return result


def execute_setting(project, resolver: str, knob: str, value: int | None, output: Path) -> None:
    pins = load_upstream_config(project)
    native = load_resolver_config(project, resolver)
    profiles = {**native.profiles, "diagnostic": {} if value is None else {knob: value}}
    adapter = create_adapter(replace(native, profiles=profiles), "diagnostic")
    token = uuid4().hex[:10]
    name = "cmp656-budget-" + token
    directory = output / f"{resolver}-{knob.replace('.', '-')}-{value or 'default'}-{token}"
    config, evidence = directory / "config", directory / "evidence"
    config.mkdir(parents=True)
    evidence.mkdir()
    _check_network_available(project)
    addresses = _render(project, project.root / "external/dnssim", config, legacy=False)
    probes = chain_zones(config, token, addresses)
    adapter.render(config, addresses["root"])
    # A diagnostic log level only: no timing/resource overhead claim is made for these probes.
    if resolver == "unbound":
        path = config / "unbound.conf"
        path.write_text(path.read_text().replace("server:\n", "server:\n  verbosity: 3\n", 1))
    else:
        path = config / "powerdns/recursor.yml"
        settings = json.loads(path.read_text())
        settings["logging"]["loglevel"] = 6
        settings["logging"]["common_errors"] = True
        save(path, settings)
    env = _environment(project, pins, config, evidence, addresses, adapter)
    override = directory / "compose.diagnostic.json"
    save(
        override,
        {
            "services": {
                "resolver": {"entrypoint": adapter.startup_command},
                "capture": {
                    "entrypoint": [
                        "tcpdump",
                        "-i",
                        "any",
                        "--immediate-mode",
                        "-U",
                        "-s",
                        "0",
                        "-B",
                        "8192",
                        "-w",
                        "/evidence/resolver.pcap",
                        "ip",
                    ]
                },
            }
        },
    )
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
    commands = []

    def command(args, timeout=30):
        result = _run(args, env=env, timeout=timeout)
        commands.append(
            {
                "argv": list(args),
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        )
        if result.returncode:
            raise RuntimeError(result.stderr + result.stdout)
        return result.stdout

    def call(args):
        return command(compose + ["exec", "-T", "resolver", *args])

    summary = {
        "kind": "query-budget-binding-diagnostic",
        "status": "running",
        "resolver": resolver,
        "knob": knob,
        "requested": value,
        "probes": [],
        "compose_project": name,
        "limits": [
            "no concurrent attack",
            "not registered study pairs",
            "no CPU/capacity claim",
            "native container UDP client, no role affinity claim",
            "no complete drain claim",
        ],
        "started_at": datetime.now(UTC).isoformat(),
        "addresses": addresses,
    }
    save(directory / "summary.json", summary)
    try:
        save(
            directory / "images.json",
            json.loads(_checked(["docker", "image", "inspect", pins["image"], native.image])),
        )
        (directory / "compose.resolved.json").write_text(command(compose + ["config", "--format", "json"]))
        command(compose + ["up", "-d", "root", "authority", "resolver", "client"], timeout=90)
        network = json.loads(command(["docker", "network", "inspect", name + "_lab"]))[0]
        save(directory / "network.json", network)
        if network["Internal"] is not True:
            raise RuntimeError("Network is not internal")
        for _ in range(50):
            try:
                if adapter.ready(call(adapter.control_command("status"))):
                    break
            except RuntimeError:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("Native readiness failed")
        summary["native"] = adapter.snapshot(call, directory)
        for step in range(9):
            command(
                compose
                + [
                    "exec",
                    "-T",
                    "client",
                    "nsd-checkzone",
                    f"s{step}.{token}.home.lan",
                    f"/lab/chain-{step}.zone",
                ]
            )
        direct = command(
            compose
            + [
                "exec",
                "-T",
                "client",
                "dig",
                "@" + addresses["root"],
                probes[0]["qname"],
                "A",
                "+time=2",
                "+tries=1",
            ]
        )
        if "status: NOERROR" not in direct or "127.0.0.212" not in direct:
            raise RuntimeError("Direct child-zone control failed")
        command(compose + ["up", "-d", "capture"], timeout=60)
        for _ in range(30):
            if "listening on any" in command(compose + ["logs", "--no-color", "capture"]):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Capture readiness failed")
        for case in probes:
            cache = adapter.reset_cache(call)
            index = len(summary["probes"])
            (directory / f"reset-{index}.txt").write_text(cache)
            query = dns.message.make_query(case["qname"], "A")
            (directory / f"query-{index}.wire").write_bytes(query.to_wire())
            row = {**case, "send_ns": time.time_ns(), "id": query.id}
            native_probe = json.loads(
                command(
                    compose
                    + [
                        "exec",
                        "-T",
                        "client",
                        "python3",
                        "-c",
                        CLIENT.replace("settimeout(3)", "settimeout(2)"),
                        addresses["resolver"],
                        addresses["client"],
                        query.to_wire().hex(),
                    ]
                )
            )
            save(directory / f"native-query-{index}.json", native_probe)
            if native_probe["status"] == "completed":
                response = dns.message.from_wire(bytes.fromhex(native_probe["response"]))
                if native_probe["peer"] != [addresses["resolver"], 53] or not query.is_response(response):
                    raise ValueError("Unexpected native DNS peer/question/ID")
                (directory / f"reply-{index}.wire").write_bytes(response.to_wire())
                row.update(
                    rcode=dns.rcode.to_text(response.rcode()),
                    expected=expected_answer(response, case["qname"], case["links"]),
                    response=response.to_text(),
                )
            else:
                if native_probe.get("error") != "timed out":
                    raise ValueError("Native UDP failure: " + str(native_probe))
                row.update(rcode=None, expected=False, timed_out=True)
            row.update(
                end_ns=time.time_ns(),
                elapsed_seconds=(native_probe["end_monotonic"] - native_probe["start_monotonic"]),
            )
            summary["probes"].append(row)
            save(directory / "summary.json", summary)
            time.sleep(0.1)
        summary["status"] = "completed-diagnostic"
    except Exception as exc:
        summary.update(status="failed", error=str(exc))
        raise
    finally:
        try:
            command(compose + ["stop", "-t", "10", "capture"])
            logs = command(compose + ["logs", "--no-color"])
            (directory / "containers.log").write_text(logs)
            capture_log = command(compose + ["logs", "--no-color", "--no-log-prefix", "capture"])
            (directory / "capture.log").write_text(capture_log)
            summary["capture"] = capture_stats(capture_log)
            summary["probes"] = captured_probes(directory, summary)
        except Exception as exc:
            summary.update(status="failed", error=str(exc))
            raise
        finally:
            command(compose + ["down", "--volumes", "--remove-orphans"], timeout=60)
            save(directory / "commands.json", commands)
            save(directory / "summary.json", summary)
            save(
                directory / "manifest.json",
                {
                    "files_sha256": {
                        str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in sorted(directory.rglob("*"))
                        if p.is_file() and p.name != "manifest.json"
                    }
                },
            )
    print(directory, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", choices=SERIES, required=True)
    parser.add_argument("--knob")
    parser.add_argument("--value", help="One predeclared value, or default")
    args = parser.parse_args()
    selected = SERIES[args.resolver]
    if args.knob and args.knob not in selected:
        parser.error("Knob is not declared for this resolver")
    if args.value is not None and not any(
        args.value == ("default" if v is None else str(v))
        for k, values in selected.items()
        if not args.knob or k == args.knob
        for v in values
    ):
        parser.error("Value is not predeclared for this diagnostic")
    project = load_config(Path.cwd())
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    output = project.paths_for("pilot").raw / ("budget-binding-" + stamp)
    output.mkdir(parents=True)
    (output / "producer.py").write_bytes(Path(__file__).read_bytes())
    save(
        output / "producer.json",
        {
            "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "decision_sha256": hashlib.sha256(
                (project.root / "docs/decisions/0045-query-budget-binding-diagnostics.md").read_bytes()
            ).hexdigest(),
        },
    )
    lock = lab_lock_path(project.root)
    lock.parent.mkdir(exist_ok=True)
    with lock.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if _checked(["docker", "ps", "-q"]).strip():
            raise RuntimeError("Native diagnostics require an idle Docker engine")
        for knob, values in SERIES[args.resolver].items():
            if args.knob and knob != args.knob:
                continue
            for value in values:
                if args.value is not None and args.value != ("default" if value is None else str(value)):
                    continue
                execute_setting(project, args.resolver, knob, value, output)


if __name__ == "__main__":
    main()
