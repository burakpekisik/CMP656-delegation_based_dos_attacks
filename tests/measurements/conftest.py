"""Small self-contained bounded-pair archives; no Docker, sockets or upstream checkout required."""

import copy
import hashlib
import json
import struct

import dns.message
import dns.rrset
import pytest

from dns_mitigation_lab.config import load_config, load_experiment_config
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.streams import command
from dns_mitigation_lab.measurements.client import analyze_client

ADDR = {
    "root": "172.30.56.2",
    "authority": "172.30.56.3",
    "resolver": "172.30.56.4",
    "client": "172.30.56.5",
    "sink": "172.30.56.6",
    "attack-client": "172.30.56.7",
}


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def ipframe(source, destination, protocol, payload, stamp):
    def ip(address):
        return bytes(int(p) for p in address.split("."))

    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0, ip(source), ip(destination)
    )
    return stamp, b"\0" * 14 + b"\x08\0" + ip_header + payload


def datagram(message, source, destination, sport, dport, stamp):
    payload = message.to_wire()
    return ipframe(
        source, destination, 17, struct.pack("!HHHH", sport, dport, len(payload) + 8, 0) + payload, stamp
    )


def tcpframe(sequence, data, stamp, *, reverse=False, flags=0x18):
    a, b = (ADDR["authority"], ADDR["resolver"]) if reverse else (ADDR["resolver"], ADDR["authority"])
    sport, dport = (53, 40000) if reverse else (40000, 53)
    header = struct.pack("!HHIIBBHHH", sport, dport, sequence, 0, 0x50, flags, 65535, 0, 0)
    return ipframe(a, b, 6, header + data, stamp)


def pcap(path, frames):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 262144, 113)
    for stamp, data in sorted(frames, key=lambda p: p[0]):
        seconds = int(stamp)
        fraction = round((stamp - seconds) * 1e6)
        raw += struct.pack("<IIII", seconds, fraction, len(data), len(data)) + data
    path.write_bytes(raw)
    log = (
        f"{len(frames)} packets captured\n{len(frames)} packets received by filter\n"
        "0 packets dropped by kernel\n"
    )
    path.with_suffix(".log").write_text(log)
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "counters": {
            "captured": len(frames),
            "received_by_filter": len(frames),
            "kernel_drops": 0,
            "interface_drops": None,
        },
    }


def native_output(name):
    return f"""Version 2.11.2
> NOERROR {name} A 0.010000
[Status] Testing complete (time limit)
 Queries sent: 1
 Queries completed: 1 (100%)
 Queries lost: 0 (0%)
 Run time (s): 3.0
 Queries per second: 0.333333
"""


@pytest.fixture
def pair_archive(project):
    def build(*, shared=False, missing_target=False, wrong_attack_type=False):
        config = load_config(project)
        plan = build_plan(config, load_experiment_config(config, "delegation-exercise"))
        # Keep these synthetic archives as historical, pre-DNSSEC-policy evidence.
        plan.pop("dnssec_policy")
        unit = next(u for u in plan["schedule"] if u["resolver"] == "bind-9.20")
        root = project / "data/pilot/raw/fixture-pair"
        root.mkdir(parents=True)
        save(root / "attempt-plan.json", plan)
        save(root / "parent-plan.json", plan)
        plan_hash = hashlib.sha256((root / "attempt-plan.json").read_bytes()).hexdigest()
        summaries = []
        for phase in unit["phases"]:
            directory = root / phase["phase"]
            (directory / "workload").mkdir(parents=True)
            bname = "b0." + phase["benign_namespace"] + ".home.lan."
            aname = "attack0.a-" + phase["run_id"] + ".home.lan."
            files = {
                "benign.txt": bname + " A\n",
                "attack.txt": aname + " A\n" if phase["phase"] == "loaded" else "",
                "root.zone": "fixture root\n",
                "authority.zone": "fixture authority\n",
            }
            for name, data in files.items():
                (directory / "workload" / name).write_text(data)
            bundle = {
                "status": "materialized",
                "run_id": phase["run_id"],
                "phase": phase["phase"],
                "planned_unit": unit,
                "plan_sha256": plan_hash,
                "upstream": plan["upstream"],
                "network": plan["network"],
                "target_policy": plan["target_policy"],
                "files_sha256": {n: hashlib.sha256(v.encode()).hexdigest() for n, v in files.items()},
            }
            save(directory / "workload/manifest.json", bundle)
            q = dns.message.make_query(bname, "A", id=10)
            response = dns.message.make_response(q, recursion_available=True)
            response.answer.append(dns.rrset.from_text(bname, 60, "IN", "A", "127.0.0.212"))
            client = [
                datagram(q, ADDR["client"], ADDR["resolver"], 10000, 53, 10),
                datagram(response, ADDR["resolver"], ADDR["client"], 53, 10000, 10.005),
            ]
            resolver = [
                datagram(q, ADDR["client"], ADDR["resolver"], 10000, 53, 10.001),
                datagram(response, ADDR["resolver"], ADDR["client"], 53, 10000, 10.004),
            ]
            sink = []
            streams = {"benign": bname}
            if phase["phase"] == "loaded":
                attack = dns.message.make_query(aname, "A", id=20)
                actual_input = dns.message.make_query(aname, "AAAA", id=20) if wrong_attack_type else attack
                resolver.append(
                    datagram(actual_input, ADDR["attack-client"], ADDR["resolver"], 11000, 53, 11)
                )
                resolver.append(datagram(attack, ADDR["resolver"], ADDR["authority"], 22000, 53, 11.1))
                target = dns.message.make_query("ns0.fake0.fake0-a-" + phase["run_id"] + ".", "A", id=21)
                target_packet = datagram(target, ADDR["resolver"], ADDR["sink"], 23000, 53, 11.2)
                resolver.append(target_packet)
                if not missing_target:
                    sink.append(target_packet)
                wire = attack.to_wire()
                framed = len(wire).to_bytes(2, "big") + wire
                resolver.extend(
                    [
                        tcpframe(1000, b"", 11.3, flags=2),
                        tcpframe(5000, b"", 11.31, reverse=True, flags=0x12),
                        tcpframe(1001, framed[:1], 11.32),
                        tcpframe(1002, framed[1:], 11.33),
                        tcpframe(1001, framed, 11.34),
                    ]
                )
                if shared:
                    wire = q.to_wire()
                    other = len(wire).to_bytes(2, "big") + wire
                    resolver.append(tcpframe(1001 + len(framed), other, 11.4))
                streams["attack"] = aname
            for stream, name in streams.items():
                folder = directory / "events" / stream
                folder.mkdir(parents=True)
                (folder / "stdout.txt").write_text(native_output(name))
                (folder / "stderr.txt").write_text("")
                cpu = 4 if stream == "benign" else 2
                cmd = command(ADDR["resolver"], stream, phase[stream + "_qps"], phase["duration_seconds"])
                save(folder / "command.json", {"cpu": cpu, "command": cmd})
                save(folder / "ready.json", {"cpu": [cpu], "wall": 9.9, "monotonic": 0.9})
                save(
                    folder / "result.json",
                    {
                        "stream": stream,
                        "status": "completed",
                        "returncode": 0,
                        "command": cmd,
                        "child_cpus": [cpu],
                        "start_wall": 10,
                        "end_wall": 13.1,
                        "start_monotonic": 1,
                        "end_monotonic": 4.1,
                    },
                )
            captures = {
                label: pcap(directory / "evidence" / (label + ".pcap"), frames)
                for label, frames in [("resolver", resolver), ("benign", client), ("sink", sink)]
            }
            observations = {
                "status": "completed",
                "resources": {"status": "not-requested"},
                "captures": captures,
            }
            save(directory / "evidence/observations.json", observations)
            client_validation = analyze_client(directory, ADDR["resolver"], ADDR["client"])
            save(directory / "evidence/client-validation.json", client_validation)
            containers = [
                {
                    "Id": f"{index:064x}",
                    "Config": {"Labels": {"com.docker.compose.service": role}},
                    "NetworkSettings": {"Networks": {"lab": {"IPAddress": address}}},
                }
                for index, (role, address) in enumerate(ADDR.items(), 1)
            ]
            save(directory / "containers.json", containers)
            save(directory / "network.json", {"Internal": True})
            spec = plan["resolvers"][unit["resolver"]]
            save(
                directory / "resolver-settings.json",
                {k: spec[k] for k in ("id", "version", "image", "platform")} | {"profile": "default"},
            )
            summary = {
                "phase": phase["phase"],
                "run_id": phase["run_id"],
                "status": "completed",
                "cleanup": "completed",
                "workload_executed": True,
                "target_policy": plan["target_policy"],
                "observations": observations,
                "client_validation": client_validation,
            }
            save(directory / "summary.json", summary)
            summaries.append(
                copy.deepcopy(summary) | {"evidence": "/deliberately/stale/old/archive/location"}
            )
        save(
            root / "summary.json",
            {
                "kind": "paired-client-check",
                "status": "completed",
                "run_id": "fixture-pair",
                "attempt_pair_id": unit["pair_id"],
                "parent_plan_sha256": plan_hash,
                "phases": summaries,
            },
        )
        return config, root

    return build
