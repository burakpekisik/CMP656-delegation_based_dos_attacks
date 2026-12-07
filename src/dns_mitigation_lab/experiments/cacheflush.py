"""CacheFlush warm-up step (ADR 0044, decisions 5 and 14).

Runs after the final native cache reset and before any window collector. It queries each warm name once,
in the archived seeded warm order, from the benign client container, records the answers, and takes its own
short resolver-namespace capture (warmup.pcap) so every warm name can be proven to have been fetched upstream.
"""

from __future__ import annotations

import json
import time

from dns_mitigation_lab.experiments.streams import _wait
from dns_mitigation_lab.lab.loopback import capture_stats
from dns_mitigation_lab.lab.smoke import LabError, _checked
from dns_mitigation_lab.measurements.cacheflush import (
    check_warmup,
    parse_dig,
    upstream_queries,
)
from dns_mitigation_lab.measurements.captures import CAPTURE_RUNNER
from dns_mitigation_lab.measurements.pcap import read_pcap

# The window collector uses a shared 'capture.stop' flag; the warm-up capture needs its own.
WARMUP_RUNNER = CAPTURE_RUNNER.replace("capture.stop", "warmup.stop")

# Runs inside the older Python (3.6) of the pinned dnssim image; sequential queries, one per warm name.
CLIENT_SCRIPT = r"""
import json, subprocess, sys, time
resolver = sys.argv[1]
rows = []
for name in sys.argv[2:]:
    start = time.time()
    done = subprocess.run(['dig', '@' + resolver, name, 'A', '+time=3', '+tries=1', '+noall', '+answer',
                           '+comments'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True, timeout=10)
    rows.append({'qname': name, 'start_wall': start, 'end_wall': time.time(), 'dig': done.stdout,
                 'returncode': done.returncode})
print(json.dumps(rows))
"""


def run_warmup(context: dict) -> dict:
    """Warm the legitimate set once; raise LabError unless every name was answered and fetched upstream."""
    evidence = context["directory"] / "evidence"
    bundle = json.loads((context["directory"] / "workload/manifest.json").read_text())
    spec = bundle["workload"]["cacheflush"]
    capture = context["containers"]["capture"]
    client = context["containers"]["client"]
    env = context["env"]
    cpu = context["placement"]["capture"]["cpu"]
    _checked(
        [
            "docker",
            "exec",
            "-d",
            capture["Id"],
            "python3",
            "-c",
            WARMUP_RUNNER,
            "/evidence",
            "warmup",
            str(cpu),
            "65536",
            "300",
        ],
        env=env,
        timeout=15,
    )
    _wait([evidence / "warmup-ready.json"], 12)
    started_wall_ns = time.time_ns()
    try:
        output = _checked(
            [
                "docker",
                "exec",
                client["Id"],
                "python3",
                "-c",
                CLIENT_SCRIPT,
                context["addresses"]["resolver"],
                *spec["warm_order"],
            ],
            env=env,
            timeout=60 + 4 * len(spec["warm_order"]),
        )
    finally:
        ended_wall_ns = time.time_ns()
        (evidence / "warmup.stop").touch()
    rows = json.loads(output)
    _wait([evidence / "warmup-result.json"], 10)
    result = json.loads((evidence / "warmup-result.json").read_text())
    if result.get("status") != "completed" or result.get("returncode") != 0:
        raise LabError("Warm-up tcpdump failed; raw evidence retained")
    counters = capture_stats((evidence / "warmup.log").read_text())
    if sum(1 for _ in read_pcap(evidence / "warmup.pcap")) != counters["captured"]:
        raise LabError("Warm-up PCAP records differ from the native tcpdump shutdown counters")
    parsed = [{**row, **parse_dig(row["dig"], row["qname"])} for row in rows]
    warmup = {
        "kind": "cacheflush-warmup",
        "started_wall_ns": started_wall_ns,
        "ended_wall_ns": ended_wall_ns,
        "capture": {"counters": counters, "process": result},
        "queries": parsed,
    }
    (evidence / "warmup.json").write_text(json.dumps(warmup, indent=2) + "\n")
    upstream = {context["addresses"][k]: k for k in ("root", "authority")}
    if bundle["target_policy"].get("sink_address"):
        # The preparation address table has no sink; the hashed workload manifest names the lab-owned one.
        upstream[bundle["target_policy"]["sink_address"]] = "sink"
    queries = upstream_queries(evidence / "warmup.pcap", context["addresses"]["resolver"], upstream)
    verdict = check_warmup(spec, warmup, queries)
    if verdict["status"] != "passed":
        raise LabError("Warm-up evidence is invalid: " + "; ".join(verdict["problems"]))
    return verdict
