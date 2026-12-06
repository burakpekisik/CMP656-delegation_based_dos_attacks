"""Join archived signed derivations, native validation controls and pre-reset authenticated probes."""

import json
from pathlib import Path

from dns_mitigation_lab.experiments.affinity import cpu_list
from dns_mitigation_lab.lab.query import validate_positive
from dns_mitigation_lab.resolvers.dnssec import verify_snapshot
from dns_mitigation_lab.workloads.dnssec import verify_signed_zones


def analyze_signed(
    directory: Path, bundle: dict, phase: dict, native: dict, addresses: dict, containers: list
) -> dict:
    derivation = verify_signed_zones(directory, bundle)
    if native["dnssec"] is not True or native["lab_root_ds"] != derivation["root_ds"]:
        raise ValueError("Native selection does not declare the measured owned-root validator")
    snapshot = verify_snapshot(directory / "dnssec-native", native["family"], derivation["root_ds"])
    if snapshot != phase["native_dnssec"]:
        raise ValueError("Native DNSSEC observation differs from the phase summary")
    clients = [c for c in containers if c["Config"]["Labels"]["com.docker.compose.service"] == "client"]
    cpu = phase["placement"]["client"]["cpu"]
    if len(clients) != 1 or cpu_list(clients[0]["HostConfig"]["CpusetCpus"]) != {cpu}:
        raise ValueError("Authenticated preflight client CPU differs from inspected placement")
    record = json.loads((directory / "dnssec-positive.json").read_text())
    proof = validate_positive(record, addresses["resolver"], addresses["client"], cpu)
    if proof != phase["dnssec_positive"]:
        raise ValueError("Authenticated preflight wire differs from its recorded proof")
    rpc = phase["dnssec_positive_rpc_monotonic_ns"]
    reset = phase["cache"]["final_reset_coordinator_monotonic_ns"]
    if (
        any(type(value) is not int for pair in (rpc, reset) for value in pair.values())
        or not 0
        <= snapshot["commands"][-1]["end_monotonic_ns"]
        <= rpc["start"]
        <= rpc["end"]
        <= reset["start"]
        <= reset["end"]
    ):
        raise ValueError("Authenticated observing query did not precede the final native cache reset")
    first_activity = phase["native_activity_before"]["commands"][0]["start_monotonic_ns"]
    if reset["end"] > first_activity:
        raise ValueError("Native post-reset state observation precedes the final reset")
    clocks = [record["start_wall"], record["end_wall"]]
    for stream in ("benign", "attack"):
        path = directory / "events" / stream / "result.json"
        if path.exists():
            result = json.loads(path.read_text())
            clocks.extend((result["start_wall"], result["end_wall"]))
    if (
        type(derivation["inception"]) is not int
        or type(derivation["expiration"]) is not int
        or not derivation["inception"] <= min(clocks) <= max(clocks) <= derivation["expiration"]
    ):
        raise ValueError("Signed evidence was observed outside its recorded signature validity")
    if native["family"] == "knot":
        pid = snapshot["native"]["worker_pid"]
        tasks = json.loads((directory / "affinity/resolver.json").read_text())
        if not any(t["pid"] == pid and t["name"] == "kresd" for t in tasks):
            raise ValueError("Knot owned-anchor worker is missing from native task evidence")
    return {
        "status": "passed",
        "policy": {"mode": "owned-signed"},
        "derivation": derivation,
        "native": snapshot["native"],
        "positive_probe": proof,
        "observing_probe_before_final_reset": True,
        "campaign_valid": False,
    }
