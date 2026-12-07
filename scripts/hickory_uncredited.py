"""Descriptive, uncredited extraction from failed (quiescence-rejected) Hickory attempts (offline, read-only).

The paired analyzer refuses failed phases, so this script reuses the same measurement functions
(client validation, amplification, delivery, resource summary, clock-aligned send-window CPU) and the
same per-phase metric definitions (`phase_metrics`) without the pair-level validity checks. Output is
labelled "uncredited: failed quiescence, not valid repetitions"; it must never be pooled into cell medians.
Raw evidence is only read. Usage: hickory_uncredited.py RAW_ATTEMPT_DIR... [--pilot ANALYSIS_DIR...]
"""

import json
import sys
from pathlib import Path

from dns_mitigation_lab.experiments.analysis import archived_addresses
from dns_mitigation_lab.measurements.aggregation import paired_metrics
from dns_mitigation_lab.measurements.amplification import analyze_amplification
from dns_mitigation_lab.measurements.calibration import assess_calibration
from dns_mitigation_lab.measurements.client import analyze_client
from dns_mitigation_lab.measurements.delivery import analyze_delivery
from dns_mitigation_lab.measurements.resources import summarize

LABEL = "uncredited: failed quiescence, not valid repetitions"


def phase_report(root: Path, name: str, unit_phase: dict) -> dict:
    directory = root / name
    read = lambda p: json.loads((directory / p).read_text())  # noqa: E731
    containers = read("containers.json")
    bundle = read("workload/manifest.json")
    addresses = archived_addresses(containers, bundle)
    ids = {c["Config"]["Labels"]["com.docker.compose.service"]: c["Id"] for c in containers}
    delivery = analyze_delivery(directory, unit_phase, addresses, calibration=True)
    return {
        "phase": name,
        "native": read("resolver-settings.json"),
        "client": analyze_client(directory, addresses["resolver"], addresses["client"]),
        "amplification": analyze_amplification(directory, bundle, addresses),
        "delivery": delivery,
        "resources": {"roles": summarize(directory / "evidence/resources.jsonl", set(ids))},
        "calibration": assess_calibration(directory, delivery, set(ids)),
    }


def attempt(root: Path) -> dict:
    plan = json.loads((root / "attempt-plan.json").read_text())
    summary = json.loads((root / "summary.json").read_text())
    unit = next(u for u in plan["schedule"] if u["pair_id"] == summary["attempt_pair_id"])
    phases = [phase_report(root, p["phase"], unit["phases"][i]) for i, p in enumerate(summary["phases"])]
    report = {"raw_run_id": root.name, "phases": phases}
    unit = {"sequence": None, "mode": plan["dnssec_policy"]["mode"], **unit}
    metrics = paired_metrics(report, unit)
    metrics["label"] = LABEL
    metrics["phase_status"] = {p["phase"]: p["status"] for p in summary["phases"]}
    return metrics


if __name__ == "__main__":
    args = sys.argv[1:]
    pilots = args[args.index("--pilot") + 1 :] if "--pilot" in args else []
    raws = args[: args.index("--pilot")] if "--pilot" in args else args
    out = [attempt(Path(r).resolve()) for r in raws]
    for p in pilots:
        report = json.loads((Path(p) / "analysis.json").read_text())
        unit = {k: None for k in ("sequence", "mode", "resolver", "profile", "repetition", "pair_id")}
        unit.update(report["selection"], mode=report["dnssec_policy"]["mode"])
        row = {"phase_status": "pilot", **paired_metrics(report, unit)}
        row["label"] = "capacity pilot (valid analysis, not a campaign repetition)"
        out.append(row)
    print(json.dumps(out, indent=2, sort_keys=True))
