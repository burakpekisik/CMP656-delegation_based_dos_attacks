"""Descriptive, uncredited extraction from failed CacheFlush capacity-pilot attempts (offline, read-only).

ADR 0041 applied to the CacheFlush arm (ADR 0044). The valid-pair analyzer refuses phases that fail the
quiescence gate, so this script reuses the same measurement functions (client validation, amplification,
delivery, CacheFlush warm-up/hit/miss analysis, resource summary, clock-aligned send-window CPU) and the same
per-phase metric definitions (`phase_metrics`) without the pair-level validity checks. Each function call
is guarded: a refusal is recorded with its exact error text and the dependent values stay missing (None),
never zero.
Every row carries the label below. Attempts are listed one by one; nothing is pooled, medianed or ranked.
Raw evidence is only read; outputs are written as new files only.

Usage: cacheflush_uncredited.py OUTPUT_DIR RAW_ATTEMPT_DIR...
"""

import hashlib
import json
import sys
from pathlib import Path

from dns_mitigation_lab.experiments.analysis import archived_addresses
from dns_mitigation_lab.experiments.quiescence import verify_quiet_capture
from dns_mitigation_lab.measurements.aggregation import cacheflush_metrics, phase_metrics
from dns_mitigation_lab.measurements.amplification import analyze_amplification
from dns_mitigation_lab.measurements.cacheflush import analyze_cacheflush
from dns_mitigation_lab.measurements.calibration import assess_calibration
from dns_mitigation_lab.measurements.client import analyze_client
from dns_mitigation_lab.measurements.delivery import analyze_delivery
from dns_mitigation_lab.measurements.resources import summarize
from dns_mitigation_lab.workloads.bundles import verify_bundle

LABEL = "uncredited: failed quiescence, not valid repetitions"
REQUIRED = ("client", "amplification", "resources", "calibration")


def guarded(function, *args, **kwargs) -> dict:
    """Run one measurement function; a refusal keeps its exact text and yields no value."""
    try:
        return {"status": "ok", "value": function(*args, **kwargs)}
    except Exception as exc:  # noqa: BLE001 - every refusal is evidence and must stay visible
        return {"status": "refused", "error": f"{type(exc).__name__}: {exc}", "value": None}


def metrics_or_missing(components: dict) -> dict:
    """Shared per-phase metrics only when every required component exists; otherwise missing (None)."""
    absent = [name for name in REQUIRED if components.get(name, {}).get("status") != "ok"]
    if absent:
        return {"metrics": None, "metrics_missing_because": absent}
    phase = {name: components[name]["value"] for name in REQUIRED}
    phase["resources"] = {"roles": phase["resources"]}
    cacheflush = components.get("cacheflush", {})
    if cacheflush.get("status") == "ok":
        phase["cacheflush"] = cacheflush["value"]
    try:
        return {"metrics": phase_metrics(phase), "metrics_missing_because": []}
    except ValueError as exc:
        return {"metrics": None, "metrics_missing_because": [f"phase_metrics: {exc}"]}


def label_row(row: dict) -> dict:
    return {**row, "label": LABEL}


def phase_report(root: Path, name: str, unit: dict, index: int, status: str, error: str | None) -> dict:
    row = {"phase": name, "status": status, "error": error}
    directory = root / name
    if status == "not-started" or not (directory / "evidence/observations.json").is_file():
        missing = {"evidence": "absent", "metrics": None, "metrics_missing_because": ["no evidence"]}
        return label_row({**row, **missing})
    read = lambda p: json.loads((directory / p).read_text())  # noqa: E731
    containers, native = read("containers.json"), read("resolver-settings.json")
    bundle = verify_bundle(directory / "workload")
    addresses = archived_addresses(containers, bundle)
    ids = {c["Config"]["Labels"]["com.docker.compose.service"]: c["Id"] for c in containers}
    observations = read("evidence/observations.json")
    c = {
        "client": guarded(analyze_client, directory, addresses["resolver"], addresses["client"]),
        "amplification": guarded(analyze_amplification, directory, bundle, addresses),
        "delivery": guarded(analyze_delivery, directory, unit["phases"][index], addresses, calibration=True),
        "resources": guarded(summarize, directory / "evidence/resources.jsonl", set(ids)),
        "quiescence": guarded(
            verify_quiet_capture, directory, observations["quiescence"], observations["captures"]
        )
        if "quiescence" in observations and "captures" in observations
        else {"status": "refused", "error": "archived observations lack quiescence/captures", "value": None},
    }
    c["calibration"] = (
        guarded(assess_calibration, directory, c["delivery"]["value"], set(ids))
        if c["delivery"]["status"] == "ok"
        else {"status": "refused", "error": "delivery analysis refused", "value": None}
    )
    c["cacheflush"] = (
        guarded(analyze_cacheflush, directory, bundle, addresses, c["client"]["value"], native, unit)
        if c["client"]["status"] == "ok"
        else {"status": "refused", "error": "client analysis refused", "value": None}
    )
    flush = c["cacheflush"]["value"]
    checks = {
        k: (c[k]["value"].get("status") if c[k]["status"] == "ok" else "refused: " + c[k]["error"])
        for k in ("delivery", "quiescence", "calibration")
    }
    checks["cacheflush"] = flush["status"] if flush else "refused: " + c["cacheflush"]["error"]
    window = flush["window"] if flush else None
    return label_row(
        {
            **row,
            "evidence": "present",
            "observations_status": observations.get("status"),
            "native_cache_setting": native.get("cache_setting"),
            "checks": checks,
            "cacheflush_violations": flush["violations"] if flush else None,
            "cacheflush_warmup_status": flush["warmup"]["status"] if flush else None,
            "cacheflush_native_log_markers": flush["native_log_markers"] if flush else None,
            "cacheflush_ttl_indicator": window["ttl_indicator"] if window else None,
            "cacheflush_metrics": cacheflush_metrics({"cacheflush": flush}) if flush else None,
            **metrics_or_missing(c),
        }
    )


def attempt(root: Path) -> dict:
    plan = json.loads((root / "attempt-plan.json").read_text())
    summary = json.loads((root / "summary.json").read_text())
    unit = next(u for u in plan["schedule"] if u["pair_id"] == summary["attempt_pair_id"])
    phases = [
        phase_report(root, p["phase"], unit, i, p["status"], p.get("error"))
        for i, p in enumerate(summary["phases"])
    ]
    return label_row(
        {
            "raw_run_id": root.name,
            "resolver": unit["resolver"],
            "profile": unit["profile"],
            "cache_setting": unit["cache_setting"],
            "attack_qps_condition": unit["attack_qps_condition"],
            "attempt_status": summary["status"],
            "failing_gate": summary["error"].split("; phase evidence preserved")[0],
            "phases": phases,
        }
    )


def write_new(path: Path, text: str) -> None:
    with path.open("x") as stream:  # never overwrite
        stream.write(text)


def main(output: Path, raws: list[Path]) -> None:
    rows = [attempt(r.resolve()) for r in raws]
    output.mkdir(parents=True)
    body = json.dumps({"label": LABEL, "attempts": rows}, indent=2, sort_keys=True) + "\n"
    write_new(output / "uncredited.json", body)
    manifest = {
        "label": LABEL,
        "files": {"uncredited.json": hashlib.sha256(body.encode()).hexdigest()},
        "raw_attempts": [r.name for r in raws],
        "source_script": "scripts/cacheflush_uncredited.py",
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    write_new(output / "manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]), [Path(r) for r in sys.argv[2:]])
