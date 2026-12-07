"""Control-only cache-size calibration for the CacheFlush arm (ADR 0044 decision 7).

Every run is a single idle-baseline phase: native reset, warm-up, a benign window of exactly the warm set,
no attack traffic ever. The search is pure logic over run outcomes so it can be tested without Docker; the
native driver below executes one run per call and archives it like any other pilot attempt.
"""

from __future__ import annotations

import fcntl
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path

from dns_mitigation_lab.config import (
    CACHE_KNOBS,
    ProjectConfig,
    load_experiment_config,
)
from dns_mitigation_lab.experiments.calibration import observe_calibration
from dns_mitigation_lab.experiments.campaign import lab_lock_path
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.preflight import prepare_pair

RECIPE = "delegation-cacheflush-calibration"
CONSECUTIVE_CLEAN_RUNS = 3
MARGIN = 2
INFRASTRUCTURE_RETRIES = 3
MINIMUM_AVAILABLE_MEMORY_KIB = 4 * 1024 * 1024
MIB = 1024 * 1024

# Pre-declared in ADR 0044 decision 7 before any run: search start, native default (the stop bound is twice
# the default; BIND's default is a percentage of RAM, so its stop bound is fixed) and the unit.
SEARCH = {
    "bind-9.18": {"start": 2 * MIB, "stop": 256 * MIB, "unit": "bytes"},
    "bind-9.20": {"start": 2 * MIB, "stop": 256 * MIB, "unit": "bytes"},
    "unbound": {"start": 65536, "stop": 2 * 4194304, "unit": "bytes"},
    "knot-6": {"start": 8192, "stop": 2 * 100 * MIB, "unit": "bytes"},
    "powerdns": {"start": 1024, "stop": 2 * 1_000_000, "unit": "entries"},
    "hickory": {"start": 1, "stop": 2 * 1_048_576, "unit": "responses"},
}


def sizes(resolver: str) -> list[int]:
    """Doubling lattice from the declared start up to the largest value not above the stop bound."""
    spec = SEARCH[resolver]
    result, value = [], spec["start"]
    while value <= spec["stop"]:
        result.append(value)
        value *= 2
    return result


def knobs_for(resolver: str, size: int) -> dict[str, int]:
    """Native knob values for one candidate size; PowerDNS keeps its native 2:1 record/packet ratio."""
    if resolver in ("bind-9.18", "bind-9.20"):
        values = {"max-cache-size": size}
    elif resolver == "unbound":
        values = {"msg-cache-size": size, "rrset-cache-size": size}
    elif resolver == "knot-6":
        values = {"cache.size-max": size}
    elif resolver == "powerdns":
        values = {"recordcache.max_entries": size, "packetcache.max_entries": max(1, size // 2)}
    elif resolver == "hickory":
        values = {"response_cache_size": size}
    else:
        raise ValueError(f"No cache calibration is defined for {resolver}")
    if set(values) != set(CACHE_KNOBS[resolver]):
        raise ValueError("Calibration knobs differ from the declared native knob set")
    return values


def search(resolver: str, run_control) -> dict:
    """Run the declared doubling search; `run_control(size)` returns {"valid": bool, "all_hits": bool, ...}.

    A size passes after three consecutive valid all-hit runs. A valid run with any miss or failure fails the
    size immediately. Invalid (infrastructure) runs are retained and repeated up to a fixed bound; they never
    count as passes or failures. Study size is MARGIN times the smallest passing size.
    """
    history, invalid_total = [], 0
    for size in sizes(resolver):
        clean, invalid_here = 0, 0
        while clean < CONSECUTIVE_CLEAN_RUNS:
            outcome = run_control(size)
            history.append({"size": size, **outcome})
            if not outcome["valid"]:
                invalid_here += 1
                invalid_total += 1
                if invalid_here >= INFRASTRUCTURE_RETRIES:
                    recent = history[-INFRASTRUCTURE_RETRIES:]
                    if all(item.get("warm_proof_failed") for item in recent):
                        # ADR 0044 amendment 3: the native cache cannot retain even the probe answer.
                        history.append({"size": size, "size_failed": "warm-proof-failed-3-consecutive"})
                        break
                    return {
                        "status": "aborted",
                        "reason": f"{INFRASTRUCTURE_RETRIES} invalid control runs at size {size}",
                        "s_min": None,
                        "study_size": None,
                        "history": history,
                    }
                continue
            if not outcome["all_hits"]:
                break
            clean += 1
        else:
            return {
                "status": "found",
                "s_min": size,
                "study_size": MARGIN * size,
                "s_min_is_upper_bound": size == sizes(resolver)[0],
                "history": history,
            }
    return {"status": "not-found", "s_min": None, "study_size": None, "history": history}


def memory_available_kib() -> int:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])
    raise OSError("MemAvailable is missing from /proc/meminfo")


def wait_for_memory(minimum_kib: int = MINIMUM_AVAILABLE_MEMORY_KIB, *, timeout: float = 3600) -> None:
    deadline = time.monotonic() + timeout
    while memory_available_kib() < minimum_kib:
        if time.monotonic() >= deadline:
            raise OSError("Host memory stayed below the native-run minimum; not running concurrently")
        time.sleep(30)


def control_run(project: ProjectConfig, resolver: str, size: int | None, plan_dir: Path) -> dict:
    """Execute one control-only baseline run natively (serialized under the shared lab lock)."""
    experiment = load_experiment_config(project, RECIPE)
    plan = build_plan(project, experiment)
    unit = next(u for u in plan["schedule"] if u["resolver"] == resolver and u["repetition"] == 1)
    # size None is the smoke control: every cache knob stays unset (native default cache).
    unit["cache_setting"]["knobs"] = {} if size is None else knobs_for(resolver, size)
    plan_dir.mkdir(parents=True, exist_ok=True)
    plan_path = plan_dir / (plan["plan_id"] + ".json")
    with plan_path.open("x") as stream:
        json.dump(plan, stream, indent=2)
        stream.write("\n")
    wait_for_memory()
    lock = lab_lock_path(project.root)
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            raw = prepare_pair(
                project,
                plan_path,
                unit["pair_id"],
                activity=observe_calibration,
                purpose="cacheflush-calibration",
                only_phases=("idle-baseline",),
            )
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    return {"raw": str(raw), "plan": str(plan_path)}


def record_search(project: ProjectConfig, resolver: str, result: dict) -> Path:
    """Archive the finished search next to the other pilot-derived outputs; never overwrite."""
    base = project.paths_for("pilot").processed / "cacheflush-calibration"
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = base / f"{stamp}-{resolver}-search.json"
    document = {
        "schema_version": 1,
        "kind": "cacheflush-cache-size-search",
        "resolver": resolver,
        "declared": SEARCH[resolver],
        "consecutive_clean_runs": CONSECUTIVE_CLEAN_RUNS,
        "margin": MARGIN,
        "pid": os.getpid(),
        **result,
    }
    with path.open("x") as stream:
        json.dump(document, stream, indent=2)
        stream.write("\n")
    return path


def analyze_control(project: ProjectConfig, raw: Path, *, full: bool = False) -> dict:
    """Offline gates and hit/miss for one control run; any gate failure makes the run invalid, not a miss."""
    from dns_mitigation_lab.experiments.analysis import archived_addresses
    from dns_mitigation_lab.experiments.quiescence import verify_quiet_capture
    from dns_mitigation_lab.measurements.cacheflush import analyze_cacheflush
    from dns_mitigation_lab.measurements.client import analyze_client
    from dns_mitigation_lab.measurements.delivery import analyze_delivery
    from dns_mitigation_lab.workloads.bundles import verify_bundle

    try:
        summary = json.loads((raw / "summary.json").read_text())
        if summary["kind"] != "paired-cacheflush-calibration" or summary["status"] != "completed":
            return {"valid": False, "all_hits": False, "error": "control run did not complete"}
        phase_dir = raw / "idle-baseline"
        phase = json.loads((phase_dir / "summary.json").read_text())
        if phase["status"] != "completed" or phase["cleanup"] != "completed":
            return {"valid": False, "all_hits": False, "error": "phase or cleanup incomplete"}
        plan = json.loads((raw / "attempt-plan.json").read_text())
        unit = next(u for u in plan["schedule"] if u["pair_id"] == summary["attempt_pair_id"])
        bundle = verify_bundle(phase_dir / "workload")
        containers = json.loads((phase_dir / "containers.json").read_text())
        addresses = archived_addresses(containers, bundle)
        native = json.loads((phase_dir / "resolver-settings.json").read_text())
        observations = json.loads((phase_dir / "evidence/observations.json").read_text())
        if observations["status"] != "completed":
            return {"valid": False, "all_hits": False, "error": "observations incomplete"}
        client = analyze_client(phase_dir, addresses["resolver"], addresses["client"])
        flush = analyze_cacheflush(phase_dir, bundle, addresses, client, native, unit)
        quiet = verify_quiet_capture(phase_dir, observations["quiescence"], observations["captures"])
        delivery = analyze_delivery(phase_dir, unit["phases"][0], addresses, calibration=True)
        gates = {
            "cacheflush": flush["status"],
            "quiescence": quiet["status"],
            "delivery": delivery["status"],
        }
        window = flush["window"]
        return {
            "valid": all(v == "passed" for v in gates.values()),
            "gates": gates,
            "all_hits": window["hits"] == window["warm_set"] and window["misses"] == 0,
            "hits": window["hits"],
            "misses": window["misses"],
            "failures": window["failures"],
            "warm_set": window["warm_set"],
            "native_cache_setting": native["cache_setting"],
            "native_log_markers": flush["native_log_markers"],
            "violations": flush["violations"],
            "raw": str(raw),
            **(
                {"cacheflush_analysis": flush, "gate_details": {"quiescence": quiet, "delivery": delivery}}
                if full
                else {}
            ),
        }
    except (ValueError, OSError, KeyError, TypeError, StopIteration) as exc:
        return {"valid": False, "all_hits": False, "error": f"{type(exc).__name__}: {exc}", "raw": str(raw)}


UNUSABLE_SIGNATURES = ("can't open cache path", "No space left on device")


def unusable_cache_evidence(message: str) -> str | None:
    """Native refusal of a candidate cache size, proven from the retained resolver log (Knot LMDB open).

    Only a readiness failure whose archived resolver log carries the native cache-open error counts; any other
    readiness failure stays an infrastructure-invalid run.
    """
    import re

    if "did not resolve within the bounded readiness window" not in message:
        return None
    found = re.search(r"phase evidence preserved at (\S+?);", message)
    if not found:
        return None
    log = Path(found[1]) / "containers.log"
    if not log.is_file():
        return None
    text = log.read_text(errors="replace")
    if all(signature in text for signature in UNUSABLE_SIGNATURES):
        return "native resolver log: " + " + ".join(UNUSABLE_SIGNATURES)
    return None


def run_and_analyze(project: ProjectConfig, resolver: str, size: int | None, plan_dir: Path) -> dict:
    """One archived control run plus its gate evaluation; native failures are retained as invalid runs."""
    from dns_mitigation_lab.lab.smoke import LabError

    try:
        info = control_run(project, resolver, size, plan_dir)
    except LabError as exc:
        message = str(exc)
        raw = message.rsplit("evidence: ", 1)[-1] if "evidence: " in message else None
        unusable = unusable_cache_evidence(message)
        if unusable:
            # ADR 0044 amendment 2: the resolver refused this cache size natively; that is a failed size.
            return {
                "valid": True,
                "all_hits": False,
                "size_unusable": unusable,
                "error": "native cache refused: " + message[:200],
                "raw": raw,
            }
        return {
            "valid": False,
            "all_hits": False,
            "warm_proof_failed": "Native cache warm proof failed" in message,
            "error": "native run failed: " + message[:300],
            "raw": raw,
        }
    outcome = analyze_control(project, Path(info["raw"]))
    return {**outcome, "plan": info["plan"], "raw": info["raw"]}


def archive_analyses(project: ProjectConfig) -> Path:
    """Write the complete per-run offline analysis of every archived control run into a new directory.

    Completed and failed runs are both listed; a run that cannot be analyzed keeps its error text. Nothing in
    raw evidence or earlier processed output is touched.
    """
    raw_root = project.paths_for("pilot").raw
    base = project.paths_for("pilot").processed / "cacheflush-calibration"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = base / f"analyses-{stamp}"
    target.mkdir(parents=True)
    index = []
    for raw in sorted(raw_root.glob("*-cacheflush-calibration-*")):
        if not (raw / "summary.json").is_file():
            index.append({"raw": raw.name, "status": "no-summary"})
            continue
        outcome = analyze_control(project, raw, full=True)
        with (target / f"{raw.name}.json").open("x") as stream:
            json.dump(outcome, stream, indent=2, default=str)
            stream.write("\n")
        index.append({"raw": raw.name, "valid": outcome["valid"], "all_hits": outcome["all_hits"]})
    with (target / "index.json").open("x") as stream:
        json.dump(index, stream, indent=2)
        stream.write("\n")
    return target
