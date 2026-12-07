"""Descriptive paired-run summaries; keep conditional latency and unsuccessful clients together."""

import math
import statistics

from dns_mitigation_lab.config import ORIGINAL_SCENARIO


def percentile(values: list[float], probability: float) -> float | None:
    """Nearest-rank quantile; missing observations remain missing."""
    if not values:
        return None
    if not 0 < probability <= 1 or any(not math.isfinite(v) or v < 0 for v in values):
        raise ValueError("Quantiles require finite nonnegative observations and probability in (0,1]")
    return sorted(values)[math.ceil(probability * len(values)) - 1]


def cacheflush_metrics(phase: dict) -> dict:
    """CacheFlush arm only: hit/miss/failure counts from the capture rule; absent for every other arm."""
    if "cacheflush" not in phase:
        return {}
    window = phase["cacheflush"]["window"]
    return {
        "cacheflush_warm_set": window["warm_set"],
        "cacheflush_hits": window["hits"],
        "cacheflush_misses": window["misses"],
        "cacheflush_failures": window["failures"],
        "cacheflush_miss_fraction_of_answered": window["miss_fraction_of_answered"],
        "cacheflush_miss_fraction_of_warm_set": window["miss_fraction_of_warm_set"],
        "cacheflush_ttl_indicator_disagree": window["ttl_indicator"]["disagree"],
    }


def phase_metrics(phase: dict) -> dict:
    client = phase["client"]
    n, valid = client["sent"], client["valid_expected_answers"]
    samples = [s["client_latency_seconds"] for s in client["samples"]]
    if (
        type(n) is not int
        or type(valid) is not int
        or not 0 <= valid <= n
        or n <= 0
        or len(samples) != valid
        or sum(client["failures"].values()) != n - valid
        or client["valid_answer_success_rate"] != valid / n
    ):
        raise ValueError("Client counts, expected answers and failure denominators disagree")
    resource = phase["resources"]["roles"]["resolver"]
    send = phase["calibration"]["roles"]["resolver"]
    cpu, elapsed = resource["observation_cpu_seconds"], resource["observation_seconds"]
    if elapsed <= 0 or cpu < 0:
        raise ValueError("Resolver CPU observation interval is invalid")
    return {
        "benign_sent": n,
        "benign_valid": valid,
        "benign_failed": n - valid,
        "benign_success_rate": valid / n,
        "benign_failures": dict(client["failures"]),
        "valid_latency_samples": len(samples),
        "valid_latency_p50_seconds": percentile(samples, 0.5),
        "valid_latency_p95_seconds": percentile(samples, 0.95) if len(samples) >= 20 else None,
        "valid_latency_p95_status": "descriptive-nearest-rank"
        if len(samples) >= 20
        else "insufficient-successes",
        "resolver_observation_cpu_seconds": cpu,
        "resolver_observation_seconds": elapsed,
        "resolver_observation_cpu_fraction": cpu / elapsed,
        "resolver_observation_sampled_max_memory_bytes": resource["sampled_max_memory_usage_bytes"],
        "resolver_common_send_cpu_seconds": send["cpu_seconds"],
        "resolver_common_send_cpu_fraction": send["cpu_fraction"],
        "resolver_common_send_coverage_fraction": send["coverage_fraction"],
        "resolver_common_send_sampled_max_memory_bytes": send["sampled_max_memory_usage_bytes"],
        "observed_attack_inputs": phase["amplification"]["incoming"]["attack"]["queries"],
        **{k: v for k, v in phase["amplification"]["expansion"].items() if k != "interpretation"},
        "amplification_coverage_issues": phase["amplification"]["coverage"]["issues"],
        **cacheflush_metrics(phase),
    }


def paired_metrics(report: dict, unit: dict) -> dict:
    if [p["phase"] for p in report["phases"]] != ["idle-baseline", "loaded"]:
        raise ValueError("Aggregation requires an ordered baseline/load pair")
    baseline, loaded = [phase_metrics(p) for p in report["phases"]]
    difference = {}
    for name in (
        "benign_success_rate",
        "valid_latency_p50_seconds",
        "valid_latency_p95_seconds",
        "resolver_observation_cpu_seconds",
        "resolver_observation_cpu_fraction",
        "resolver_common_send_cpu_seconds",
        "resolver_common_send_cpu_fraction",
        "resolver_observation_sampled_max_memory_bytes",
        "resolver_common_send_sampled_max_memory_bytes",
        "cacheflush_hits",
        "cacheflush_misses",
        "cacheflush_failures",
        "cacheflush_miss_fraction_of_answered",
        "cacheflush_miss_fraction_of_warm_set",
    ):
        if name.startswith("cacheflush_") and name not in baseline:
            continue
        a, b = baseline[name], loaded[name]
        difference[name] = b - a if a is not None and b is not None else None
    return {
        **{k: unit[k] for k in ("sequence", "mode", "resolver", "profile", "repetition", "pair_id")},
        **(
            {"scenario": unit["scenario"]}
            if unit.get("scenario", ORIGINAL_SCENARIO) != ORIGINAL_SCENARIO
            else {}
        ),
        "raw_run_id": report["raw_run_id"],
        "baseline": baseline,
        "loaded": loaded,
        "loaded_minus_baseline": difference,
        "native_limits": report["phases"][1]["native"]["native_limits"],
    }


def describe(values: list[float | None]) -> dict:
    observed = [v for v in values if v is not None]
    if any(not math.isfinite(v) for v in observed):
        raise ValueError("Run summaries require finite observations")
    return {
        "runs_observed": len(observed),
        "runs_missing": len(values) - len(observed),
        "median": statistics.median(observed) if observed else None,
        "minimum": min(observed) if observed else None,
        "maximum": max(observed) if observed else None,
        "values": values,
    }


def aggregate_cells(pairs: list[dict], required: list[dict], repetitions: int) -> list[dict]:
    cells = []
    for cell in required:
        runs = [p for p in pairs if all(p[k] == v for k, v in cell.items())]
        seen = [p["repetition"] for p in runs]
        if len(seen) != len(set(seen)) or any(type(r) is not int or not 1 <= r <= repetitions for r in seen):
            raise ValueError("Cell has duplicate or out-of-range scientific repetitions")
        summaries = {}
        for phase in ("baseline", "loaded", "loaded_minus_baseline"):
            keys = sorted(
                {k for row in runs for k, v in row[phase].items() if v is None or type(v) in (int, float)}
            )
            summaries[phase] = {k: describe([row[phase][k] for row in runs]) for k in keys}
        cells.append(
            {
                **cell,
                "valid_pairs": len(runs),
                "required_pairs": repetitions,
                "missing_repetitions": sorted(set(range(1, repetitions + 1)) - set(seen)),
                "status": "complete" if len(runs) == repetitions else "incomplete",
                "summaries": summaries,
            }
        )
    covered = {(p["mode"], p["resolver"], p["profile"], p.get("scenario")) for p in pairs}
    expected = {(p["mode"], p["resolver"], p["profile"], p.get("scenario")) for p in required}
    if not covered <= expected:
        raise ValueError("Measurements include an unregistered native/DNSSEC cell")
    return cells
