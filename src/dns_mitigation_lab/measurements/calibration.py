"""Assess provisional infrastructure headroom on explicitly clock-aligned in-send CPU intervals."""

import json
from itertools import pairwise
from pathlib import Path

from dns_mitigation_lab.measurements.delivery import CLOCK_TOLERANCE_SECONDS, finite
from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.resources import values

HEADROOM_MAXIMUM_CPU_FRACTION = 0.7
MAXIMUM_SAMPLE_GAP_SECONDS = 1.5
MINIMUM_COVERAGE_FRACTION = 0.8
REQUIRED_ROLES = {
    "resolver",
    "client",
    "attack-client",
    "root",
    "authority",
    "capture",
    "sink",
    "sink-capture",
}


LOOPBACK_ROLES = REQUIRED_ROLES - {"sink", "sink-capture"}


def assess_calibration(directory: Path, delivery: dict, roles: set[str]) -> dict:
    if roles not in (REQUIRED_ROLES, LOOPBACK_ROLES):
        raise MeasurementError(
            "Calibration requires headroom evidence for all eight isolated lab roles or every loopback role"
        )
    streams = delivery["streams"].values()
    start = max(s["nominal_window_start_ns"] for s in streams) / 1e9
    end = min(s["nominal_window_end_ns"] for s in streams) / 1e9
    offsets = [s["wall_monotonic_offset_seconds"] for s in streams]
    rows = {r: [] for r in roles}
    for line in (directory / "evidence/resources.jsonl").read_text().splitlines():
        row = json.loads(line)
        wall_start, wall_end, mono_start, mono_end = (
            finite(row, "request_" + key)
            for key in ("start_wall", "end_wall", "start_monotonic", "end_monotonic")
        )
        stamp, cpu, memory = values(row["raw"])
        if (
            not wall_start <= wall_end
            or not mono_start <= mono_end
            or not wall_start - CLOCK_TOLERANCE_SECONDS <= stamp <= wall_end + CLOCK_TOLERANCE_SECONDS
            or max([*offsets, wall_start - mono_start, wall_end - mono_end])
            - min([*offsets, wall_start - mono_start, wall_end - mono_end])
            > CLOCK_TOLERANCE_SECONDS
        ):
            raise MeasurementError("Resource daemon/API/native clocks do not establish the send interval")
        if start <= stamp <= end:
            rows[row["role"]].append((stamp, cpu, memory))
    summaries = {}
    violations = []
    for role, samples in rows.items():
        if len(samples) < 4:
            violations.append(role + ": fewer than three in-window CPU intervals")
            summaries[role] = {"samples": len(samples), "status": "insufficient"}
            continue
        intervals = [(b[0] - a[0], (b[1] - a[1]) / 1e9) for a, b in pairwise(samples)]
        if any(dt <= 0 or cpu < 0 for dt, cpu in intervals):
            raise MeasurementError("Calibration resource intervals are reordered or counters regress")
        elapsed = samples[-1][0] - samples[0][0]
        cpu_seconds = (samples[-1][1] - samples[0][1]) / 1e9
        maximum = max(cpu / dt for dt, cpu in intervals)
        coverage = elapsed / (end - start)
        gap = max(dt for dt, _ in intervals)
        if gap > MAXIMUM_SAMPLE_GAP_SECONDS or coverage < MINIMUM_COVERAGE_FRACTION:
            violations.append(role + ": insufficient in-send resource coverage")
        if role != "resolver" and maximum > HEADROOM_MAXIMUM_CPU_FRACTION:
            violations.append(role + ": provisional infrastructure CPU headroom exceeded")
        summaries[role] = {
            "samples": len(samples),
            "first_daemon_timestamp": samples[0][0],
            "last_daemon_timestamp": samples[-1][0],
            "coverage_fraction": coverage,
            "cpu_seconds": cpu_seconds,
            "cpu_fraction": cpu_seconds / elapsed,
            "maximum_interval_cpu_fraction": maximum,
            "maximum_sample_gap_seconds": gap,
            "sampled_max_memory_usage_bytes": max(s[2] for s in samples),
        }
    if delivery["status"] != "passed":
        violations.append("wire delivery/pacing invalid")
    return {
        "status": "passed" if not violations else "invalid",
        "violations": violations,
        "roles": summaries,
        "thresholds": {
            "maximum_infrastructure_interval_cpu_fraction": HEADROOM_MAXIMUM_CPU_FRACTION,
            "maximum_sample_gap_seconds": MAXIMUM_SAMPLE_GAP_SECONDS,
            "minimum_common_send_window_coverage_fraction": MINIMUM_COVERAGE_FRACTION,
        },
        "interpretation": "provisional sampled infrastructure headroom; resolver saturation allowed",
        "client_cpu_scope": "benign generator plus client tcpdump and supervisors",
        "continuous_affinity": "not-established",
        "exclusive_host_capacity": "not-established",
        "campaign_valid": False,
    }
