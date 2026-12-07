"""Rate pilots reject generator ceilings, name-reuse risks and unaligned/overloaded observers."""

import copy
import json
from datetime import UTC, datetime

import pytest

from dns_mitigation_lab.config import load_config, load_experiment_config
from dns_mitigation_lab.experiments.calibration import validate_calibration
from dns_mitigation_lab.experiments.exercise import validate_exercise
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.plans import PlanError
from dns_mitigation_lab.experiments.streams import command
from dns_mitigation_lab.measurements.calibration import REQUIRED_ROLES, assess_calibration
from dns_mitigation_lab.measurements.delivery import delivery
from dns_mitigation_lab.measurements.dnsperf import MeasurementError


@pytest.mark.parametrize("change", [None, "benign", "rows", "stage", "target", "pairing"])
def test_explicit_pilot_preserves_benign_deadlines_original_rows_and_pairing(project, change):
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, "delegation-rate-pilot"))
    assert {u["attack_qps_condition"] for u in plan["schedule"]} == {25, 100, 500, 1000}
    assert plan["repetitions"] >= 5 and not plan["execution_ready"]
    unit = copy.deepcopy(plan["schedule"][0])
    if change == "benign":
        for p in unit["phases"]:
            p["benign_qps"] = 26  # Fifty-owner reuse could precede the native 2s timeout.
    elif change == "rows":
        unit["phases"][1]["attack_qps"] = 1000
        for p in unit["phases"]:
            p["duration_seconds"] = 30
    elif change == "stage":
        plan["stage"] = "study"
    elif change == "target":
        plan["target_policy"]["mode"] = "unlisted-treatment"
    elif change == "pairing":
        unit["phases"][0]["duration_seconds"] = 11
    if change:
        with pytest.raises(PlanError):
            validate_calibration(plan, unit)
    else:
        validate_calibration(plan, unit)
        with pytest.raises(PlanError):
            validate_exercise(plan, unit)


def test_native_pilot_allows_timeout_headroom_without_repeating_the_input_file():
    args = command("172.30.56.4", "attack", 1000, 10, calibration=True)
    assert args[args.index("-q") + 1] == "4000"
    assert args[args.index("-t") + 1] == "2"
    assert args[args.index("-n") + 1] == "1"
    assert args[args.index("-d") + 1] == "/workload/attack.txt"
    with pytest.raises(ValueError):
        command("172.30.56.4", "attack", 1000, 10)


def test_pilot_high_rate_bursts_fail_even_when_total_and_average_match():
    ready = {"wall": 999.9, "monotonic": 99.9}
    result = {
        "status": "completed",
        "returncode": 0,
        "start_wall": 1000,
        "end_wall": 1012,
        "start_monotonic": 100,
        "end_monotonic": 112,
    }
    paced = [round((1000.001 + i / 1000) * 1e9) for i in range(10_000)]
    assert delivery(paced, ready, result, 1000, 10, calibration=True)["status"] == "passed"
    burst = [round((1000.001 + (i // 100) / 10) * 1e9) for i in range(10_000)]
    assert delivery(burst, ready, result, 1000, 10, calibration=True)["status"] == "invalid"


@pytest.mark.parametrize("mode", ["startup", "late-start", "jitter"])
def test_ingress_epoch_keeps_native_startup_separate_from_actual_send_jitter(mode):
    ready = {"wall": 999.9, "monotonic": 99.9}
    result = {
        "status": "completed",
        "returncode": 0,
        "start_wall": 1000,
        "end_wall": 1012,
        "start_monotonic": 100,
        "end_monotonic": 112,
    }
    delay = 0.11 if mode == "late-start" else 0.05
    stamps = [round((1000 + delay + i / 100) * 1e9) for i in range(1000)]
    if mode == "jitter":
        stamps = [t + (20_000_000 if i >= 500 else 0) for i, t in enumerate(stamps)]
    data = delivery(stamps, ready, result, 100, 10, calibration=True)
    assert data["status"] == ("passed" if mode == "startup" else "invalid")
    assert data["native_process_start_ns"] == 1000_000_000_000
    assert data["nominal_window_start_ns"] == stamps[0]
    assert data["first_ingress_delay_seconds"] == pytest.approx(delay)


@pytest.mark.parametrize(
    "change", [None, "infra-cpu", "resolver-cpu", "clock", "stale", "gap", "coverage", "delivery"]
)
def test_headroom_uses_aligned_in_send_intervals_and_keeps_resolver_load_separate(tmp_path, change):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    roles = REQUIRED_ROLES
    rows = []
    times = [0.1 + i * 0.5 for i in range(20)]
    if change == "gap":
        times = [t for t in times if not 3 < t < 5]
    if change == "coverage":
        times = times[:8]
    for role in roles:
        fraction = 0.1
        if change == "infra-cpu" and role == "client":
            fraction = 0.8
        if change == "resolver-cpu" and role == "resolver":
            fraction = 0.95
        for t in times:
            wall = 1000 + t
            read = wall - 0.2 if change == "stale" else wall + 0.001
            rows.append(
                {
                    "role": role,
                    "request_start_wall": wall + (0.1 if change == "clock" else 0),
                    "request_end_wall": wall + 0.002 + (0.1 if change == "clock" else 0),
                    "request_start_monotonic": 100 + t,
                    "request_end_monotonic": 100 + t + 0.002,
                    "raw": {
                        "read": datetime.fromtimestamp(read, UTC).isoformat(),
                        "cpu_stats": {"cpu_usage": {"total_usage": round(t * fraction * 1e9)}},
                        "memory_stats": {"usage": 1000},
                    },
                }
            )
    (evidence / "resources.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    delivery_result = {
        "status": "invalid" if change == "delivery" else "passed",
        "streams": {
            "benign": {
                "nominal_window_start_ns": 1000_000_000_000,
                "nominal_window_end_ns": 1010_000_000_000,
                "wall_monotonic_offset_seconds": 900,
            }
        },
    }
    if change in {"clock", "stale"}:
        with pytest.raises(MeasurementError, match="clocks"):
            assess_calibration(tmp_path, delivery_result, roles)
    else:
        data = assess_calibration(tmp_path, delivery_result, roles)
        assert data["status"] == ("passed" if change in {None, "resolver-cpu"} else "invalid")
        assert not data["campaign_valid"]
        if change == "resolver-cpu":
            assert data["roles"]["resolver"]["cpu_fraction"] == pytest.approx(0.95)


def test_missing_observer_roles_cannot_become_headroom_success(tmp_path):
    with pytest.raises(MeasurementError, match="eight"):
        assess_calibration(tmp_path, {}, {"resolver", "client"})
