"""Execution bounds, strict plan inputs and native worker interruption without DNS traffic."""

import json
import os
import subprocess
import sys
import time

import pytest

from dns_mitigation_lab.config import load_config, load_experiment_config
from dns_mitigation_lab.experiments.exercise import validate_exercise
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.plans import PlanError, validated_phase
from dns_mitigation_lab.experiments.streams import RUNNER, command, overlap
from dns_mitigation_lab.lab.smoke import LabError


def test_exercise_keeps_study_readiness_false_and_matched_baseline(project):
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, "delegation-exercise"))
    assert not plan["execution_ready"]
    assert plan["stage"] == "pilot" and plan["repetitions"] >= 5
    for unit in plan["schedule"]:
        validate_exercise(plan, unit)
        baseline, loaded = unit["phases"]
        assert baseline["benign_qps"] == loaded["benign_qps"] == 1
        assert baseline["attack_qps"] == 0 and loaded["attack_qps"] == 2
        assert baseline["duration_seconds"] == loaded["duration_seconds"] == 3


@pytest.mark.parametrize("mutation", ["stage", "target", "rate", "duration", "uncalibrated"])
def test_unbounded_or_unknown_conditions_never_reach_execution(project, mutation):
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, "delegation-exercise"))
    unit = plan["schedule"][0]
    if mutation == "stage":
        plan["stage"] = "study"
    elif mutation == "target":
        plan["target_policy"]["mode"] = "original-loopback"
    elif mutation == "rate":
        unit["phases"][1]["attack_qps"] = 11
    elif mutation == "duration":
        unit["phases"][0]["duration_seconds"] = 11
    else:
        unit["phases"][0]["benign_qps"] = None
    with pytest.raises(PlanError):
        validate_exercise(plan, unit)


@pytest.mark.parametrize("field,value", [("benign_qps", 2), ("duration_seconds", 1), ("attack_qps", True)])
def test_phase_rates_cannot_override_hashed_configuration(project, field, value):
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, "delegation-exercise"))
    phase = plan["schedule"][0]["phases"][1]
    phase[field] = value
    path = project / "plan.json"
    path.write_text(json.dumps(plan))
    with pytest.raises(PlanError, match="workload parameters"):
        validated_phase(config, path, phase["run_id"])


def result(start=10.0, end=13.0):
    return {
        "status": "completed",
        "returncode": 0,
        "start_monotonic": start,
        "end_monotonic": end,
        "child_cpus": [2],
        "expected_cpus": [2],
    }


def test_process_overlap_is_explicit_and_does_not_claim_wire_timing():
    timing = overlap({"attack": result(), "benign": result(10.01, 13.01)}, 3)
    assert timing["process_overlap_seconds"] == pytest.approx(2.99)
    assert timing["start_skew_seconds"] == pytest.approx(0.01)
    assert overlap({"benign": result()}, 3)["process_overlap_seconds"] is None
    with pytest.raises(LabError, match="start gate"):
        overlap({"benign": result()}, 3, start_at=11)
    with pytest.raises(LabError, match="start gate"):
        overlap({"benign": result()}, 3, start_at=9)
    with pytest.raises(LabError, match="overlap"):
        overlap({"attack": result(), "benign": result(11, 14)}, 3)
    bad = result()
    bad["child_cpus"] = [3]
    with pytest.raises(LabError, match="affinity"):
        overlap({"benign": bad}, 3)
    bad = result()
    bad["returncode"] = 1
    with pytest.raises(LabError, match="dnsperf failed"):
        overlap({"benign": bad}, 3)


def test_native_commands_use_separate_full_files_and_explicit_udp_rate_limits():
    for stream in ("benign", "attack"):
        args = command("172.30.56.4", stream, 2, 3)
        assert args[args.index("-d") + 1] == f"/workload/{stream}.txt"
        assert args[args.index("-m") + 1] == "udp"
        assert args[args.index("-Q") + 1] == "2"
    with pytest.raises(ValueError):
        command("172.30.56.4", "attack", 11, 3)


def wait(path):
    deadline = time.monotonic() + 5
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"Worker did not produce {path}")
        time.sleep(0.01)
    return json.loads(path.read_text())


@pytest.mark.parametrize("failure", ["cancel", "timeout", "exit"])
@pytest.mark.skipif(not hasattr(os, "sched_getaffinity"), reason="Native worker affinity uses Linux")
def test_real_worker_terminates_children_and_retains_terminal_evidence_without_dns(tmp_path, failure):
    folder = tmp_path / "benign"
    folder.mkdir()
    cpu = min(os.sched_getaffinity(0))
    spec = {
        "cpu": cpu,
        "deadline_seconds": 0.15,
        "command": [
            sys.executable,
            "-c",
            "raise SystemExit(7)" if failure == "exit" else "import time; time.sleep(5)",
        ],
    }
    (folder / "command.json").write_text(json.dumps(spec))

    def pin():
        os.sched_setaffinity(0, {cpu})

    process = subprocess.Popen([sys.executable, "-c", RUNNER, str(tmp_path), "benign"], preexec_fn=pin)
    try:
        ready = wait(folder / "ready.json")
        assert not (folder / "result.json").exists()
        (tmp_path / "gate.json").write_text(json.dumps({"start_at": ready["monotonic"] + 0.02}))
        if failure == "cancel":
            time.sleep(0.08)
            (tmp_path / "cancel").touch()
        data = wait(folder / "result.json")
        process.wait(timeout=2)
        assert data["status"] == ("cancelled" if failure == "cancel" else "failed")
        if failure == "exit":
            assert data["returncode"] == 7
        else:
            with pytest.raises(ProcessLookupError):
                os.kill(data["child_pid"], 0)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=2)
