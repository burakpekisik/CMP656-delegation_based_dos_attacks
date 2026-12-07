"""Explicit uninstrumented rate-ladder pilot; never a completed scientific campaign."""

from pathlib import Path

from dns_mitigation_lab.config import ProjectConfig
from dns_mitigation_lab.experiments.observations import observe_streams
from dns_mitigation_lab.experiments.plans import PlanError
from dns_mitigation_lab.experiments.preflight import prepare_pair, read_pair
from dns_mitigation_lab.workloads.dnssec import sign_workload_zones
from dns_mitigation_lab.workloads.pacing import stream_limit


def validate_calibration(plan: dict, unit: dict, *, expected_stage="pilot") -> None:
    if (
        expected_stage not in {"pilot", "study"}
        or plan["stage"] != expected_stage
        or plan["target_policy"]["mode"] not in ("isolated-sink", "original-loopback")
    ):
        raise PlanError(
            "Controlled rate execution requires its explicit stage and a lab-owned target treatment"
        )
    baseline, loaded = unit["phases"]
    if (
        baseline["phase"] != "idle-baseline"
        or loaded["phase"] != "loaded"
        or baseline["attack_qps"] != 0
        or baseline["benign_qps"] != loaded["benign_qps"]
        or baseline["duration_seconds"] != loaded["duration_seconds"]
    ):
        raise PlanError("Calibration requires a matched ordered baseline/load pair")
    try:
        for phase in unit["phases"]:
            stream_limit(
                "benign",
                phase["benign_qps"],
                phase["duration_seconds"],
                calibration=True,
                passes=phase.get("passes", 1),
            )
        stream_limit(
            "attack",
            loaded["attack_qps"],
            loaded["duration_seconds"],
            calibration=True,
            passes=loaded.get("passes", 1),
        )
        if loaded["attack_qps"] <= loaded["benign_qps"]:
            raise ValueError("Attack rate must exceed benign rate")
    except ValueError as exc:
        raise PlanError(str(exc)) from exc


def observe_calibration(context: dict) -> dict:
    return observe_streams({**context, "calibration": True}, check_quiescence=True)


def calibration_pair(project: ProjectConfig, path: Path, pair_id: str) -> Path:
    plan, unit, _ = read_pair(project, path, pair_id)
    validate_calibration(plan, unit)
    if plan["dnssec_policy"]["mode"] == "owned-signed":
        return prepare_pair(
            project,
            path,
            pair_id,
            activity=observe_calibration,
            purpose="signed-rate-calibration",
            zone_preparer=sign_workload_zones,
        )
    return prepare_pair(project, path, pair_id, activity=observe_calibration, purpose="rate-calibration")
