"""Execute a short pilot-only pair without treating it as valid scientific measurement."""

from pathlib import Path

from dns_mitigation_lab.config import ProjectConfig
from dns_mitigation_lab.experiments.observations import (
    observe_client_streams,
    observe_quiescent_streams,
    observe_runtime_streams,
    observe_streams,
)
from dns_mitigation_lab.experiments.plans import PlanError
from dns_mitigation_lab.experiments.preflight import prepare_pair, read_pair


def validate_exercise(plan: dict, unit: dict) -> None:
    if plan["stage"] != "pilot" or plan["target_policy"]["mode"] != "isolated-sink":
        raise PlanError("Bounded exercise requires a pilot plan with an isolated lab sink")
    for phase in unit["phases"]:
        for field in ("benign_qps", "duration_seconds"):
            if type(phase[field]) is not int or not 1 <= phase[field] <= 10:
                raise PlanError("Bounded exercise requires configured rates/duration between 1 and 10")
    loaded = unit["phases"][1]
    if type(loaded["attack_qps"]) is not int or not loaded["benign_qps"] < loaded["attack_qps"] <= 10:
        raise PlanError("Bounded exercise requires attack QPS above benign QPS and at most 10")


def exercise_pair(project: ProjectConfig, path: Path, pair_id: str) -> Path:
    plan, unit, _ = read_pair(project, path, pair_id)
    validate_exercise(plan, unit)
    return prepare_pair(project, path, pair_id, activity=observe_streams, purpose="exercise")


def client_check_pair(project: ProjectConfig, path: Path, pair_id: str) -> Path:
    plan, unit, _ = read_pair(project, path, pair_id)
    validate_exercise(plan, unit)
    return prepare_pair(project, path, pair_id, activity=observe_client_streams, purpose="client-check")


def quiescence_check_pair(project: ProjectConfig, path: Path, pair_id: str) -> Path:
    plan, unit, _ = read_pair(project, path, pair_id)
    validate_exercise(plan, unit)
    return prepare_pair(
        project, path, pair_id, activity=observe_quiescent_streams, purpose="quiescence-check"
    )


def runtime_check_pair(project: ProjectConfig, path: Path, pair_id: str) -> Path:
    plan, unit, _ = read_pair(project, path, pair_id)
    validate_exercise(plan, unit)
    if "lab/task-affinity.c" not in plan["input_sha256"] or unit["phases"][0]["duration_seconds"] < 6:
        raise PlanError("Runtime placement check requires the hashed C observer and at least six seconds")
    return prepare_pair(project, path, pair_id, activity=observe_runtime_streams, purpose="runtime-check")
