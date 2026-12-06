"""Unsigned and owned-signed treatments cannot be relabeled or executed through the wrong path."""

import json

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_experiment_config
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.plans import PlanError, validated_phase
from dns_mitigation_lab.experiments.preflight import prepare_pair


def test_explicit_dnssec_arm_is_hashed_and_bound_to_planned_phase(project, tmp_path):
    config = load_config(project)
    experiment = load_experiment_config(config, "delegation-signed-rate-pilot")
    plan = build_plan(config, experiment)
    assert plan["dnssec_policy"] == {"mode": "owned-signed"}
    assert "configs/experiments/delegation-signed-rate-pilot.toml" in plan["input_sha256"]
    path = tmp_path / "plan.json"
    run = plan["schedule"][0]["phases"][0]["run_id"]
    path.write_text(json.dumps(plan))
    validated_phase(config, path, run)
    plan["dnssec_policy"] = {"mode": "unsigned"}
    path.write_text(json.dumps(plan))
    with pytest.raises(PlanError, match="DNSSEC"):
        validated_phase(config, path, run)


def test_unknown_dnssec_mode_cannot_silently_become_unsigned(project):
    path = project / "configs/experiments/delegation-signed-rate-pilot.toml"
    path.write_text(path.read_text().replace('dnssec_mode = "owned-signed"', 'dnssec_mode = "automatic"'))
    with pytest.raises(ConfigError):
        load_experiment_config(load_config(project), "delegation-signed-rate-pilot")


@pytest.mark.parametrize(
    "signed,purpose,hook",
    [
        (True, "preflight", False),
        (True, "signed-rate-calibration", False),
        (False, "signed-rate-calibration", True),
        (False, "rate-calibration", True),
    ],
)
def test_wrong_signed_execution_path_fails_before_creating_an_attempt(
    project, tmp_path, signed, purpose, hook
):
    (project / "lab").mkdir()
    (project / "lab/compose.yaml").write_text("# No execution reaches this fixture\n")
    config = load_config(project)
    experiment = load_experiment_config(
        config, "delegation-signed-rate-pilot" if signed else "delegation-rate-pilot"
    )
    plan = build_plan(config, experiment)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    with pytest.raises(PlanError, match="Signed execution"):
        prepare_pair(
            config,
            path,
            plan["schedule"][0]["pair_id"],
            purpose=purpose,
            zone_preparer=(lambda *a: None) if hook else None,
        )
    assert not (project / "data").exists()
