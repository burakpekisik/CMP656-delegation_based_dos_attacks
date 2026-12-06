"""Profile/arm pilots retain all repetitions and explicit unsupported Knot interventions."""

from collections import Counter

import pytest

from dns_mitigation_lab.config import load_config, load_experiment_config
from dns_mitigation_lab.experiments.calibration import validate_calibration
from dns_mitigation_lab.experiments.planning import build_plan


@pytest.mark.parametrize(
    "experiment,mode",
    [("delegation-profile-pilot", "unsigned"), ("delegation-signed-profile-pilot", "owned-signed")],
)
def test_profile_arm_matrix_keeps_native_capabilities_and_five_planned_repetitions(project, experiment, mode):
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, experiment))
    assert plan["dnssec_policy"] == {"mode": mode}
    assert plan["target_policy"]["mode"] == "isolated-sink"
    assert len(plan["schedule"]) == 300
    supported = [u for u in plan["schedule"] if u["profile_supported"]]
    assert len(supported) == 260
    cells = Counter((u["resolver"], u["profile"], u["attack_qps_condition"]) for u in supported)
    assert len(cells) == 13 * 4 and set(cells.values()) == {5}
    assert all(
        u["resolver"] == "knot-6" and u["profile"] != "default"
        for u in plan["schedule"]
        if not u["profile_supported"]
    )
    assert not plan["execution_ready"]
    for unit in supported:
        validate_calibration(plan, unit)
