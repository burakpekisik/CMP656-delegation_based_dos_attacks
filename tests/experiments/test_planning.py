"""The proposal's repetitions and matched baseline must survive scheduling and missing capabilities."""

import json
import re
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from dns_mitigation_lab.cli import main
from dns_mitigation_lab.config import ConfigError, load_config, load_experiment_config
from dns_mitigation_lab.experiments.planning import build_plan


def plan(project: Path, **changes) -> dict:
    config = load_config(project)
    experiment = replace(load_experiment_config(config, "delegation-cost"), **changes)
    return build_plan(config, experiment, plan_id="p" + "a" * 32)


def test_every_requested_cell_has_five_repetitions_including_unsupported_profiles(project: Path):
    output = plan(project)
    cells = Counter((u["resolver"], u["profile"]) for u in output["schedule"])
    assert len(cells) == 5 * 3
    assert set(cells.values()) == {5}
    for resolver, profile in cells:
        assert {
            u["repetition"]
            for u in output["schedule"]
            if (u["resolver"], u["profile"]) == (resolver, profile)
        } == {1, 2, 3, 4, 5}
    assert output["readiness"]["unsupported_cells"] == [
        {"resolver": "knot-6", "profile": "tightened"},
        {"resolver": "knot-6", "profile": "relaxed"},
    ]
    assert all(
        not u["profile_supported"]
        for u in output["schedule"]
        if u["resolver"] == "knot-6" and u["profile"] != "default"
    )


def test_each_load_has_a_preceding_matched_idle_baseline(project: Path):
    output = plan(project, attack_qps=(10, 100), benign_qps=1, duration_seconds=20)
    for unit in output["schedule"]:
        baseline, loaded = unit["phases"]
        assert (baseline["phase"], loaded["phase"]) == ("idle-baseline", "loaded")
        assert baseline["attack_qps"] == 0
        assert baseline["attack_namespace"] is None
        assert loaded["attack_qps"] == unit["attack_qps_condition"]
        assert baseline["benign_qps"] == loaded["benign_qps"] == 1
        assert baseline["duration_seconds"] == loaded["duration_seconds"] == 20
    assert {u["attack_qps_condition"] for u in output["schedule"]} == {10, 100}


def test_query_namespace_tokens_are_disjoint_dns_labels_across_phases_and_streams(project: Path):
    output = plan(project)
    tokens = [
        phase[key]
        for unit in output["schedule"]
        for phase in unit["phases"]
        for key in ("benign_namespace", "attack_namespace")
        if phase[key] is not None
    ]
    assert len(tokens) == len(set(tokens))
    assert all(re.fullmatch(r"[a-z0-9-]{1,63}", token) for token in tokens)


def condition_order(output: dict) -> list[tuple]:
    return [
        (u["resolver"], u["profile"], u["repetition"], u["attack_qps_condition"]) for u in output["schedule"]
    ]


def test_seed_controls_order_without_changing_conditions_or_baseline_order(project: Path):
    first = plan(project)
    assert first == plan(project)
    path = project / "configs/study.toml"
    path.write_text(path.read_text().replace("seed = 656", "seed = 657"))
    second = plan(project)
    assert condition_order(first) != condition_order(second)
    assert set(condition_order(first)) == set(condition_order(second))


def test_new_attempt_does_not_reuse_run_namespaces(project: Path):
    config = load_config(project)
    experiment = load_experiment_config(config, "delegation-cost")
    first, second = build_plan(config, experiment), build_plan(config, experiment)
    assert first["plan_id"] != second["plan_id"]
    assert condition_order(first) == condition_order(second)
    assert {p["run_id"] for u in first["schedule"] for p in u["phases"]}.isdisjoint(
        p["run_id"] for u in second["schedule"] for p in u["phases"]
    )


def test_missing_workload_is_unknown_and_supported_complete_selection_still_cannot_execute(project: Path):
    draft = plan(project)
    assert set(draft["readiness"]["uncalibrated_workload_fields"]) == {
        "attack_qps",
        "benign_qps",
        "duration_seconds",
    }
    for unit in draft["schedule"]:
        assert unit["attack_qps_condition"] is None
        for phase in unit["phases"]:
            assert phase["benign_qps"] is None
            assert phase["duration_seconds"] is None
            assert phase["status"] == "planned"
            if phase["phase"] == "loaded":
                assert phase["attack_qps"] is None
    ready_inputs = plan(project, resolvers=("powerdns",), attack_qps=(10,), benign_qps=1, duration_seconds=20)
    assert not ready_inputs["execution_ready"]
    assert not ready_inputs["readiness"]["uncalibrated_workload_fields"]
    assert not ready_inputs["readiness"]["unsupported_cells"]
    assert ready_inputs["readiness"]["pending_methodology"]
    assert ready_inputs["readiness"]["unimplemented"]
    assert ready_inputs["proposal_coverage"]["missing_resolvers"] == [
        "bind-9.18",
        "bind-9.20",
        "knot-6",
        "unbound",
    ]


def test_exploratory_profile_subset_is_visible_as_incomplete_proposal_coverage(project: Path):
    output = plan(project, profiles=("default",))
    assert output["proposal_coverage"]["missing_profiles"] == ["relaxed", "tightened"]
    assert not output["execution_ready"]


def test_planning_records_exact_pins_and_changed_input_hash_without_creating_data(project: Path):
    first = plan(project)
    assert "@sha256:" in first["upstream"]["image"]
    assert all("@sha256:" in r["image"] for r in first["resolvers"].values())
    path = project / "configs/experiments/delegation-cost.toml"
    path.write_text(path.read_text() + "\n# audited draft\n")
    second = plan(project)
    assert (
        first["input_sha256"]["configs/experiments/delegation-cost.toml"]
        != second["input_sha256"]["configs/experiments/delegation-cost.toml"]
    )
    assert not (project / "data").exists()
    assert not (project / "reports").exists()


def test_cli_planning_uses_no_lab_execution(project: Path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("Planning must not execute the lab")

    monkeypatch.setattr("dns_mitigation_lab.cli.smoke", forbidden)
    monkeypatch.setattr("dns_mitigation_lab.cli.prepare", forbidden)
    monkeypatch.chdir(project.parent)
    assert main(["experiment", "plan", "--root", str(project)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "planned"
    assert not output["execution_ready"]


@pytest.mark.parametrize("repetitions", ["4", "true", "5.5"])
def test_planner_cannot_bypass_proposal_minimum_repeats(project: Path, repetitions: str):
    path = project / "configs/study.toml"
    path.write_text(path.read_text().replace("repetitions = 5", f"repetitions = {repetitions}"))
    with pytest.raises(ConfigError, match="repetitions"):
        plan(project)


@pytest.mark.parametrize(
    "old,new",
    [
        ('profiles = ["default", "tightened", "relaxed"]', 'profiles = ["default", "default"]'),
        (
            'resolvers = ["bind-9.18", "bind-9.20", "unbound", "knot-6", "powerdns"]',
            'resolvers = ["external"]',
        ),
        ('stage = "pilot"', 'stage = "smoke"'),
        ('scenario = "nrdelegation-reproduction"', 'scenario = "unknown"'),
    ],
)
def test_invalid_matrix_is_rejected_before_planning(project: Path, old: str, new: str):
    path = project / "configs/experiments/delegation-cost.toml"
    path.write_text(path.read_text().replace(old, new))
    with pytest.raises(ConfigError):
        plan(project)


@pytest.mark.parametrize(
    "contents",
    [
        "attack_qps = []",
        "attack_qps = [0]",
        "attack_qps = [true]",
        "attack_qps = [1.5]",
        "attack_qps = [10, 10]",
        'attack_qps = "10"',
        "benign_qps = false",
        "duration_seconds = 0",
        "attack_qps = [10]\nbenign_qps = 10",
        "typo_qps = 10",
    ],
)
def test_invalid_calibration_does_not_silently_change_experiment(project: Path, contents: str):
    path = project / "configs/experiments/delegation-cost.toml"
    path.write_text(path.read_text() + contents + "\n")
    with pytest.raises(ConfigError):
        plan(project)


def test_experiment_id_cannot_escape_the_config_directory(project: Path, capsys):
    assert main(["experiment", "plan", "--root", str(project), "--experiment", "../../study"]) == 2
    assert "Configuration error:" in capsys.readouterr().err


def test_passes_appear_in_phases_only_for_multi_pass_experiments(project: Path):
    assert all("passes" not in p for u in plan(project)["schedule"] for p in u["phases"])
    config = load_config(project)
    sixty = load_experiment_config(config, "delegation-sixty-study")
    assert sixty.passes == 6 and sixty.duration_seconds == 60
    built = build_plan(config, sixty, plan_id="p" + "b" * 32)
    assert all(
        p["passes"] == 6 and p["duration_seconds"] == 60 for u in built["schedule"] for p in u["phases"]
    )
    assert load_experiment_config(config, "delegation-study").passes == 1
