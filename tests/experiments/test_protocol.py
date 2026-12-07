"""A complete short-window matrix needs actual immutable capacity evidence for every native arm."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments import protocol as module


def rewrite_report(path, mutate):
    report = json.loads((path / "analysis.json").read_text())
    mutate(report)
    (path / "analysis.json").write_text(json.dumps(report))
    manifest = json.loads((path / "manifest.json").read_text())
    manifest["analysis_sha256"] = module.digest(path / "analysis.json")
    (path / "manifest.json").write_text(json.dumps(manifest))


def test_missing_capacity_is_draft_and_does_not_run_dns(project, monkeypatch):
    monkeypatch.setattr(
        "subprocess.run", lambda *a, **k: pytest.fail("Protocol planning must not start a process")
    )
    result = module.build_protocol(load_config(project), [])
    assert result["status"] == "draft" and not result["execution_ready"]
    assert len(result["missing_capacity_cells"]) == 26
    assert result["required_campaign_pairs"] == 130
    assert result["repetitions"] == 5 and not result["campaign_complete"]
    assert result["boundaries"]["quiescence"].endswith("not full future drain")
    result["boundaries"]["quiescence"] = "caller mutation"
    assert module.build_protocol(load_config(project), [])["boundaries"]["quiescence"].endswith(
        "not full future drain"
    )


def test_complete_matrix_freezes_protocol_but_not_campaign_completion(capacity_matrix):
    config, paths = capacity_matrix
    result = module.build_protocol(config, paths)
    assert result["execution_ready"] and result["status"] == "frozen"
    assert not result["missing_capacity_cells"] and not result["campaign_complete"]
    assert len(result["unavailable_cells"]) == 4
    output = module.write_protocol(config, paths)
    assert module.load_frozen_protocol(config, output)["protocol_id"] == result["protocol_id"]
    before = module.inventory(output)
    with pytest.raises(module.ProtocolError, match="exists"):
        module.write_protocol(config, paths, output)
    assert module.inventory(output) == before


def test_one_missing_arm_profile_cannot_borrow_another_cells_pilot(capacity_matrix):
    config, paths = capacity_matrix
    result = module.build_protocol(config, paths[:-1])
    assert len(result["missing_capacity_cells"]) == 1 and not result["execution_ready"]
    with pytest.raises(module.ProtocolError, match="more than once"):
        module.build_protocol(config, [*paths, paths[0]])
    output = module.write_protocol(config, paths[:-1])
    with pytest.raises(module.ProtocolError, match="draft"):
        module.load_frozen_protocol(config, output)


@pytest.mark.parametrize(
    "change", ["pacing", "headroom", "quiescence", "dnssec", "resources", "native", "parameters"]
)
def test_ineligible_completed_analysis_keeps_its_capacity_cell_missing(capacity_matrix, change):
    config, paths = capacity_matrix

    def mutate(report):
        phase = report["phases"][1]
        if change == "pacing":
            report["bounded_delivery_valid"] = False
        elif change in {"headroom", "quiescence", "dnssec"}:
            phase["calibration" if change == "headroom" else change]["status"] = "invalid"
        elif change == "resources":
            phase["resources"]["roles"].pop("sink")
        elif change == "native":
            for item in report["phases"]:
                item["native"]["image"] = "foreign:latest"
        elif change == "parameters":
            phase["delivery"]["streams"]["attack"]["requested_qps"] = 25

    rewrite_report(paths[0], mutate)
    result = module.build_protocol(config, paths)
    assert len(result["missing_capacity_cells"]) == 1
    assert result["capacity_evidence"][0]["reasons"]


@pytest.mark.parametrize("change", ["stale", "missing"])
def test_parser_identity_needs_current_complete_core_inventory(capacity_matrix, change):
    config, paths = capacity_matrix
    path = paths[0] / "manifest.json"
    manifest = json.loads(path.read_text())
    if change == "stale":
        manifest["analysis_source_sha256"]["measurements/client.py"] = "changed"
    else:
        manifest["analysis_source_sha256"].pop("measurements/client.py")
    path.write_text(json.dumps(manifest))
    result = module.build_protocol(config, paths)
    assert not result["execution_ready"]
    assert "reanalyze" in result["capacity_evidence"][0]["reasons"][0]


@pytest.mark.parametrize("change", ["raw", "report", "symlink"])
def test_raw_or_derived_integrity_failure_is_not_silently_skipped(capacity_matrix, tmp_path, change):
    config, paths = capacity_matrix
    manifest = json.loads((paths[0] / "manifest.json").read_text())
    raw = Path(manifest["raw_evidence"])
    if change == "raw":
        (raw / "extra.txt").write_text("late raw edit")
    elif change == "report":
        (paths[0] / "analysis.json").write_text("{}")
    else:
        (raw / "foreign").symlink_to(tmp_path / "configs")
    with pytest.raises(module.ProtocolError):
        module.build_protocol(config, paths)


def test_frozen_recipe_stales_after_config_or_evidence_changes(capacity_matrix):
    config, paths = capacity_matrix
    output = module.write_protocol(config, paths)
    path = config.root / "configs/study.toml"
    path.write_text(path.read_text().replace("seed = 656", "seed = 657"))
    with pytest.raises(module.ProtocolError, match="stale"):
        module.load_frozen_protocol(load_config(config.root), output)
    with pytest.raises(module.ProtocolError, match="reload"):
        module.build_protocol(config, paths)


def test_partial_publication_or_output_in_raw_is_rejected(capacity_matrix):
    config, paths = capacity_matrix
    with pytest.raises(module.ProtocolError, match="study processed"):
        module.write_protocol(config, paths, config.root / "data/study/raw/protocol")
    output = module.write_protocol(config, paths)
    (output / "manifest.json").unlink()
    with pytest.raises(module.ProtocolError):
        module.load_frozen_protocol(config, output)


@pytest.mark.parametrize("change", ["paired-host", "matrix-host", "paired-worker"])
def test_capacity_environments_and_native_workers_cannot_change_silently(capacity_matrix, change):
    config, paths = capacity_matrix
    if change == "paired-worker":
        rewrite_report(paths[0], lambda r: r["phases"][1]["native"].update(workers=2))
    else:
        manifest = json.loads((paths[0] / "manifest.json").read_text())
        raw = Path(manifest["raw_evidence"])
        for phase in ["loaded"] if change == "paired-host" else ["idle-baseline", "loaded"]:
            path = raw / phase / "evidence/resources.engine.json"
            data = json.loads(path.read_text())
            data["server"]["KernelVersion"] = "different-kernel"
            path.write_text(json.dumps(data))
        manifest["raw_input_sha256"] = module.inventory(raw)
        (paths[0] / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(module.ProtocolError, match="different"):
        module.build_protocol(config, paths)


def test_changed_evidence_during_publication_leaves_no_completed_manifest(capacity_matrix, monkeypatch):
    config, paths = capacity_matrix
    original = module.build_protocol
    calls = 0

    def build(*args):
        nonlocal calls
        result = original(*args)
        calls += 1
        if calls == 1:
            rewrite_report(paths[0], lambda r: r.update(bounded_delivery_valid=False))
        return result

    monkeypatch.setattr(module, "build_protocol", build)
    output = config.root / "data/study/processed/interrupted-publication"
    with pytest.raises(module.ProtocolError, match="changed"):
        module.write_protocol(config, paths, output)
    assert (output / "protocol.json").exists() and not (output / "manifest.json").exists()


def test_cli_writes_an_explicit_draft_without_capacity_or_dns(project, capsys):
    from dns_mitigation_lab.cli import main

    assert main(["experiment", "protocol", "--root", str(project)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "draft" and result["missing_capacity_cells"] == 26


def test_frozen_runtime_inputs_and_dependency_lock_cannot_be_changed(capacity_matrix):
    config, paths = capacity_matrix
    output = module.write_protocol(config, paths)
    path = config.root / "uv.lock"
    path.write_text(path.read_text() + "\n# changed runtime lock\n")
    with pytest.raises(module.ProtocolError, match="stale"):
        module.load_frozen_protocol(config, output)
    path.unlink()
    draft = module.build_protocol(config, paths)
    assert draft["missing_runtime_inputs"] == ["uv.lock"] and not draft["execution_ready"]


def test_knot_source_extension_arm_has_six_cells_and_leaves_the_study_contract_intact(project):
    config = load_config(project)
    _, study_cells, _ = module.recipe_state(config)
    _, extension_cells, parameters = module.recipe_state(config, "knot-src-extension")
    assert len(study_cells) == 26 and all(c["resolver"] != "knot-6-src" for c in study_cells)
    assert {(c["mode"], c["profile"]) for c in extension_cells} == {
        (mode, profile)
        for mode in ("unsigned", "owned-signed")
        for profile in ("default", "tightened", "relaxed")
    }
    assert {c["resolver"] for c in extension_cells} == {"knot-6-src"}
    assert parameters["attack_qps"] == 1000 and parameters["duration_seconds"] == 10


def test_knot_source_extension_protocol_is_a_separate_draft_kind_with_lab_build_disclosure(project):
    config = load_config(project)
    result = module.build_protocol(config, [], "knot-src-extension")
    assert result["kind"] == "mitigation-cost-extension-protocol" and result["status"] == "draft"
    assert len(result["missing_capacity_cells"]) == 6 and result["unavailable_cells"] == []
    assert "not factory binaries" in result["boundaries"]["knot"]
    assert "configs/resolvers/knot-6-src.toml" in result["input_sha256"]
    assert "configs/resolvers/bind-9.18.toml" not in result["input_sha256"]
    study = module.build_protocol(config, [])
    assert study["kind"] == "mitigation-cost-protocol" and len(study["missing_capacity_cells"]) == 26
    assert "configs/resolvers/knot-6-src.toml" not in study["input_sha256"]


def test_historical_bind_arm_has_five_cells_and_records_the_unmeasurable_unsigned_9162(project):
    config = load_config(project)
    _, cells, _ = module.recipe_state(config, "bind-916-controls")
    assert len(cells) == 5
    assert {(c["resolver"], c["mode"]) for c in cells} == {
        ("bind-9.16.6", "unsigned"),
        ("bind-9.16.33", "unsigned"),
        ("bind-9.16.2", "owned-signed"),
        ("bind-9.16.6", "owned-signed"),
        ("bind-9.16.33", "owned-signed"),
    }
    draft = module.build_protocol(config, [], "bind-916-controls")
    assert draft["kind"] == "mitigation-cost-historical-protocol" and draft["required_campaign_pairs"] == 25
    assert draft["unavailable_cells"][0]["resolver"] == "bind-9.16.2"
    assert "late-reply ICMP" in draft["boundaries"]["bind"]


def test_original_loopback_arm_has_thirteen_unsigned_cells_and_no_sink_policy(project):
    config = load_config(project)
    _, cells, _ = module.recipe_state(config, "original-loopback")
    assert len(cells) == 13 and {c["mode"] for c in cells} == {"unsigned"}
    assert {c["resolver"] for c in cells} == {"bind-9.18", "bind-9.20", "unbound", "knot-6", "powerdns"}
    draft = module.build_protocol(config, [], "original-loopback")
    assert draft["kind"] == "mitigation-cost-loopback-protocol"
    assert draft["required_campaign_pairs"] == 65
    assert draft["target_policy"]["mode"] == "original-loopback"
    assert draft["target_policy"]["sink_address"] is None
    assert "loopback_kernel" in draft["validity_policy"] and "sink_kernel" not in draft["validity_policy"]
    assert "sink-capture" not in draft["validity_policy"]["resources"]["roles"]
    assert {c["profile"] for c in draft["unavailable_cells"]} == {"tightened", "relaxed"}


def test_sixty_second_arm_declares_six_passes_and_keeps_single_pass_recipes_unchanged(project):
    config = load_config(project)
    recipe, cells, parameters = module.recipe_state(config, "sixty-second-sensitivity")
    assert len(cells) == 13 and parameters["duration_seconds"] == 60
    assert recipe["experiments"]["delegation-sixty-study"]["passes"] == 6
    main_recipe, _, _ = module.recipe_state(config)
    assert all("passes" not in item for item in main_recipe["experiments"].values())
    draft = module.build_protocol(config, [], "sixty-second-sensitivity")
    assert draft["kind"] == "mitigation-cost-sensitivity-protocol"
    assert draft["required_campaign_pairs"] == 65
    assert "six passes" in draft["boundaries"]["duration"]
