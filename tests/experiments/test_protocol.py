"""A complete short-window matrix needs actual immutable capacity evidence for every native arm."""

import copy
import json
from pathlib import Path
from shutil import copy2

import pytest

from dns_mitigation_lab.config import load_config, load_upstream_config, target_policy
from dns_mitigation_lab.experiments import protocol as module
from dns_mitigation_lab.measurements.calibration import REQUIRED_ROLES
from dns_mitigation_lab.provenance import checked_source_inventory


@pytest.fixture
def capacity_matrix(project, tmp_path):
    """Synthetic archive joins test protocol logic; they are not native DNS measurements."""
    root = Path(__file__).resolve().parents[2]
    for name in ("lab/compose.yaml", "lab/task-affinity.c", "pyproject.toml", "uv.lock"):
        target = project / name
        target.parent.mkdir(parents=True, exist_ok=True)
        copy2(root / name, target)
    config = load_config(project)
    recipe, required, parameters = module.recipe_state(config)
    paths = []
    for index, cell in enumerate(required):
        raw = tmp_path / "synthetic-raw" / f"attempt-{index}"
        derived = tmp_path / "synthetic-derived" / f"analysis-{index}"
        raw.mkdir(parents=True)
        derived.mkdir(parents=True)
        attempt = {
            "stage": "pilot",
            "upstream": load_upstream_config(config),
            "target_policy": target_policy(config, "isolated-sink"),
            "dnssec_policy": {"mode": cell["mode"]},
        }
        (raw / "attempt-plan.json").write_text(json.dumps(attempt))
        roles = [
            "resolver",
            "attack-client",
            "client",
            "root",
            "authority",
            "capture",
            "sink",
            "sink-capture",
        ]
        placement = {
            r: {"cpu": i * 2, "package": 0, "core": i, "siblings": f"{i * 2}-{i * 2 + 1}"}
            for i, r in enumerate(roles)
        }
        (raw / "summary.json").write_text(json.dumps({"placement": placement}))
        (raw / "docker-host-topology.json").write_text(
            json.dumps({"synthetic": True, "allowed": list(range(16))})
        )
        native = copy.deepcopy(recipe["resolvers"][cell["resolver"]])
        native["profile"] = cell["profile"]
        native.update(cpu=0, cpu_pinning=True, workers=1, process_user="synthetic-user")
        if cell["resolver"] == "knot-6":
            native["manager_version"] = "6.5.1"
        native["native_limits"] = {k: {"value": v} for k, v in native["profiles"][cell["profile"]].items()}
        phases = []
        for name in ("idle-baseline", "loaded"):
            evidence = raw / name / "evidence"
            evidence.mkdir(parents=True)
            (evidence / "resources.engine.json").write_text(
                json.dumps(
                    {
                        "accounting_host": {"KernelVersion": "synthetic-kernel"},
                        "server": {
                            k: "synthetic"
                            for k in ("Version", "ApiVersion", "Os", "Arch", "KernelVersion", "GitCommit")
                        },
                    }
                )
            )
            streams = {
                role: {
                    "requested_qps": parameters[role + "_qps"],
                    "nominal_duration_seconds": parameters["duration_seconds"],
                }
                for role in ("benign", *(["attack"] if name == "loaded" else []))
            }
            phases.append(
                {
                    "phase": name,
                    "native": native,
                    "delivery": {"streams": streams},
                    "calibration": {"status": "passed"},
                    "quiescence": {"status": "passed"},
                    "dnssec": {"status": "passed"},
                    "resources": {"roles": {r: {} for r in REQUIRED_ROLES}},
                }
            )
        report = {
            "status": "completed",
            "kind": "rate-pilot-pair-analysis",
            "raw_run_id": raw.name,
            "campaign_valid": False,
            "bounded_delivery_valid": True,
            "dnssec_policy": {"mode": cell["mode"]},
            "selection": {
                "resolver": cell["resolver"],
                "profile": cell["profile"],
                "scenario": "nrdelegation-reproduction",
            },
            "phases": phases,
        }
        (derived / "analysis.json").write_text(json.dumps(report))
        manifest = {
            "status": "completed",
            "kind": "derived-analysis-manifest",
            "source_verification": module.SOURCE_VERIFICATION,
            "raw_evidence": str(raw),
            "analysis_sha256": module.digest(derived / "analysis.json"),
            "raw_input_sha256": module.inventory(raw),
            "analysis_source_sha256": checked_source_inventory(),
        }
        (derived / "manifest.json").write_text(json.dumps(manifest))
        paths.append(derived)
    return config, paths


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
