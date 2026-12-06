"""Synthetic archive joins exercise publication integrity without creating DNS measurements."""

import hashlib
import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments import aggregation as module
from dns_mitigation_lab.experiments.campaign import (
    CampaignError,
    CampaignSession,
    campaign_state,
    register_campaign,
)
from dns_mitigation_lab.experiments.protocol import SOURCE_VERIFICATION, digest, inventory, write_protocol
from dns_mitigation_lab.provenance import checked_source_inventory


@pytest.fixture
def synthetic_campaign(capacity_matrix, synthetic_metric_phase, tmp_path):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    with CampaignSession(project, directory) as session:
        spec = session.begin_next()
        entry = session.schedule["units"][spec["sequence"]]
        native = b"synthetic native kernel stdout; not a measurement\n"
        reference = {
            "synthetic": True,
            "origin_attempt_id": spec["attempt_id"],
            "origin_phase_run_id": spec["attempt_id"] + "-u000001-b",
            "native_stdout_sha256": hashlib.sha256(native).hexdigest(),
        }
        event = session._event("kernel-bound", reference=reference)
        raw = Path(spec["raw"])
        for name in ("idle-baseline", "loaded"):
            (raw / name).mkdir(parents=True)
            (raw / name / "summary.json").write_text(
                json.dumps({"study_preparation": {"binding_event": event}})
            )
        (raw / "idle-baseline/sink-kernel").mkdir()
        (raw / "idle-baseline/sink-kernel/01.stdout").write_bytes(native)
        phases = [synthetic_metric_phase(name) for name in ("idle-baseline", "loaded")]
        report = {
            "status": "completed",
            "kind": "study-pair-analysis",
            "campaign_valid": True,
            "campaign_id": session.manifest["campaign_id"],
            "protocol_id": session.protocol["protocol_id"],
            "raw_run_id": spec["run_id"],
            "dnssec_policy": {"mode": entry["mode"]},
            "selection": {k: entry[k] for k in ("resolver", "profile", "repetition", "scenario")},
            "study_validity": {
                "status": "passed",
                "kernel_reference": reference,
                "kernel_binding_event_sha256": event["sha256"],
            },
            "phases": phases,
        }
        output = tmp_path / "synthetic-analysis"
        output.mkdir()
        (output / "analysis.json").write_text(json.dumps(report))
        manifest = {
            "status": "completed",
            "analysis_sha256": digest(output / "analysis.json"),
            "raw_evidence": str(raw),
            "raw_input_sha256": inventory(raw),
            "analysis_source_sha256": checked_source_inventory(),
            "source_verification": SOURCE_VERIFICATION,
            "runtime": {"python": "synthetic", "dnspython": "synthetic"},
        }
        (output / "manifest.json").write_text(json.dumps(manifest))
        session.finish(spec, {"status": "valid", "analysis": str(output), "cleanup_verified": True})
    return project, directory, raw, output


def test_partial_campaign_publishes_one_pair_and_explicit_missing_repetitions(synthetic_campaign):
    project, directory, raw, analysis = synthetic_campaign
    before = inventory(raw)
    output = module.aggregate_campaign(project, directory)
    report = json.loads((output / "aggregate.json").read_text())
    manifest = json.loads((output / "manifest.json").read_text())
    assert report["status"] == "incomplete" and report["campaign_complete"] is False
    assert report["valid_pairs"] == 1 and report["required_pairs"] == 130
    assert len(report["cells"]) == 26 and len(report["unavailable"]) == 20
    assert sum(c["valid_pairs"] for c in report["cells"]) == 1
    assert (
        inventory(raw) == before and manifest["status"] == "completed" and not manifest["campaign_complete"]
    )
    assert len((output / "pairs.csv").read_text().splitlines()) == 4


@pytest.mark.parametrize("changed", ["raw", "credited-analysis", "kernel"])
def test_changed_or_foreign_measurement_evidence_is_rejected(synthetic_campaign, changed):
    project, directory, raw, analysis = synthetic_campaign
    if changed == "raw":
        (raw / "unexpected.txt").write_text("foreign")
    elif changed == "credited-analysis":
        (analysis / "analysis.json").write_text("{}\n")
    else:
        # A separate current-parser override cannot change the campaign-wide binding.
        override = analysis.parent / "synthetic-override"
        override.mkdir()
        report = json.loads((analysis / "analysis.json").read_text())
        report["study_validity"]["kernel_reference"] = {"foreign": True}
        (override / "analysis.json").write_text(json.dumps(report))
        manifest = json.loads((analysis / "manifest.json").read_text())
        manifest["analysis_sha256"] = digest(override / "analysis.json")
        (override / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(CampaignError):
        module.aggregate_campaign(project, directory, analyses=[override] if changed == "kernel" else None)


def test_retrospective_aggregation_keeps_archived_recipe_after_current_config_changes(synthetic_campaign):
    project, directory, raw, analysis = synthetic_campaign
    config = project.root / "configs/study.toml"
    config.write_text(config.read_text().replace("seed = 656", "seed = 657"))
    current = load_config(project.root)
    output = module.aggregate_campaign(current, directory)
    assert json.loads((output / "aggregate.json").read_text())["valid_pairs"] == 1
    with pytest.raises(CampaignError):
        campaign_state(current, directory)


def test_explicit_reanalysis_must_identify_the_current_parser(synthetic_campaign):
    project, directory, raw, analysis = synthetic_campaign
    replacement = analysis.parent / "synthetic-stale-parser"
    replacement.mkdir()
    (replacement / "analysis.json").write_bytes((analysis / "analysis.json").read_bytes())
    manifest = json.loads((analysis / "manifest.json").read_text())
    manifest["analysis_source_sha256"] = {"foreign.py": "foreign"}
    (replacement / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(CampaignError, match="current-parser"):
        module.aggregate_campaign(project, directory, analyses=[replacement])


def test_zero_observation_registration_never_becomes_a_completed_campaign(capacity_matrix):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    output = module.aggregate_campaign(project, directory)
    report = json.loads((output / "aggregate.json").read_text())
    assert report["valid_pairs"] == 0 and all(c["valid_pairs"] == 0 for c in report["cells"])
    assert report["campaign_complete"] is False
    with pytest.raises(CampaignError):
        module.aggregate_campaign(project, directory, output=output)


@pytest.mark.parametrize("changed", [False, True])
def test_first_kernel_stdout_remains_bound_even_if_its_attempt_failed(tmp_path, changed):
    path = tmp_path / "idle-baseline/sink-kernel/01.stdout"
    path.parent.mkdir(parents=True)
    path.write_text("synthetic native kernel read\n")
    reference = {
        "origin_attempt_id": "synthetic",
        "origin_phase_run_id": "synthetic-u000001-b",
        "native_stdout_sha256": digest(path),
    }
    state = {
        "kernel_reference": reference,
        "units": [{"attempts": [{"attempt_id": "synthetic", "raw": str(tmp_path), "status": "failed"}]}],
    }
    if changed:
        path.write_text("changed\n")
        with pytest.raises(CampaignError, match="stdout changed"):
            module.kernel_origin(state)
    else:
        assert module.kernel_origin(state)["sha256"] == digest(path)
