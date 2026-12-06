"""Publication integrity tests use explicitly synthetic aggregates and no native DNS traffic."""

import json

import pytest

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments import reporting as module
from dns_mitigation_lab.experiments.campaign import CampaignError
from dns_mitigation_lab.experiments.protocol import digest, inventory


@pytest.fixture
def synthetic_aggregate(tmp_path):
    directory = tmp_path / "synthetic-aggregate"
    directory.mkdir()
    cells = [
        {
            "mode": mode,
            "resolver": resolver,
            "profile": profile,
            "valid_pairs": 0,
            "required_pairs": 5,
            "summaries": {phase: {} for phase in ("baseline", "loaded", "loaded_minus_baseline")},
        }
        for mode in module.MODES
        for resolver in module.FAMILIES
        for profile in module.PROFILES
        if resolver != "knot-6" or profile == "default"
    ]
    report = {
        "schema_version": 1,
        "kind": "mitigation-cost-campaign-aggregate",
        "status": "incomplete",
        "campaign_complete": False,
        "valid_pairs": 0,
        "required_pairs": 130,
        "cells": cells,
        "pairs": [],
        "attempts": [],
        "unavailable": [{"synthetic": True}] * 20,
        "campaign_id": "SYNTHETIC-TEST-DATA",
        "protocol_id": "synthetic-protocol",
    }
    (directory / "aggregate.json").write_text(json.dumps(report))
    (directory / "pairs.csv").write_text("synthetic,header\n")
    manifest = {
        "schema_version": 1,
        "kind": "study-aggregate-publication",
        "status": "completed",
        "campaign_complete": False,
        "source_sha256": {"synthetic": True},
        "files_sha256": {name: digest(directory / name) for name in ("aggregate.json", "pairs.csv")},
    }
    (directory / "manifest.json").write_text(json.dumps(manifest))
    return directory


def test_report_keeps_incomplete_coverage_and_missing_measurements_explicit(synthetic_aggregate):
    manifest, report = module.load_aggregate(synthetic_aggregate)
    text = module.markdown_report(report)
    assert "INCOMPLETE campaign" in text and "0/130" in text and "No p99" in text
    assert module.number(None) == "—" and module.number(0) == "0"
    assert "| 0/5 | — | — |" in text
    assert not manifest["campaign_complete"]


@pytest.mark.parametrize("changed", ["aggregate.json", "pairs.csv"])
def test_changed_aggregate_inputs_cannot_be_rendered(synthetic_aggregate, changed):
    (synthetic_aggregate / changed).write_text("{}\n")
    with pytest.raises(CampaignError):
        module.load_aggregate(synthetic_aggregate)


def test_completion_flag_cannot_promote_zero_observations_even_with_new_checksums(synthetic_aggregate):
    path = synthetic_aggregate / "aggregate.json"
    report = json.loads(path.read_text())
    report.update(campaign_complete=True, status="completed")
    path.write_text(json.dumps(report))
    path = synthetic_aggregate / "manifest.json"
    manifest = json.loads(path.read_text())
    manifest["campaign_complete"] = True
    manifest["files_sha256"]["aggregate.json"] = digest(synthetic_aggregate / "aggregate.json")
    path.write_text(json.dumps(manifest))
    with pytest.raises(CampaignError, match="completeness"):
        module.load_aggregate(synthetic_aggregate)


def test_manifest_cannot_reference_files_outside_the_aggregate_directory(synthetic_aggregate):
    path = synthetic_aggregate / "manifest.json"
    manifest = json.loads(path.read_text())
    manifest["files_sha256"]["../foreign"] = "foreign"
    path.write_text(json.dumps(manifest))
    with pytest.raises(CampaignError):
        module.load_aggregate(synthetic_aggregate)


@pytest.mark.parametrize("one_pair", [False, True])
def test_optional_export_preserves_inputs_and_binds_every_standalone_figure(
    project, synthetic_aggregate, one_pair
):
    pytest.importorskip("matplotlib")
    if one_pair:
        path = synthetic_aggregate / "aggregate.json"
        report = json.loads(path.read_text())
        first = report["cells"][0]
        first["valid_pairs"] = 1
        first["summaries"]["loaded"] = {
            key: {"median": 0.0, "values": [0.0]} for key in (module.DNS_FACTOR, "benign_success_rate")
        }
        report["pairs"] = [
            {
                "pair_id": "synthetic-pair",
                "mode": first["mode"],
                "resolver": first["resolver"],
                "profile": first["profile"],
                "loaded": {module.DNS_FACTOR: 0.0, "benign_success_rate": 0.0},
            }
        ]
        report["valid_pairs"] = 1
        path.write_text(json.dumps(report))
        path = synthetic_aggregate / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["files_sha256"]["aggregate.json"] = digest(synthetic_aggregate / "aggregate.json")
        path.write_text(json.dumps(manifest))
    before = inventory(synthetic_aggregate)
    output = module.render_campaign(load_config(project), synthetic_aggregate)
    manifest = json.loads((output / "manifest.json").read_text())
    assert manifest["status"] == "completed" and manifest["campaign_complete"] is False
    assert manifest["aggregate_manifest_sha256"] == digest(synthetic_aggregate / "manifest.json")
    assert (
        len(list(output.glob("*.pdf")))
        == len(list(output.glob("*.svg")))
        == len(list(output.glob("*.png")))
        == 4
    )
    for name, expected in manifest["files_sha256"].items():
        assert digest(output / name) == expected
    assert (output / "mitigation-cost.pdf").read_bytes().startswith(b"%PDF")
    assert inventory(synthetic_aggregate) == before
