"""Derived publication preserves raw bytes and separates historical inputs from current analysis."""

import hashlib
import json

import pytest

from dns_mitigation_lab.cli import main
from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments.analysis import AnalysisError, analyze_pair


def snapshot(root):
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in root.rglob("*")
        if p.is_file()
    }


def test_derived_analysis_is_separate_immutable_and_uses_observed_inputs(pair_archive):
    project, root = pair_archive()
    before = snapshot(root)
    output = analyze_pair(project, root)
    assert output.is_relative_to(project.paths_for("pilot").processed)
    report = json.loads((output / "analysis.json").read_text())
    manifest = json.loads((output / "manifest.json").read_text())
    assert (
        report["phases"][1]["amplification"]["expansion"]["tagged_upstream_dns_queries_per_attack_input"] == 3
    )
    assert report["phases"][0]["resources"] == {"status": "not-requested"}
    assert "dnssec_policy" not in report
    assert all("dnssec" not in phase for phase in report["phases"])
    assert "sink_kernel_pair" not in report
    assert all("sink_kernel" not in phase for phase in report["phases"])
    assert not report["campaign_valid"]
    # This fixture deliberately has only one input per stream, rather than the nominal 3/6.
    assert report["bounded_delivery_valid"] is False
    assert report["phases"][1]["delivery"]["status"] == "invalid"
    assert manifest["analysis_sha256"] == hashlib.sha256((output / "analysis.json").read_bytes()).hexdigest()
    assert manifest["analysis_source_sha256"] and manifest["raw_input_sha256"]
    assert manifest["raw_input_sha256"] == before
    assert manifest["runtime"]["dnspython"] == "2.9.2"
    assert snapshot(root) == before
    saved = snapshot(output)
    with pytest.raises(AnalysisError):
        analyze_pair(project, root, output)
    assert snapshot(output) == saved and snapshot(root) == before


@pytest.mark.parametrize(
    "kind,policy",
    [
        ("paired-client-check", {"mode": "owned-signed"}),
        ("paired-signed-rate-calibration", None),
        ("paired-client-check", {"mode": "automatic"}),
    ],
)
def test_archived_dnssec_arm_cannot_be_invented_or_relabeled(pair_archive, kind, policy):
    project, root = pair_archive()
    summary = json.loads((root / "summary.json").read_text())
    summary["kind"] = kind
    (root / "summary.json").write_text(json.dumps(summary))
    for name in ("parent-plan.json", "attempt-plan.json"):
        data = json.loads((root / name).read_text())
        if policy is not None:
            data["dnssec_policy"] = policy
        (root / name).write_text(json.dumps(data))
    summary["parent_plan_sha256"] = hashlib.sha256((root / "parent-plan.json").read_bytes()).hexdigest()
    (root / "summary.json").write_text(json.dumps(summary))
    before = snapshot(root)
    with pytest.raises(AnalysisError, match="DNSSEC|signed"):
        analyze_pair(project, root)
    assert snapshot(root) == before
    assert not project.paths_for("pilot").processed.exists()


def test_changed_checkout_configuration_does_not_invalidate_archived_experiment(pair_archive):
    project, root = pair_archive()
    config = project.root / "configs/lab.toml"
    config.write_text(config.read_text().replace("172.30.56.0/24", "10.66.4.0/24"))
    output = analyze_pair(load_config(project.root), root)
    report = json.loads((output / "analysis.json").read_text())
    assert report["phases"][0]["addresses"]["resolver"] == "172.30.56.4"


@pytest.mark.parametrize("mutation", ["failed", "pcap", "parent-plan", "native-build", "missing-capture"])
def test_invalid_or_incomplete_archives_never_publish_completed_output(pair_archive, mutation):
    project, root = pair_archive()
    if mutation == "failed":
        p = root / "summary.json"
        data = json.loads(p.read_text())
        data["status"] = "failed"
        p.write_text(json.dumps(data))
    elif mutation == "pcap":
        p = root / "loaded/evidence/resolver.pcap"
        p.write_bytes(p.read_bytes()[:-1])
    elif mutation == "parent-plan":
        (root / "parent-plan.json").write_text("{}")
    elif mutation == "native-build":
        p = root / "loaded/resolver-settings.json"
        data = json.loads(p.read_text())
        data["version"] = "wrong"
        p.write_text(json.dumps(data))
    else:
        (root / "loaded/evidence/benign.pcap").unlink()
    before = snapshot(root)
    with pytest.raises(AnalysisError):
        analyze_pair(project, root)
    assert snapshot(root) == before and not project.paths_for("pilot").processed.exists()


def test_output_cannot_be_placed_in_raw_or_outside_processed(pair_archive):
    project, root = pair_archive()
    for output in (root / "derived", project.root / "outside", project.paths_for("pilot").processed):
        with pytest.raises(AnalysisError, match="processed directory"):
            analyze_pair(project, root, output)
    assert not (root / "derived").exists()


def test_evidence_changed_during_analysis_is_detected_before_publication(pair_archive, monkeypatch):
    import dns_mitigation_lab.experiments.analysis as module

    project, root = pair_archive()
    original = module.analyze_amplification

    def changed(*args):
        result = original(*args)
        (root / "parent-plan.json").write_text("{}")
        return result

    monkeypatch.setattr(module, "analyze_amplification", changed)
    with pytest.raises(AnalysisError, match="changed during analysis"):
        analyze_pair(project, root)
    assert not project.paths_for("pilot").processed.exists()


def test_invalid_analysis_cli_reports_an_error_without_a_traceback(project, capsys):
    assert (
        main(["experiment", "analyze", "--root", str(project), "--evidence", str(project / "missing")]) == 2
    )
    stderr = capsys.readouterr().err
    assert "Analysis error:" in stderr and "Traceback" not in stderr


@pytest.mark.parametrize("change", ["unparsed-file", "new-file"])
def test_whole_archive_inventory_is_protected_during_analysis(pair_archive, monkeypatch, change):
    import dns_mitigation_lab.experiments.analysis as module

    project, root = pair_archive()
    unparsed = root / "native-build-output.txt"
    unparsed.write_text("original build output")
    original = module.analyze_amplification

    def changed(*args):
        result = original(*args)
        if change == "unparsed-file":
            unparsed.write_text("different build output")
        else:
            (root / "new-native-proof.txt").write_text("new file")
        return result

    monkeypatch.setattr(module, "analyze_amplification", changed)
    with pytest.raises(AnalysisError, match="changed during analysis"):
        analyze_pair(project, root)
    assert not project.paths_for("pilot").processed.exists()
