"""CLI results remain machine-readable; invalid input fails without a traceback."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.cli import main


def test_validate_from_another_working_directory(project: Path, monkeypatch, capsys):
    monkeypatch.chdir(project.parent)
    assert main(["config", "validate", "--root", str(project)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["root"] == str(project)
    assert output["network"]["internal"] is True
    assert output["artifacts"]["pilot"]["raw"] == str(project / "data/pilot/raw")


def test_campaign_recovery_is_explicit_and_dispatches_the_selected_control_directory(
    project, monkeypatch, capsys
):
    calls = []

    def recover(config, directory):
        calls.append((config.root, directory))
        return {"journal_valid_pairs": 0}

    monkeypatch.setattr("dns_mitigation_lab.cli.recover_campaign", recover)
    directory = project / "data/study/campaigns/synthetic-control"
    assert main(["campaign", "recover", "--root", str(project), "--campaign", str(directory)]) == 0
    assert calls == [(project, directory)]
    assert json.loads(capsys.readouterr().out) == {"journal_valid_pairs": 0}


@pytest.mark.parametrize("contents", [None, "not valid = ["])
def test_missing_or_invalid_config_reports_error(project: Path, capsys, contents):
    path = project / "configs/study.toml"
    if contents is None:
        path.unlink()
    else:
        path.write_text(contents)
    assert main(["config", "validate", "--root", str(project)]) == 2
    output = capsys.readouterr()
    assert not output.out
    assert "Configuration error:" in output.err
    assert "Traceback" not in output.err


def test_validate_rejects_a_broken_resolver_pin(project: Path, capsys):
    path = project / "configs/resolvers/bind-9.18.toml"
    path.unlink()
    assert main(["config", "validate", "--root", str(project)]) == 2
    assert "bind-9.18.toml" in capsys.readouterr().err


def test_validate_rejects_an_invalid_draft_matrix(project: Path, capsys):
    path = project / "configs/experiments/delegation-cost.toml"
    path.write_text(path.read_text().replace('stage = "pilot"', 'stage = "smoke"'))
    assert main(["config", "validate", "--root", str(project)]) == 2
    assert "experiment.stage" in capsys.readouterr().err


def test_loopback_audit_dispatch_does_not_require_a_smoke_profile(project: Path, monkeypatch, capsys):
    calls = []

    def audit(config, resolver):
        calls.append((config.root, resolver))
        return project / "audit-evidence"

    monkeypatch.setattr("dns_mitigation_lab.cli.audit_loopback", audit)
    assert main(["lab", "audit-loopback", "--root", str(project), "--resolver", "unbound"]) == 0
    assert calls == [(project, "unbound")]
    assert json.loads(capsys.readouterr().out)["evidence"] == str(project / "audit-evidence")


def test_delegation_control_mode_is_dispatched_explicitly(project: Path, monkeypatch, capsys):
    calls = []

    def verify(config, resolver, mode):
        calls.append((resolver, mode))
        return project / "probe-evidence"

    monkeypatch.setattr("dns_mitigation_lab.cli.verify_delegation", verify)
    assert (
        main(
            [
                "lab",
                "verify-delegation",
                "--root",
                str(project),
                "--resolver",
                "unbound",
                "--target-mode",
                "original-loopback",
            ]
        )
        == 0
    )
    assert calls == [("unbound", "original-loopback")]
    assert json.loads(capsys.readouterr().out)["evidence"] == str(project / "probe-evidence")


def test_config_validate_lists_the_hickory_resolvers_and_pilot_experiments(project: Path, capsys):
    assert main(["config", "validate", "--root", str(project)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert {"hickory", "hickory-src"} <= set(out["resolvers"])
    assert {
        "delegation-hickory-pilot",
        "delegation-hickory-src-pilot",
        "delegation-hickory-dnssec-check",
    } <= set(out["experiments"])
