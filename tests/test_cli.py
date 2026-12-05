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
