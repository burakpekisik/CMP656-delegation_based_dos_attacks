"""Reject configuration mistakes before an experiment can start."""

from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config
from dns_mitigation_lab.models import Stage


def replace(project: Path, file: str, old: str, new: str) -> None:
    path = project / "configs" / file
    path.write_text(path.read_text().replace(old, new))


def test_stage_paths_do_not_create_outputs(project: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.chdir(project.parent)
    config = load_config(project)
    assert config.study.repetitions >= 5
    assert config.paths_for(Stage.PILOT).raw == project / "data/pilot/raw"
    assert config.paths_for("study").reports == project / "reports/study/generated"
    assert not (project / "data").exists()
    assert not (project / "reports").exists()
    with pytest.raises(ValueError):
        config.paths_for("typo")


@pytest.mark.parametrize("value", ["4", "true", '"5"', "5.0", "-1"])
def test_repetitions_require_at_least_five_integers(project: Path, value: str):
    replace(project, "study.toml", "repetitions = 5", f"repetitions = {value}")
    with pytest.raises(ConfigError, match="study.repetitions"):
        load_config(project)


@pytest.mark.parametrize("value", ['"../outside"', '"/tmp/outside"', '"."', '""'])
def test_output_paths_cannot_escape_project(project: Path, value: str):
    replace(project, "study.toml", 'data_dir = "data"', f"data_dir = {value}")
    with pytest.raises(ConfigError, match="artifacts.data_dir"):
        load_config(project)


def test_output_symlink_cannot_escape_project(project: Path, tmp_path_factory: pytest.TempPathFactory):
    (project / "data").symlink_to(tmp_path_factory.mktemp("outside"), target_is_directory=True)
    with pytest.raises(ConfigError, match="artifacts.data_dir"):
        load_config(project)


def test_output_paths_cannot_overlap(project: Path):
    replace(project, "study.toml", 'reports_dir = "reports"', 'reports_dir = "data/reports"')
    with pytest.raises(ConfigError, match="must not overlap"):
        load_config(project)


@pytest.mark.parametrize(
    "value", ['"8.8.8.0/24"', '"127.0.0.0/24"', '"fd00::/64"', '"172.30.56.1/24"', '"172.30.56.0/30"', "42"]
)
def test_lab_rejects_unsuitable_subnets(project: Path, value: str):
    replace(project, "lab.toml", 'subnet = "172.30.56.0/24"', f"subnet = {value}")
    with pytest.raises(ConfigError, match="network.subnet"):
        load_config(project)


@pytest.mark.parametrize("value", ["false", "1", '"true"'])
def test_lab_requires_internal_network(project: Path, value: str):
    replace(project, "lab.toml", "internal = true", f"internal = {value}")
    with pytest.raises(ConfigError, match="network.internal"):
        load_config(project)


def test_unknown_keys_are_not_silently_ignored(project: Path):
    replace(project, "study.toml", "seed = 656", "seed = 656\nsead = 123")
    with pytest.raises(ConfigError, match="unknown keys: sead"):
        load_config(project)


@pytest.mark.parametrize("value", ["2", "true"])
def test_unknown_schema_is_rejected(project: Path, value: str):
    replace(project, "study.toml", "schema_version = 1", f"schema_version = {value}")
    with pytest.raises(ConfigError, match="schema_version"):
        load_config(project)
