"""Temporary project configuration shared by behavior tests."""

from pathlib import Path
from shutil import copytree

import pytest


@pytest.fixture
def project(tmp_path: Path) -> Path:
    copytree(Path(__file__).resolve().parents[1] / "configs", tmp_path / "configs")
    return tmp_path
