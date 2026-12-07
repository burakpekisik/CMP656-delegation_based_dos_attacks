"""The uncredited extraction labels failed attempts and reuses the analyzer's metric definitions."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data/study/raw/20261207T184310Z-campaign-8c13b4939b"


def load():
    path = ROOT / "scripts/hickory_uncredited.py"
    spec = importlib.util.spec_from_file_location("hickory_uncredited", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_label_marks_results_as_not_valid_repetitions():
    assert "uncredited" in load().LABEL and "not valid repetitions" in load().LABEL


@pytest.mark.skipif(not RAW.is_dir(), reason="retained local raw attempt is not in a fresh clone")
def test_failed_relaxed_attempt_is_extracted_with_failure_categories():
    row = load().attempt(RAW)
    assert row["phase_status"]["loaded"] == "failed" and row["label"].startswith("uncredited")
    assert row["baseline"]["benign_success_rate"] == 1.0
    assert row["loaded"]["benign_failures"] == {"timeout": 41}
