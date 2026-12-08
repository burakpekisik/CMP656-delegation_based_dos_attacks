"""The CacheFlush uncredited extraction labels rows, keeps refusals as missing and never pools attempts."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data/pilot/raw/20261207T212344Z-rate-calibration-b1d4380611"


def load():
    path = ROOT / "scripts/cacheflush_uncredited.py"
    spec = importlib.util.spec_from_file_location("cacheflush_uncredited", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_label_marks_results_as_not_valid_repetitions():
    module = load()
    assert "uncredited" in module.LABEL and "not valid repetitions" in module.LABEL
    assert module.label_row({"x": 1})["label"] == module.LABEL


def test_refusal_keeps_exact_error_and_no_value():
    def refuse():
        raise ValueError("Capture/socket clocks do not establish a common native time base")

    result = load().guarded(refuse)
    assert result["status"] == "refused" and result["value"] is None
    assert result["error"] == "ValueError: Capture/socket clocks do not establish a common native time base"


def test_incomplete_evidence_gives_missing_metrics_not_zeros():
    components = {name: {"status": "ok", "value": {}} for name in load().REQUIRED}
    components["client"] = {"status": "refused", "error": "boom", "value": None}
    row = load().metrics_or_missing(components)
    assert row["metrics"] is None and row["metrics_missing_because"] == ["client"]


def test_outputs_are_written_once_and_never_overwritten(tmp_path):
    target = tmp_path / "out.json"
    load().write_new(target, "a")
    with pytest.raises(FileExistsError):
        load().write_new(target, "b")
    assert target.read_text() == "a"


@pytest.mark.skipif(not RAW.is_dir(), reason="retained local raw attempt is not in a fresh clone")
def test_first_hickory_attempt_is_labelled_missing_not_pooled():
    row = load().attempt(RAW)
    assert row["label"].startswith("uncredited") and "clocks" in row["failing_gate"]
    baseline, loaded = row["phases"]
    assert baseline["metrics"] is None and baseline["checks"]["delivery"].startswith("refused")
    assert loaded["evidence"] == "absent" and loaded["metrics"] is None
    assert not {"median", "pooled", "summary"} & set(row)
