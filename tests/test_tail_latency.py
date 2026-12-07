"""p95 reporting keeps the ADR0025 rule and uses only stored aggregate values."""

import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module():
    spec = importlib.util.spec_from_file_location("tail_latency", ROOT / "scripts/tail_latency.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def phase(p95, samples, status="descriptive-nearest-rank", success=1.0):
    return {
        "valid_latency_p95_seconds": p95,
        "valid_latency_p95_status": status,
        "valid_latency_samples": samples,
        "benign_success_rate": success,
    }


def pair(run, base, loaded):
    return {"mode": "unsigned", "resolver": "r", "profile": "default", "raw_run_id": run}, base, loaded


def test_p95_requires_twenty_successes_and_descriptive_status():
    module = load_module()
    assert module.p95(phase(0.002, 50)) == 2.0
    assert module.p95(phase(0.002, 19)) is None
    assert module.p95(phase(None, 9, "insufficient-successes")) is None
    assert module.p95(phase(0.002, 50, "other")) is None


def test_cell_summary_uses_stored_values_and_marks_missing_loaded_p95():
    module = load_module()
    pairs = []
    for run, b, ld, n in (("a", 0.001, 0.003, 50), ("b", 0.002, 0.005, 40), ("c", 0.001, None, 9)):
        head, base, loaded = pair(run, phase(b, 50), phase(ld, n, success=n / 50))
        pairs.append({**head, "baseline": base, "loaded": loaded})
    cell = module.cells({"pairs": pairs})[0]
    assert cell["delta_p95_ms"] == {"median": 2.5, "min": 2.0, "max": 3.0, "n": 2}
    assert cell["loaded_p95_ms"]["n"] == 2 and cell["minimum_successes"] == 9
    assert [r["raw_run_id"] for r in cell["runs_without_loaded_p95"]] == ["c"]


def test_load_rejects_changed_aggregate_bytes(tmp_path):
    module = load_module()
    body = json.dumps({"status": "completed", "valid_pairs": 0, "pairs": []})
    (tmp_path / "aggregate.json").write_text(body)
    digest = hashlib.sha256(body.encode()).hexdigest()
    (tmp_path / "manifest.json").write_text(json.dumps({"files_sha256": {"aggregate.json": digest}}))
    assert module.load(tmp_path.parent, tmp_path.name)[0]["valid_pairs"] == 0
    (tmp_path / "aggregate.json").write_text(body + " ")
    try:
        module.load(tmp_path.parent, tmp_path.name)
    except ValueError as error:
        assert "changed" in str(error)
    else:
        raise AssertionError("changed aggregate must be rejected")
