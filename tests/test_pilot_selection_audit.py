"""The audit lists every other pilot attempt for a selected cell and flags re-run selections."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "pilot_selection_audit", ROOT / "scripts/pilot_selection_audit.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def pilot(root: Path, name: str, status: str, error: str = "", delivery: str = "passed", analyzer: str = "a"):
    raw = root / "data/pilot/raw" / name
    pair = f"p{name}-u000001"
    phases = [
        {"phase": "idle-baseline", "attack_qps": 0, "duration_seconds": 10},
        {"phase": "loaded", "attack_qps": 1000, "duration_seconds": 10},
    ]
    plan = {
        "dnssec_policy": {"mode": "unsigned"},
        "target_policy": {"mode": "isolated-sink"},
        "schedule": [
            {"pair_id": "other", "resolver": "x", "profile": "default", "phases": phases},
            {"pair_id": pair, "resolver": "bind-9.18", "profile": "default", "phases": phases},
        ],
    }
    write(raw / "attempt-plan.json", plan)
    write(
        raw / "summary.json",
        {"kind": "paired-rate-calibration", "status": status, "error": error, "attempt_pair_id": pair},
    )
    if status == "completed":
        analysis = root / "data/pilot/processed" / (name + "-analysis-1")
        phase = {
            "delivery": {"status": delivery},
            "calibration": {"status": "passed"},
            "quiescence": {"status": "passed"},
        }
        write(
            analysis / "analysis.json",
            {"bounded_delivery_valid": delivery == "passed", "phases": [{"phase": "loaded", **phase}]},
        )
        write(
            analysis / "manifest.json",
            {
                "kind": "derived-analysis-manifest",
                "raw_evidence": str(raw),
                "analysis_source_sha256": {"experiments/analysis.py": analyzer},
            },
        )
    return raw


def protocol(root: Path, selected: Path):
    cell = {"mode": "unsigned", "resolver": "bind-9.18", "profile": "default"}
    write(
        root / "data/study/processed/protocol-t/protocol.json",
        {
            "protocol_id": "protocol-t",
            "kind": "k",
            "status": "frozen",
            "required_cells": [cell],
            "capacity_evidence": [{"cell": cell, "raw": str(selected), "eligible": True, "reasons": []}],
        },
    )


def test_failed_and_invalid_attempts_before_the_selected_pass_are_flagged_and_listed(tmp_path):
    module = load()
    pilot(
        tmp_path,
        "20261201T000001Z",
        "failed",
        "Served referral count differs; phase evidence preserved at /x",
    )
    pilot(tmp_path, "20261201T000002Z", "completed", delivery="invalid")
    selected = pilot(tmp_path, "20261201T000003Z", "completed")
    pilot(tmp_path, "20261201T000004Z", "completed", analyzer="b")
    protocol(tmp_path, selected)
    (row,) = module.audit(tmp_path)
    assert row["selected"][0]["outcome"]["status"] == "valid"
    statuses = [(o["raw"][-7:-1], o["outcome"]["status"]) for o in row["other_attempts"]]
    assert statuses == [("000001", "failed"), ("000002", "invalid"), ("000004", "valid")]
    assert row["other_attempts"][0]["outcome"]["reasons"] == ["Served referral count differs"]
    assert set(row["flags"]) == {"passing-rerun-after-nonpassing", "another-valid-attempt-later"}


def test_an_earlier_valid_attempt_flags_selected_not_first_valid(tmp_path):
    module = load()
    pilot(tmp_path, "20261201T000001Z", "completed", analyzer="old")
    selected = pilot(tmp_path, "20261201T000002Z", "completed", analyzer="new")
    protocol(tmp_path, selected)
    (row,) = module.audit(tmp_path)
    assert row["flags"] == ["selected-not-first-valid"]
    assert {o["outcome"]["analyzer"] for o in row["other_attempts"]} != {
        row["selected"][0]["outcome"]["analyzer"]
    }
    assert "selected-not-first-valid" in module.markdown([row])
