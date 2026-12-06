"""Finite supplemental batches retain native identities and unique scientific repetitions."""

import copy
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from dns_mitigation_lab.experiments.campaign import CampaignError

spec = importlib.util.spec_from_file_location(
    "study_continuation", Path(__file__).parents[2] / "scripts/continue_study.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def fixtures():
    units = [
        {
            "mode": "unsigned",
            "resolver": "synthetic",
            "profile": "default",
            "repetition": i,
            "scenario": "synthetic",
            "attack_qps_condition": 1000,
            "pair_id": f"synthetic-{i}",
            "sequence": i - 1,
            "plan": "plans/synthetic.json",
        }
        for i in range(1, 4)
    ]
    state = {"active_attempt": None, "units": [{"status": "planned", "attempts": []} for _ in units]}
    return {"units": units}, state


def test_disjoint_batches_join_a_seeded_prefix_without_native_credit_forgery():
    schedule, first = fixtures()
    second = copy.deepcopy(first)
    first["units"][0].update(status="valid", attempts=[{"cleanup_verified": True}])
    second["units"][1].update(status="valid", attempts=[{"cleanup_verified": True}])
    assert len(module.join_progress([schedule, schedule], [first, second])) == 2
    assert second["units"][0]["status"] == "planned"


@pytest.mark.parametrize("fault", ["duplicate", "order", "hole", "active", "cleanup"])
def test_unsafe_or_relabelled_evidence_is_rejected(fault):
    schedule, first = fixtures()
    other = copy.deepcopy(schedule)
    second = copy.deepcopy(first)
    first["units"][0].update(status="valid", attempts=[{"cleanup_verified": True}])
    if fault == "duplicate":
        second["units"][0]["status"] = "valid"
    if fault == "order":
        other["units"].reverse()
    if fault == "hole":
        second["units"][2]["status"] = "valid"
    if fault == "active":
        second["active_attempt"] = {"synthetic": True}
    if fault == "cleanup":
        first["units"][0]["attempts"][0]["cleanup_verified"] = False
    with pytest.raises(CampaignError):
        module.join_progress([schedule, other], [first, second])


def test_selected_native_attempt_keeps_fresh_namespace_and_original_batch_selection(tmp_path):
    schedule, state = fixtures()
    events = []
    session = SimpleNamespace(
        schedule=schedule,
        directory=tmp_path,
        project=SimpleNamespace(paths_for=lambda stage: SimpleNamespace(raw=tmp_path / "raw")),
        _event=lambda kind, **payload: events.append((kind, payload)),
    )
    actual = module.selected_attempt(session, state, 1)
    assert actual["sequence"] == 1 and actual["pair_id"] == "synthetic-2"
    assert actual["attempt_id"].startswith("p") and len(actual["attempt_id"]) == 33
    assert actual["attempt_number"] == 1 and events[0][0] == "attempt-started"
    state["units"][1]["attempts"] = [{}] * 3
    with pytest.raises(CampaignError):
        module.selected_attempt(session, state, 1)


def test_standalone_source_guard_rejects_runtime_orchestrator_changes(monkeypatch):
    plan = {
        "source_sha256": module.checked_source_inventory(),
        "orchestrator_sha256": module.digest(Path(module.__file__)),
    }
    module.frozen_implementation(plan)
    monkeypatch.setattr(module, "digest", lambda path: "changed")
    with pytest.raises(CampaignError, match="implementation changed"):
        module.frozen_implementation(plan)
