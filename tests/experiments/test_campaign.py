"""Synthetic control artifacts exercise immutable ordering, locks, recovery and repetition accounting."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.experiments import campaign as module
from dns_mitigation_lab.experiments.protocol import digest, inventory, write_protocol


@pytest.fixture
def registered(capacity_matrix):
    project, analyses = capacity_matrix
    protocol = write_protocol(project, analyses)
    directory = module.register_campaign(project, protocol)
    return project, directory


def valid_outcome(session, spec, directory):
    """Synthetic study publication; no DNS or native measurements are invented."""
    raw = Path(spec["raw"])
    raw.mkdir(parents=True)
    (raw / "synthetic.json").write_text('{"synthetic":true}\n')
    directory.mkdir()
    entry = session.schedule["units"][spec["sequence"]]
    report = {
        "status": "completed",
        "kind": "study-pair-analysis",
        "campaign_valid": True,
        "campaign_id": session.manifest["campaign_id"],
        "protocol_id": session.protocol["protocol_id"],
        "raw_run_id": spec["run_id"],
        "selection": {k: entry[k] for k in ("resolver", "profile", "repetition", "scenario")},
    }
    (directory / "analysis.json").write_text(json.dumps(report))
    manifest = {
        "status": "completed",
        "analysis_sha256": digest(directory / "analysis.json"),
        "raw_evidence": spec["raw"],
        "raw_input_sha256": inventory(raw),
        "analysis_source_sha256": session.protocol["source_sha256"],
    }
    (directory / "manifest.json").write_text(json.dumps(manifest))
    return {"status": "valid", "analysis": str(directory), "cleanup_verified": True}


def test_registration_keeps_seeded_interleaved_arms_repetitions_and_unsupported_gaps(registered):
    project, directory = registered
    manifest, schedule, frozen = module.load_campaign(project, directory)
    assert len(schedule["units"]) == frozen["required_campaign_pairs"] == 130
    assert len(schedule["unavailable"]) == 20
    modes = [row["mode"] for row in schedule["units"]]
    assert set(modes[:10]) == {"unsigned", "owned-signed"}
    assert len({row["pair_id"] for row in schedule["units"]}) == 130
    state = module.campaign_state(project, directory)
    assert state["journal_valid_pairs"] == 0 and not state["recorded_complete"]
    assert manifest["campaign_complete"] is False


def test_valid_credit_does_not_override_a_failed_cleanup(registered, tmp_path):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        spec = session.begin_next()
        outcome = valid_outcome(session, spec, tmp_path / "synthetic-analysis")
        outcome["cleanup_verified"] = False
        with pytest.raises(module.CampaignError, match="cleanup"):
            session.finish(spec, outcome)


def test_order_does_not_depend_on_random_registration_plan_ids(registered):
    project, directory = registered
    plans = {p.stem: json.loads(p.read_text()) for p in (directory / "plans").iterdir()}
    first, _ = module.combined_schedule(plans, 656)
    for plan in plans.values():
        for unit in plan["schedule"]:
            unit["pair_id"] = "new-" + unit["pair_id"]
    second, _ = module.combined_schedule(plans, 656)
    assert [(r["mode"], r["resolver"], r["profile"], r["repetition"]) for r in first] == [
        (r["mode"], r["resolver"], r["profile"], r["repetition"]) for r in second
    ]


def test_resume_retries_the_same_planned_pair_with_fresh_attempt_identity(registered, tmp_path):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        first = session.begin_next()
        session.finish(
            first, {"status": "invalid", "error": "synthetic pacing rejection", "cleanup_verified": True}
        )
        session.checkpoint("bounded checkpoint after one rejected pair")
    with module.CampaignSession(project, directory) as session:
        second = session.begin_next()
        assert first["pair_id"] == second["pair_id"] and first["attempt_id"] != second["attempt_id"]
        assert first["raw"] != second["raw"] and second["attempt_number"] == 2
        session.finish(second, valid_outcome(session, second, tmp_path / "synthetic-analysis"))
        third = session.begin_next()
        assert third["sequence"] == 1
        session.finish(
            third, {"status": "failed", "error": "synthetic startup rejection", "cleanup_verified": True}
        )
    state = module.campaign_state(project, directory)
    assert state["journal_valid_pairs"] == 1
    assert [a["status"] for a in state["units"][0]["attempts"]] == ["invalid", "valid"]


def test_interrupted_attempt_is_not_silently_reused_or_recounted(registered):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        spec = session.begin_next()
    with module.CampaignSession(project, directory) as session:
        with pytest.raises(module.CampaignError, match="recovery"):
            session.begin_next()
        session.finish(
            spec, {"status": "failed", "error": "recovered synthetic interruption", "cleanup_verified": True}
        )
        assert session.begin_next()["attempt_id"] != spec["attempt_id"]


def test_repeated_rejections_exhaust_budget_without_manufacturing_repetitions(registered):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        for _ in range(3):
            spec = session.begin_next()
            session.finish(spec, {"status": "invalid", "error": "synthetic pacing", "cleanup_verified": True})
        with pytest.raises(module.CampaignError, match="three-attempt"):
            session.begin_next()
    assert module.campaign_state(project, directory)["journal_valid_pairs"] == 0


def test_unverified_cleanup_cannot_advance_even_after_a_failure_event(registered):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        spec = session.begin_next()
        session.finish(spec, {"status": "failed", "error": "synthetic unresolved cleanup"})
        with pytest.raises(module.CampaignError, match="cleanup"):
            session.begin_next()


def test_two_controllers_cannot_mutate_one_campaign_or_lab(registered):
    project, directory = registered
    with module.CampaignSession(project, directory):
        with pytest.raises(module.CampaignError):
            with module.CampaignSession(project, directory):
                pytest.fail("A duplicate controller acquired the lock")


@pytest.mark.parametrize("mutation", ["event", "registration", "plan"])
def test_changed_immutable_control_bytes_are_rejected(registered, mutation):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        session.checkpoint("synthetic initial checkpoint")
    if mutation == "event":
        path = next((directory / "journal").glob("*.json"))
        data = json.loads(path.read_text())
        data["reason"] = "late edit"
        path.write_text(json.dumps(data))
    elif mutation == "registration":
        (directory / "schedule.json").write_text("{}")
    else:
        next((directory / "plans").iterdir()).write_text("{}")
    with pytest.raises(module.CampaignError):
        module.campaign_state(project, directory)


def test_unpublished_event_parts_are_visible_but_never_count_as_attempts(registered):
    project, directory = registered
    (directory / "journal/00000001-abandoned.part").write_text('{"truncated":')
    state = module.campaign_state(project, directory)
    assert state["events"] == state["journal_valid_pairs"] == 0
    assert state["unpublished_journal_parts"] == ["00000001-abandoned.part"]


def test_a_pilot_cannot_be_credited_as_a_valid_study_repetition(registered, tmp_path):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        spec = session.begin_next()
        outcome = valid_outcome(session, spec, tmp_path / "synthetic-analysis")
        path = Path(outcome["analysis"]) / "analysis.json"
        report = json.loads(path.read_text())
        report.update(kind="rate-pilot-pair-analysis", campaign_valid=False)
        path.write_text(json.dumps(report))
        mpath = path.parent / "manifest.json"
        manifest = json.loads(mpath.read_text())
        manifest["analysis_sha256"] = digest(path)
        mpath.write_text(json.dumps(manifest))
        with pytest.raises(module.CampaignError, match="Only matching"):
            session.finish(spec, outcome)
    assert module.campaign_state(project, directory)["journal_valid_pairs"] == 0


def test_worktrees_share_the_existing_repository_lab_lock(tmp_path):
    main = tmp_path / "main"
    git = main / ".git"
    (git / "worktrees/other").mkdir(parents=True)
    (git / "worktrees/other/commondir").write_text("../..\n")
    other = tmp_path / "other"
    other.mkdir()
    (other / ".git").write_text("gitdir: " + str(git / "worktrees/other") + "\n")
    assert module.lab_lock_path(main) == module.lab_lock_path(other) == main / ".tmp/native-rate.lock"


def test_global_lab_lock_also_excludes_a_different_campaign_registration(registered):
    project, directory = registered
    second = module.register_campaign(project, directory / "protocol")
    with module.CampaignSession(project, directory):
        with pytest.raises(module.CampaignError):
            with module.CampaignSession(project, second):
                pytest.fail("Another campaign acquired the lab")


def test_failed_event_publication_keeps_part_visible_without_starting_an_attempt(registered, monkeypatch):
    project, directory = registered

    def fail(*args):
        raise OSError("synthetic publication interruption")

    monkeypatch.setattr(module.os, "link", fail)
    with module.CampaignSession(project, directory) as session:
        with pytest.raises(module.CampaignError, match="publication"):
            session.begin_next()
    state = module.campaign_state(project, directory)
    assert not state["active_attempt"] and state["events"] == 0
    assert len(state["unpublished_journal_parts"]) == 1


def test_stale_analyzer_source_cannot_credit_a_valid_study_result(registered, tmp_path):
    project, directory = registered
    with module.CampaignSession(project, directory) as session:
        spec = session.begin_next()
        outcome = valid_outcome(session, spec, tmp_path / "synthetic-analysis")
        path = Path(outcome["analysis"]) / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["analysis_source_sha256"]["experiments/analysis.py"] = "stale"
        path.write_text(json.dumps(manifest))
        with pytest.raises(module.CampaignError, match="Only matching"):
            session.finish(spec, outcome)
    assert module.campaign_state(project, directory)["journal_valid_pairs"] == 0


def test_campaign_cli_inspects_progress_and_reports_bad_registration_without_traceback(registered, capsys):
    from dns_mitigation_lab.cli import main

    project, directory = registered
    assert main(["campaign", "status", "--root", str(project.root), "--campaign", str(directory)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["required_pairs"] == 130 and report["journal_valid_pairs"] == 0
    assert (
        main(["campaign", "register", "--root", str(project.root), "--protocol", str(directory / "missing")])
        == 2
    )
    error = capsys.readouterr().err
    assert "Traceback" not in error and "Cannot register" in error


def test_knot_source_extension_registers_thirty_pairs_without_touching_the_study_contract(extension_matrix):
    project, analyses = extension_matrix
    protocol = write_protocol(project, analyses, arm="knot-src-extension")
    directory = module.register_campaign(project, protocol)
    manifest, schedule, frozen = module.load_campaign(project, directory)
    assert frozen["kind"] == "mitigation-cost-extension-protocol" and frozen["status"] == "frozen"
    assert len(schedule["units"]) == 30 and schedule["unavailable"] == []
    assert {u["resolver"] for u in schedule["units"]} == {"knot-6-src"}
    assert {(u["mode"], u["profile"]) for u in schedule["units"]} == {
        (m, p) for m in ("unsigned", "owned-signed") for p in ("default", "tightened", "relaxed")
    }
    assert {u["experiment"] for u in schedule["units"]} == {
        "delegation-knot-src-study",
        "delegation-knot-src-signed-study",
    }
    assert schedule["maximum_attempts_per_pair"] == 3 and not manifest["campaign_complete"]


def test_hickory_extension_registers_twenty_unsigned_pairs_never_pooling_official_and_source(hickory_matrix):
    project, analyses = hickory_matrix
    protocol = write_protocol(project, analyses, arm="hickory-extension")
    directory = module.register_campaign(project, protocol)
    manifest, schedule, frozen = module.load_campaign(project, directory)
    assert frozen["kind"] == "mitigation-cost-hickory-protocol" and frozen["status"] == "frozen"
    assert len(schedule["units"]) == 20 and not manifest["campaign_complete"]
    assert {u["mode"] for u in schedule["units"]} == {"unsigned"}
    cells = {(u["resolver"], u["profile"]) for u in schedule["units"]}
    assert cells == {
        ("hickory", "default"),
        ("hickory-src", "default"),
        ("hickory-src", "tightened"),
        ("hickory-src", "relaxed"),
    }
    assert {u["experiment"] for u in schedule["units"]} == {
        "delegation-hickory-study",
        "delegation-hickory-src-study",
    }
    assert {c["resolver"] for c in frozen["unavailable_cells"]} == {"hickory", "hickory-src"}
