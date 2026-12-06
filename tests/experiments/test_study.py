"""Study execution gates preserve archived identity, legitimate failures and whole-pair lifecycle."""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments import study as module
from dns_mitigation_lab.experiments.campaign import CampaignError, CampaignSession, register_campaign
from dns_mitigation_lab.experiments.protocol import (
    encoded,
    load_frozen_protocol,
    read_protocol_snapshot,
    write_protocol,
)
from dns_mitigation_lab.measurements.study import validate_study


@pytest.fixture
def study_contract(capacity_matrix, tmp_path):
    project, analyses = capacity_matrix
    directory = write_protocol(project, analyses)
    frozen = read_protocol_snapshot(directory)
    raw = tmp_path / "synthetic-study-raw"
    raw.mkdir()
    (raw / "protocol").mkdir()
    for name in ("manifest.json", "protocol.json"):
        (raw / "protocol" / name).write_bytes((directory / name).read_bytes())
    actor = {
        "campaign_id": "synthetic-campaign",
        "protocol_id": frozen["protocol_id"],
        "attempt_id": "p" + "1" * 32,
        "planned_pair_id": "synthetic-parent-pair",
    }
    plan = {
        "campaign": actor,
        "plan_id": actor["attempt_id"],
        "stage": "study",
        "seed": 656,
        "repetitions": 5,
        "experiment": "delegation-study",
        "target_policy": frozen["target_policy"],
        "upstream": frozen["upstream"],
        "dnssec_policy": {"mode": "unsigned"},
        "input_sha256": {"src/dns_mitigation_lab/" + k: v for k, v in frozen["source_sha256"].items()},
    }
    unit = {"resolver": "bind-9.20", "profile": "default", "attack_qps_condition": 1000}
    original = {
        "campaign": actor,
        "parent_pair_id": actor["planned_pair_id"],
        "placement": frozen["environment"]["placement"],
    }
    (raw / "docker-host-topology.json").write_text(json.dumps(frozen["environment"]["topology"]))
    cell = {"mode": "unsigned", "resolver": "bind-9.20", "profile": "default"}
    native = next(e["native_identity"] for e in frozen["capacity_evidence"] if e["cell"] == cell)
    reference = {
        "values": {
            "icmp_ratelimit": 1000,
            "icmp_ratemask": 6168,
            "icmp_msgs_per_sec": 1000,
            "icmp_msgs_burst": 50,
        },
        "kernel": frozen["environment"]["host"]["accounting_host"]["KernelVersion"],
        "origin_attempt_id": actor["attempt_id"],
        "origin_phase_run_id": actor["attempt_id"] + "-u000001-b",
        "bound_monotonic_ns": 10,
        "native_stdout_sha256": "synthetic-native-read",
    }
    event = {"index": 2, "campaign_id": actor["campaign_id"], "type": "kernel-bound", "reference": reference}
    event["sha256"] = hashlib.sha256(encoded(event)).hexdigest()
    preparation = {
        **{k: actor[k] for k in ["campaign_id", "protocol_id"]},
        "binding_event": event,
        "kernel_reference": reference,
    }
    phases = []
    for name, suffix in [("idle-baseline", "b"), ("loaded", "l")]:
        evidence = raw / name / "evidence"
        evidence.mkdir(parents=True)
        (raw / name / "summary.json").write_text(
            json.dumps(
                {"study_preparation": preparation, "sink_kernel": {"stdout_sha256": "synthetic-native-read"}}
            )
        )
        (evidence / "resources.engine.json").write_text(json.dumps(frozen["environment"]["host"]))
        (evidence / "resources.jsonl").write_text(json.dumps({"request_start_monotonic": 1.0}) + "\n")
        phases.append(
            {
                "phase": name,
                "run_id": actor["attempt_id"] + "-u000001-" + suffix,
                "native": copy.deepcopy(native),
                "sink_kernel": {
                    "status": "passed",
                    "engine_kernel_corroboration": "passed",
                    "values": reference["values"],
                    "kernel": reference["kernel"],
                },
                "delivery": {
                    "status": "passed",
                    "streams": {
                        role: {
                            "requested_qps": frozen["parameters"][role + "_qps"],
                            "nominal_duration_seconds": 10,
                        }
                        for role in ["benign"] + (["attack"] if suffix == "l" else [])
                    },
                },
                "calibration": {"status": "passed"},
                "quiescence": {"status": "passed"},
                "dnssec": {"status": "passed"},
            }
        )
    return project, raw, original, plan, unit, phases


@pytest.mark.parametrize("failure", [None, "legitimate-failure", "pacing"])
def test_study_classification_distinguishes_legitimate_outcomes_from_infrastructure_invalidity(
    study_contract, failure
):
    project, raw, original, plan, unit, phases = study_contract
    if failure == "pacing":
        phases[1]["delivery"]["status"] = "invalid"
    if failure == "legitimate-failure":
        phases[1]["client"] = {"valid_expected_answers": 0, "sent": 50, "failures": {"SERVFAIL": 50}}
    result = validate_study(raw, original, plan, unit, phases)
    assert result["status"] == ("invalid" if failure == "pacing" else "passed")


@pytest.mark.parametrize("change", ["source", "kernel", "native", "host", "protocol-id"])
def test_study_archived_contract_rejects_foreign_or_mismatched_evidence(study_contract, change):
    project, raw, original, plan, unit, phases = study_contract
    if change == "source":
        plan["input_sha256"]["src/dns_mitigation_lab/experiments/analysis.py"] = "foreign"
    elif change == "kernel":
        phases[1]["sink_kernel"]["values"] = {}
    elif change == "native":
        phases[1]["native"]["version"] = "foreign"
    elif change == "host":
        p = raw / "loaded/evidence/resources.engine.json"
        m = json.loads(p.read_text())
        m["accounting_host"]["KernelVersion"] = "foreign"
        p.write_text(json.dumps(m))
    else:
        original["campaign"]["protocol_id"] = "foreign"
    with pytest.raises(ValueError):
        validate_study(raw, original, plan, unit, phases)


def test_retrospective_protocol_does_not_compare_archived_experiment_to_todays_config(study_contract):
    project, raw, original, plan, unit, phases = study_contract
    p = project.root / "configs/study.toml"
    p.write_text(p.read_text().replace("seed = 656", "seed = 657"))
    assert validate_study(raw, original, plan, unit, phases)["status"] == "passed"
    with pytest.raises(ValueError):
        load_frozen_protocol(load_config(project.root), raw / "protocol")


def test_kernel_reference_is_bound_before_streams_and_rejects_changed_campaign_defaults(capacity_matrix):
    project, analyses = capacity_matrix
    protocol = write_protocol(project, analyses)
    directory = register_campaign(project, protocol)
    with CampaignSession(project, directory) as session:
        spec = session.begin_next()
        raw = Path(spec["raw"])
        raw.mkdir(parents=True)
        env = session.protocol["environment"]
        (raw / "docker-host-topology.json").write_text(json.dumps(env["topology"]))
        observation = {
            "status": "passed",
            "values": {
                "icmp_ratelimit": 1000,
                "icmp_ratemask": 6168,
                "icmp_msgs_per_sec": 1000,
                "icmp_msgs_burst": 50,
            },
            "kernel": env["host"]["accounting_host"]["KernelVersion"],
        }
        context = {
            "phase": {"run_id": spec["attempt_id"] + "-u000001-b"},
            "placement": env["placement"],
            "containers": {"sink": {"Id": "synthetic-sink"}},
            "summary": {
                "sink_kernel": {
                    "status": "completed",
                    "observation": observation,
                    "image": session.protocol["upstream"]["image"],
                    "container_id": "synthetic-sink",
                    "stdout_sha256": "synthetic-read",
                }
            },
        }
        first = session.bind_kernel(spec, context)
        assert (
            session.bind_kernel(spec, context)["binding_event"]["sha256"] == first["binding_event"]["sha256"]
        )
        context["summary"]["sink_kernel"]["observation"]["values"]["icmp_msgs_burst"] = 99
        with pytest.raises(CampaignError, match="changed"):
            session.bind_kernel(spec, context)


def test_owned_cleanup_queries_are_scoped_to_the_allocated_attempt(monkeypatch):
    calls = []
    monkeypatch.setattr(module, "_checked", lambda command, **kwargs: calls.append(command) or "")
    spec = {"attempt_id": "p" + "a" * 32}
    assert module.cleanup_verified(spec) and len(calls) == 4
    assert all(
        "label=com.docker.compose.project=cmp656-exercise-aaaaaaaaaa-" + suffix in command
        for suffix in ("b", "l")
        for command in calls
        if command[-3].endswith(suffix)
    )


def test_dispatch_preserves_registered_identity_and_uses_clean_signed_preparation(
    capacity_matrix, monkeypatch
):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    with CampaignSession(project, directory) as session:
        spec = session.begin_next()
        calls = []

        def prepare(*args, **kwargs):
            calls.append(kwargs)
            return Path(spec["raw"])

        monkeypatch.setattr(module, "prepare_pair", prepare)
        monkeypatch.setattr(module, "outcome_from_archive", lambda *args: {"status": "synthetic-only"})
        assert module.execute_attempt(session, spec) == {"status": "synthetic-only"}
        options = calls[0]
        assert options["attempt_id"] == spec["attempt_id"]
        assert options["run_name"] == spec["run_id"]
        assert options["campaign"]["planned_pair_id"] == spec["pair_id"]
        assert options["protocol_directory"] == directory / "protocol"
        signed = session.schedule["units"][spec["sequence"]]["mode"] == "owned-signed"
        assert options["zone_preparer"] is (module.sign_workload_zones if signed else None)
        assert callable(options["prepared_callback"])


def test_dispatch_retains_setup_failure_and_requires_cleanup_before_retry(capacity_matrix, monkeypatch):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    with CampaignSession(project, directory) as session:
        spec = session.begin_next()
        monkeypatch.setattr(
            module, "read_pair", lambda *args: (_ for _ in ()).throw(ValueError("stale input"))
        )
        monkeypatch.setattr(module, "cleanup_verified", lambda spec: False)
        result = module.execute_attempt(session, spec)
        assert result["status"] == "failed" and result["error"] == "stale input"
        session.finish(spec, result)
        with pytest.raises(CampaignError, match="cleanup"):
            session.begin_next()


def test_stop_marker_prevents_dispatch_at_pair_boundary(capacity_matrix, monkeypatch):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    (directory / "STOP").touch()
    monkeypatch.setattr(module, "execute_attempt", lambda *args: pytest.fail("STOP must prevent dispatch"))
    state = module.run_campaign(project, directory)
    assert state["journal_valid_pairs"] == 0 and state["active_attempt"] is None
