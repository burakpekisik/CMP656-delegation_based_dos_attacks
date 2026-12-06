"""Synthetic owned-object lifecycle tests never start Docker or generate DNS measurements."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments import recovery as module
from dns_mitigation_lab.experiments.campaign import (
    CampaignError,
    CampaignSession,
    campaign_state,
    register_campaign,
)
from dns_mitigation_lab.experiments.protocol import write_protocol


@pytest.fixture
def owned_lab(project):
    config = load_config(project)
    token = "a" * 32
    run = "20261206T120000Z-campaign-" + token[:10]
    raw = config.paths_for("study").raw / run
    spec = {"attempt_id": "p" + token, "run_id": run, "raw": str(raw)}
    name = module.owned_projects(spec)[0]
    container = {
        "Id": "b" * 64,
        "Name": name + "-resolver-1",
        "Config": {
            "Labels": {
                "com.docker.compose.project": name,
                "com.docker.compose.project.config_files": str(project / "lab/compose.yaml")
                + ","
                + str(raw / "idle-baseline/compose.preflight.json"),
            }
        },
    }
    network = {
        "Id": "c" * 64,
        "Name": name + "_lab",
        "Internal": True,
        "IPAM": {"Config": [{"Subnet": str(config.lab.subnet)}]},
        "Labels": {"com.docker.compose.project": name},
        "Containers": {container["Id"]: {}},
    }
    return config, spec, container, network


def fake_engine(monkeypatch, spec, container, network, *, helpers=None):
    calls, objects = [], {"container": [container], "network": [network]}
    helpers = helpers or []

    def checked(args, **kwargs):
        calls.append(args)
        kind, action = args[1:3]
        if action == "ls":
            criterion = args[args.index("--filter") + 1]
            if criterion.startswith("name=cmp656-dnssec-sign-"):
                return "\n".join(o["Id"] for o in helpers)
            if criterion.startswith(("id=", "name=cmp656-affinity-")):
                return ""
            name = criterion.split("=", 2)[-1]
            return "\n".join(
                o["Id"]
                for o in objects[kind]
                if (
                    o["Name"].removesuffix("-resolver-1")
                    if kind == "container"
                    else o["Labels"]["com.docker.compose.project"]
                )
                == name
            )
        if action == "inspect":
            candidates = objects[kind] + (helpers if kind == "container" else [])
            return json.dumps([o for o in candidates if o["Id"] in args[3:]])
        if action == "rm":
            objects[kind] = [o for o in objects[kind] if o["Id"] != args[-1]]
            return args[-1]
        raise AssertionError(args)

    monkeypatch.setattr(module, "_checked", checked)
    monkeypatch.setattr(module, "cleanup_verified", lambda spec: not any(objects.values()))
    return calls


def test_recovery_inspects_full_ids_and_removes_only_the_allocated_objects(owned_lab, monkeypatch):
    config, spec, container, network = owned_lab
    calls = fake_engine(monkeypatch, spec, container, network)
    records = []
    assert module.cleanup_owned(config, spec, "pinned-image", records)
    mutations = [args for args in calls if args[2] == "rm"]
    assert mutations == [
        ["docker", "container", "rm", "--force", container["Id"]],
        ["docker", "network", "rm", network["Id"]],
    ]
    assert all("compose" not in args for args in calls)
    assert len(records) == len(calls)


@pytest.mark.parametrize("foreign", ["config", "endpoint", "label", "subnet"])
def test_foreign_objects_block_all_mutation(owned_lab, monkeypatch, foreign):
    config, spec, container, network = owned_lab
    if foreign == "config":
        container["Config"]["Labels"]["com.docker.compose.project.config_files"] = "/foreign/compose.yaml"
    elif foreign == "endpoint":
        network["Containers"]["f" * 64] = {}
    elif foreign == "subnet":
        network["IPAM"]["Config"][0]["Subnet"] = "172.31.0.0/16"
    else:
        # Discovery is mocked explicitly so inspect can reveal an ownership change/race.
        container["Config"]["Labels"]["com.docker.compose.project"] = "foreign"
    calls = fake_engine(monkeypatch, spec, container, network)
    with pytest.raises(CampaignError):
        module.cleanup_owned(config, spec, "pinned-image", [])
    assert not any(args[2] == "rm" for args in calls)


def test_foreign_signing_helper_is_preserved_while_exact_private_mount_is_owned(owned_lab, monkeypatch):
    config, spec, container, network = owned_lab
    own = {
        "Id": "d" * 64,
        "Name": "/cmp656-dnssec-sign-owned",
        "Config": {"Image": "pinned-image"},
        "HostConfig": {"NetworkMode": "none"},
        "Mounts": [{"Source": str(Path(spec["raw"]) / "loaded/signing-private"), "Destination": "/work"}],
    }
    foreign = {
        **own,
        "Id": "e" * 64,
        "Mounts": [{"Source": "/foreign/signing-private", "Destination": "/work"}],
    }
    calls = fake_engine(monkeypatch, spec, container, network, helpers=[own, foreign])
    assert module.cleanup_owned(config, spec, "pinned-image", [])
    removed = [args[-1] for args in calls if args[2] == "rm"]
    assert own["Id"] in removed and foreign["Id"] not in removed


@pytest.mark.parametrize("active", [True, False])
def test_incomplete_raw_stays_failed_after_cleanup_and_retry_gets_fresh_identity(
    capacity_matrix, monkeypatch, active
):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    with CampaignSession(project, directory) as session:
        first = session.begin_next()
        raw = Path(first["raw"])
        raw.mkdir(parents=True)
        (raw / "partial.txt").write_text("partial native evidence\n")
        if not active:
            session.finish(
                first, {"status": "failed", "error": "synthetic interruption", "cleanup_verified": False}
            )
    monkeypatch.setattr(module, "cleanup_owned", lambda *args: True)
    state = module.recover_campaign(project, directory)
    assert state["active_attempt"] is None and state["journal_valid_pairs"] == 0
    attempt = state["units"][0]["attempts"][0]
    assert attempt["status"] == "failed" and attempt["cleanup_verified"] is True
    assert (raw / "partial.txt").read_text() == "partial native evidence\n"
    proof = json.loads((Path(attempt["recovery"]["path"]) / "recovery.json").read_text())
    assert proof["raw_files_sha256"]["partial.txt"]
    with CampaignSession(project, directory) as session:
        second = session.begin_next()
        assert second["pair_id"] == first["pair_id"] and second["attempt_id"] != first["attempt_id"]


def test_recovery_failure_retains_active_attempt_and_publishes_diagnostic(capacity_matrix, monkeypatch):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    with CampaignSession(project, directory) as session:
        first = session.begin_next()
    monkeypatch.setattr(module, "cleanup_owned", lambda *args: False)
    with pytest.raises(CampaignError, match="retained recovery"):
        module.recover_campaign(project, directory)
    assert campaign_state(project, directory)["active_attempt"] == first
    reports = list(project.paths_for("study").processed.glob("*-recovery-*/recovery.json"))
    assert len(reports) == 1 and json.loads(reports[0].read_text())["cleanup_verified"] is False


def test_recovery_of_completed_archive_keeps_its_invalid_classification(capacity_matrix, monkeypatch):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    with CampaignSession(project, directory) as session:
        first = session.begin_next()
    monkeypatch.setattr(module, "cleanup_owned", lambda *args: True)
    monkeypatch.setattr(
        module,
        "outcome_from_archive",
        lambda *args: {"status": "invalid", "cleanup_verified": True, "error": "synthetic pacing violation"},
    )
    state = module.recover_campaign(project, directory)
    assert state["units"][0]["status"] == "invalid" and state["journal_valid_pairs"] == 0
    assert state["units"][0]["attempts"][0]["error"] == "synthetic pacing violation"
    assert first["pair_id"] == state["units"][0]["attempts"][0]["pair_id"]


def test_changed_cleanup_proof_cannot_silently_advance_a_recovered_attempt(capacity_matrix, monkeypatch):
    project, analyses = capacity_matrix
    directory = register_campaign(project, write_protocol(project, analyses))
    with CampaignSession(project, directory) as session:
        first = session.begin_next()
        session.finish(
            first, {"status": "failed", "error": "synthetic unclean startup", "cleanup_verified": False}
        )
    monkeypatch.setattr(module, "cleanup_owned", lambda *args: True)
    state = module.recover_campaign(project, directory)
    proof = Path(state["units"][0]["attempts"][0]["recovery"]["path"]) / "recovery.json"
    proof.write_text("{}\n")
    with pytest.raises(CampaignError, match="recovery evidence"):
        campaign_state(project, directory)
