"""Physical CPU separation, fresh attempt names and native-cache preparation must fail honestly."""

import copy
import hashlib
import json
import subprocess

import pytest

from dns_mitigation_lab.cli import main
from dns_mitigation_lab.config import load_config, load_experiment_config
from dns_mitigation_lab.experiments.affinity import assign_cores, cpu_list, observe_affinity, verify_tasks
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.plans import PlanError
from dns_mitigation_lab.experiments.preflight import (
    cache_preflight,
    preflight_pair,
    read_pair,
    rebase_plan,
    verify_bundle,
)
from dns_mitigation_lab.lab.smoke import LabError


def topology(cores=8):
    rows = [
        {"cpu": cpu, "package": 0, "core": cpu // 2, "siblings": f"{cpu // 2 * 2}-{cpu // 2 * 2 + 1}"}
        for cpu in range(cores * 2)
    ]
    return {"allowed": list(range(cores * 2)), "cpus": rows}


def test_distinct_physical_cores_are_used_instead_of_neighboring_smt_threads():
    data = topology()
    data["cpus"].reverse()
    placement = assign_cores(data, ["resolver", "attack-client", "client", "authority"])
    assert [row["cpu"] for row in placement.values()] == [0, 2, 4, 6]
    assert len({(r["package"], r["core"]) for r in placement.values()}) == 4


def test_insufficient_or_inconsistent_topology_is_not_silently_downgraded_to_smt():
    with pytest.raises(ValueError, match="physical cores"):
        assign_cores(topology(1), ["resolver", "client"])
    data = topology(1)
    data["cpus"][1]["core"] = 1
    with pytest.raises(ValueError, match="overlapping SMT"):
        assign_cores(data, ["resolver", "client"])
    data = topology(2)
    data["cpus"].pop()
    with pytest.raises(ValueError):
        assign_cores(data, ["resolver"])


@pytest.mark.parametrize("value", ["", "0,", "1-0", "-1", "true", "0-65536", "1-2-3"])
def test_invalid_kernel_cpu_lists_cannot_prove_affinity(value):
    with pytest.raises(ValueError):
        cpu_list(value)


def test_every_native_task_must_be_constrained_not_only_the_main_process():
    verify_tasks([{"pid": 1, "tid": 1, "allowed": "2"}, {"pid": 7, "tid": 8, "allowed": "2"}], 2)
    with pytest.raises(ValueError, match="unexpected CPU"):
        verify_tasks([{"pid": 1, "allowed": "2"}, {"pid": 7, "allowed": "2-3"}], 2)
    with pytest.raises(ValueError, match="PID 1"):
        verify_tasks([], 2)


def test_affinity_inspector_reads_only_target_pid_namespace_and_is_removed(tmp_path, monkeypatch):
    commands = []

    def checked(command, **kwargs):
        commands.append(command)
        return json.dumps([{"pid": 1, "tid": 1, "allowed": "2"}])

    def run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("dns_mitigation_lab.experiments.affinity._checked", checked)
    monkeypatch.setattr("dns_mitigation_lab.experiments.affinity._run", run)
    container = {"Id": "native-container", "HostConfig": {"CpusetCpus": "2"}}
    observe_affinity("pinned-image", container, 2, tmp_path / "affinity.json")
    start = commands[0]
    assert start[start.index("--pid") + 1] == "container:native-container"
    assert start[start.index("--network") + 1] == "none"
    assert start[start.index("--cpuset-cpus") + 1] == "2"
    assert commands[-1][1:3] == ["rm", "-f"]
    container["HostConfig"]["CpusetCpus"] = "2-3"
    with pytest.raises(ValueError, match="Docker cpuset"):
        observe_affinity("pinned-image", container, 2, tmp_path / "wrong.json")


@pytest.fixture
def planned(project):
    (project / "lab").mkdir()
    (project / "lab/compose.yaml").write_text("services: {}\n")
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, "delegation-sink-pilot"))
    unit = next(u for u in plan["schedule"] if u["resolver"] == "unbound" and u["profile"] == "default")
    path = project / "plan.json"
    path.write_text(json.dumps(plan))
    return config, plan, unit, path


def conditions(plan):
    return [
        (u["resolver"], u["profile"], u["repetition"], u["attack_qps_condition"]) for u in plan["schedule"]
    ]


def test_plan_retries_get_fresh_phase_names_without_reordering_or_mutating_parent(planned):
    _, plan, unit, _ = planned
    before = copy.deepcopy(plan)
    first, chosen = rebase_plan(plan, unit["pair_id"])
    second, other = rebase_plan(plan, unit["pair_id"])
    assert plan == before
    assert conditions(first) == conditions(second) == conditions(plan)
    assert first["parent_plan_id"] == plan["plan_id"]
    assert first["plan_id"] != second["plan_id"] != plan["plan_id"]

    def tokens(u):
        return {p[k] for p in u["phases"] for k in ("benign_namespace", "attack_namespace") if p[k]}

    assert tokens(chosen).isdisjoint(tokens(unit))
    assert tokens(chosen).isdisjoint(tokens(other))
    assert not first["execution_ready"]
    assert [p["phase"] for p in chosen["phases"]] == ["idle-baseline", "loaded"]


@pytest.mark.parametrize("mutation", ["namespace", "repetitions", "seed", "compose"])
def test_tampered_or_stale_parent_is_rejected_before_container_preparation(planned, mutation):
    config, plan, unit, path = planned
    if mutation == "namespace":
        unit["phases"][0]["benign_namespace"] = "forged"
    elif mutation == "repetitions":
        plan["repetitions"] = 1
    elif mutation == "seed":
        plan["seed"] += 1
    else:
        (config.root / "lab/compose.yaml").write_text("# changed after planning\n")
    path.write_text(json.dumps(plan))
    with pytest.raises(PlanError):
        read_pair(config, path, unit["pair_id"])


def test_bundle_tampering_is_not_accepted_as_the_planned_workload(tmp_path):
    names = ["benign.txt", "attack.txt", "root.zone", "authority.zone"]
    for name in names:
        (tmp_path / name).write_text(name)
    manifest = {
        "status": "materialized",
        "files_sha256": {name: hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() for name in names},
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    verify_bundle(tmp_path)
    (tmp_path / "attack.txt").write_text("altered")
    with pytest.raises(ValueError, match="hash mismatch"):
        verify_bundle(tmp_path)


class CacheAdapter:
    cache_proof = "fixture-native-proof"

    def __init__(self):
        self.operations = []

    def probe_cache(self, execute, client, resolver):
        self.operations.append("probe")
        return "warm" if len(self.operations) == 1 else "cold"

    def cache_hit(self, output):
        return output == "warm"

    def cache_miss(self, output):
        return output == "cold"

    def reset_cache(self, execute):
        self.operations.append("reset")
        return "native reset complete"


def test_final_cache_reset_follows_all_observing_queries(tmp_path):
    adapter = CacheAdapter()
    answer = ";; status: NOERROR\n;; flags: qr rd ra;\nfirewall.home.lan. 86400 IN A 127.0.0.207\n"
    calls = []

    def client(command):
        calls.append(command)
        return answer

    result = cache_preflight(adapter, lambda _: "", client, "172.30.56.4", tmp_path)
    assert adapter.operations == ["probe", "reset", "probe", "reset"]
    assert len(calls) == 2
    assert result["final_reset_after_observing_queries"]
    assert result["outstanding_work_drain"] == "not-verified"


def test_failed_baseline_blocks_loaded_preflight_and_preserves_both_states(planned, monkeypatch):
    config, _, unit, path = planned
    calls = []
    monkeypatch.setattr("dns_mitigation_lab.experiments.preflight._checked", lambda *a, **k: "")
    monkeypatch.setattr("dns_mitigation_lab.experiments.preflight.docker_topology", lambda _: topology())

    def phase(project, attempt_path, selected, planned_phase, directory, placement):
        calls.append(planned_phase["phase"])
        directory.mkdir()
        (directory / "summary.json").write_text(json.dumps({"status": "failed", "cleanup": "completed"}))
        raise LabError("baseline failure")

    monkeypatch.setattr("dns_mitigation_lab.experiments.preflight._phase", phase)
    with pytest.raises(LabError, match="baseline failure"):
        preflight_pair(config, path, unit["pair_id"])
    assert calls == ["idle-baseline"]
    (summary,) = (config.root / "data/smoke/raw").glob("*/summary.json")
    result = json.loads(summary.read_text())
    assert result["status"] == "failed"
    assert [p["status"] for p in result["phases"]] == ["failed", "not-started"]
    assert not result["workload_executed"]


def test_invalid_preflight_cli_has_no_traceback_or_docker_call(project, capsys):
    assert (
        main(
            [
                "experiment",
                "preflight",
                "--root",
                str(project),
                "--plan",
                str(project / "missing.json"),
                "--pair-id",
                "unknown",
            ]
        )
        == 2
    )
    result = capsys.readouterr()
    assert "Configuration error:" in result.err and "Traceback" not in result.err


@pytest.mark.parametrize("failure", ["logs", "logs-exit", "down", "network"])
def test_partial_startup_always_attempts_teardown_and_reports_cleanup(planned, monkeypatch, failure):
    from dns_mitigation_lab.experiments.preflight import _phase

    config, _, unit, plan_path = planned
    bundle = config.root / "bundle"
    bundle.mkdir()
    for name in ("root.zone", "authority.zone", "benign.txt", "attack.txt"):
        (bundle / name).write_text("attack0 IN NS ns0.invalid.\n" if name == "authority.zone" else "")
    manifest = {
        "status": "materialized",
        "upstream": {"image": "fixture-image"},
        "files_sha256": {
            name: hashlib.sha256((bundle / name).read_bytes()).hexdigest()
            for name in ("root.zone", "authority.zone", "benign.txt", "attack.txt")
        },
        "target_policy": {"sink_address": "172.30.56.6"},
        "dnssec_policy": {"mode": "unsigned"},
        "workload": {"referrals": {"records": 1}},
    }
    (bundle / "manifest.json").write_text(json.dumps(manifest))
    prefix = "dns_mitigation_lab.experiments.preflight."
    monkeypatch.setattr(prefix + "materialize", lambda *a: bundle)
    monkeypatch.setattr(prefix + "_check_network_available", lambda *a: None)
    monkeypatch.setattr(prefix + "_render", lambda *a, **kw: {"root": "172.30.56.2"})
    monkeypatch.setattr(prefix + "_environment", lambda *a: {})
    commands = []

    def checked(command, **kwargs):
        commands.append(command)
        if command[-2:] == ["--format", "json"]:
            raise LabError("Cannot resolve Compose")
        if failure == "network" and command[1:3] == ["network", "ls"]:
            return "network-not-removed"
        return ""

    def run(command, **kwargs):
        commands.append(command)
        if failure == "logs" and "logs" in command:
            raise LabError("Log collection timed out")
        code = int(
            (failure == "down" and "down" in command) or (failure == "logs-exit" and "logs" in command)
        )
        return subprocess.CompletedProcess(command, code, "", "")

    monkeypatch.setattr(prefix + "_checked", checked)
    monkeypatch.setattr(prefix + "_run", run)
    directory = config.root / "phase"
    with pytest.raises(LabError, match="Cannot resolve Compose"):
        _phase(
            config,
            plan_path,
            unit,
            unit["phases"][0],
            directory,
            assign_cores(
                topology(),
                [
                    "resolver",
                    "attack-client",
                    "client",
                    "root",
                    "authority",
                    "capture",
                    "sink",
                    "sink-capture",
                ],
            ),
        )
    assert any("down" in command for command in commands)
    summary = json.loads((directory / "summary.json").read_text())
    assert summary["status"] == "failed" and not summary["workload_executed"]
    assert summary["cleanup"] == ("completed" if failure in ("logs", "logs-exit") else "failed")
    if failure == "logs":
        assert "timed out" in summary["logs_error"]
    if failure == "logs-exit":
        assert "log collection failed" in summary["logs_error"]
