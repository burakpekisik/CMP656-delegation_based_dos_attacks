"""Target selection, bounded referral shape and cross-capture correspondence are explicit."""

import json
import subprocess
from collections import Counter

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_experiment_config, target_policy
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.lab.delegation import (
    corroborate_target,
    prepare_probe,
    recursive_result,
    udp_questions,
    verify_delegation,
    wait_benign,
)
from dns_mitigation_lab.lab.smoke import LabError
from dns_mitigation_lab.workloads.dnssim import INPUTS, WorkloadError, materialize


@pytest.fixture
def original_inputs():
    inputs = dict.fromkeys(INPUTS, b"original generator provenance\n")
    inputs[INPUTS[0]] = b"b0.home.lan. A\nb1.home.lan. A\nb0.home.lan. A\n"
    inputs[INPUTS[1]] = b"attack0.home.lan. A\nattack1.home.lan. A\nattack0.home.lan. A\n"
    inputs[INPUTS[2]] = (
        b"$ORIGIN home.lan.\n$TTL 86400\nns1 IN A 127.0.0.200\nfirewall IN A 127.0.0.207\n"
        b"attack0 IN NS ns0.fake0.fake0.\nattack0 IN NS ns1.fake1.fake0.\n"
        b"attack1 IN NS ns0.fake0.fake1.\nattack1 IN NS ns1.fake1.fake1.\n* IN A 127.0.0.212\n"
    )
    inputs[INPUTS[3]] = b"a.root-servers.net. IN A 127.0.0.2\n* IN A 127.0.0.89\n"
    return inputs


def test_historical_default_and_opt_in_fixed_sink_have_distinct_explicit_policies(project):
    config = load_config(project)
    original = load_experiment_config(config, "delegation-cost")
    isolated = load_experiment_config(config, "delegation-sink-pilot")
    assert original.target_mode == "original-loopback"
    assert target_policy(config, original.target_mode)["effective_address"] == "127.0.0.89"
    assert target_policy(config, isolated.target_mode)["sink_address"] == "172.30.56.6"
    path = project / "configs/lab.toml"
    path.write_text(path.read_text().replace("172.30.56.0/24", "10.66.0.0/24"))
    assert target_policy(load_config(project), "isolated-sink")["effective_address"] == "10.66.0.6"


def test_omitted_target_mode_preserves_original_instead_of_silently_enabling_sink(project):
    path = project / "configs/experiments/delegation-cost.toml"
    path.write_text(path.read_text().replace('target_mode = "original-loopback"\n', ""))
    assert load_experiment_config(load_config(project), "delegation-cost").target_mode == "original-loopback"


@pytest.mark.parametrize("mode", ["", "public", "auto", True, None])
def test_unknown_treatment_is_rejected(project, mode):
    with pytest.raises(ConfigError, match="target_mode"):
        target_policy(load_config(project), mode)


@pytest.mark.parametrize(
    "experiment,mode", [("delegation-cost", "original-loopback"), ("delegation-sink-pilot", "isolated-sink")]
)
def test_plan_and_materialized_root_agree_without_changing_benign_answers(
    project, original_inputs, monkeypatch, experiment, mode
):
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, experiment))
    selected = next(u for u in plan["schedule"] if u["profile_supported"])
    plan_path = project / "plan.json"
    plan_path.write_text(json.dumps(plan))
    monkeypatch.setattr("dns_mitigation_lab.workloads.dnssim.verified_inputs", lambda _: original_inputs)
    output = materialize(config, plan_path, selected["phases"][1]["run_id"])
    manifest = json.loads((output / "manifest.json").read_text())
    assert manifest["target_policy"] == plan["target_policy"] == target_policy(config, mode)
    assert "* IN A " + plan["target_policy"]["effective_address"] in (output / "root.zone").read_text()
    authority = (output / "authority.zone").read_text()
    assert "127.0.0.212" in authority and "firewall IN A 127.0.0.207" in authority
    assert manifest["workload"]["referrals"]["records"] == 4
    assert not manifest["execution_ready"]


def test_plan_cannot_switch_treatment_after_config_was_hashed(project, original_inputs, monkeypatch):
    config = load_config(project)
    plan = build_plan(config, load_experiment_config(config, "delegation-cost"))
    plan["target_policy"] = target_policy(config, "isolated-sink")
    selected = next(u for u in plan["schedule"] if u["profile_supported"])
    path = project / "plan.json"
    path.write_text(json.dumps(plan))
    monkeypatch.setattr("dns_mitigation_lab.workloads.dnssim.verified_inputs", lambda _: original_inputs)
    with pytest.raises(WorkloadError, match="target policy"):
        materialize(config, path, selected["phases"][1]["run_id"])
    assert not (project / ".tmp/workloads").exists()


def test_functional_probe_serves_one_original_referral_and_discloses_full_source_shape(original_inputs):
    files, case = prepare_probe(original_inputs, "a" * 32, "172.30.56.2", "172.30.56.3", "172.30.56.6")
    referrals = [line for line in files["authority.zone"].splitlines() if line.startswith("attack")]
    assert len(referrals) == case["served_referrals"] == 1
    assert case["source_referrals"]["records"] == 4
    assert case["source_referrals"]["per_owner"] == 2
    assert referrals[0].split()[0] == case["owner"]
    assert referrals[0].split()[-1] == case["nameserver"]
    assert "* IN A 172.30.56.6" in files["root.zone"]


def test_sink_changes_only_the_root_wildcard_and_never_mutates_original_bytes(original_inputs):
    original_inputs[INPUTS[3]] += b"control.example. IN A 127.0.0.89\n"
    before = original_inputs.copy()
    files, _ = prepare_probe(original_inputs, "a" * 32, "172.30.56.2", "172.30.56.3", "172.30.56.6")
    assert "* IN A 172.30.56.6" in files["root.zone"]
    assert "control.example. IN A 127.0.0.89" in files["root.zone"]
    assert original_inputs == before


@pytest.mark.parametrize("sink", ["8.8.8.8", "127.0.0.89"])
def test_controlled_sink_cannot_be_public_or_loopback(original_inputs, sink):
    with pytest.raises(WorkloadError, match="RFC1918"):
        prepare_probe(original_inputs, "a" * 32, "172.30.56.2", "172.30.56.3", sink)


def test_packet_correlation_preserves_retries_and_dns_case_insensitivity():
    line = "1.0 IP 172.30.56.4.1234 > 172.30.56.6.53: 7% [1au] A? AttAcK.home.lan. (80)\n"
    packets = udp_questions(line * 2, "attack.home.lan.", "172.30.56.6", "172.30.56.4")
    assert packets == Counter({("172.30.56.4", 1234, 7, "A"): 2})
    assert not udp_questions(line, "other.home.lan.", "172.30.56.6")
    assert not udp_questions(line, "attack.home.lan.", "172.30.56.7")
    assert not udp_questions(line, "attack.home.lan.", "172.30.56.6", "172.30.56.5")
    corroborate_target(packets, packets)
    with pytest.raises(ValueError, match="same delegated"):
        corroborate_target(packets, Counter({("172.30.56.4", 1234, 7, "A"): 1}))
    with pytest.raises(ValueError):
        corroborate_target(Counter(), Counter())


def test_intentional_servfail_and_client_timeout_are_not_valid_benign_answers_or_zero_latency():
    text = ";; status: SERVFAIL, id: 7\n;; flags: qr rd ra;\n;attack.home.lan. IN A\n"
    assert recursive_result(0, text, "attack.home.lan.") == {
        "exit_code": 0,
        "rcode": "SERVFAIL",
        "timed_out": False,
    }
    assert recursive_result(9, "connection timed out", "attack.home.lan.") == {
        "exit_code": 9,
        "rcode": None,
        "timed_out": True,
    }
    with pytest.raises(ValueError):
        recursive_result(0, text, "other.home.lan.")
    with pytest.raises(ValueError):
        recursive_result(9, "connection refused", "attack.home.lan.")


def test_readiness_retries_exec_timeout_but_requires_real_expected_answer(tmp_path, monkeypatch):
    monkeypatch.setattr("dns_mitigation_lab.lab.delegation.time.sleep", lambda _: None)
    calls = []
    good = ";; status: NOERROR\n;; flags: qr rd ra;\nb0.home.lan. 86400 IN A 127.0.0.212\n"

    def query():
        calls.append(True)
        if len(calls) == 1:
            raise LabError("transient exec timeout")
        return subprocess.CompletedProcess([], 0, good, "")

    output = tmp_path / "attempts.txt"
    wait_benign(query, output, "b0.home.lan.", "127.0.0.212")
    assert len(calls) == 2
    assert "transient exec timeout" in output.read_text() and good in output.read_text()


def test_readiness_cannot_run_forever_or_accept_wrong_data(tmp_path, monkeypatch):
    monkeypatch.setattr("dns_mitigation_lab.lab.delegation.time.sleep", lambda _: None)
    calls = []

    def query():
        calls.append(True)
        return subprocess.CompletedProcess([], 0, "status: SERVFAIL", "")

    with pytest.raises(LabError, match="bounded readiness"):
        wait_benign(query, tmp_path / "attempts.txt", "b0.home.lan.", "127.0.0.212")
    assert len(calls) == 30


@pytest.mark.parametrize("logs_timeout", [False, True])
def test_probe_failure_retains_evidence_and_cleans_up_even_if_logs_time_out(
    project, original_inputs, monkeypatch, logs_timeout
):
    (project / "lab").mkdir()
    (project / "lab/compose.yaml").write_text("services: {}\n")
    source = project / "external/dnssim"
    for name, text in [
        ("nsd_root/net.forward", original_inputs[INPUTS[3]]),
        ("nsd_attack/home.lan.forward", original_inputs[INPUTS[2]]),
    ]:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text)
    monkeypatch.setattr("dns_mitigation_lab.lab.delegation.verified_inputs", lambda _: original_inputs)
    monkeypatch.setattr("dns_mitigation_lab.lab.delegation._check_network_available", lambda _: None)
    calls = []

    def checked(command, **kwargs):
        if command[-2:] == ["up", "-d"]:
            raise LabError("simulated startup failure")
        return "{}"

    def run(command, **kwargs):
        calls.append(command)
        if logs_timeout and "logs" in command:
            raise LabError("simulated logs timeout")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("dns_mitigation_lab.lab.delegation._checked", checked)
    monkeypatch.setattr("dns_mitigation_lab.lab.delegation._run", run)
    with pytest.raises(LabError, match="startup failure"):
        verify_delegation(load_config(project))
    assert any("down" in command for command in calls)
    (path,) = (project / "data/smoke/raw").glob("*/summary.json")
    summary = json.loads(path.read_text())
    assert summary["status"] == "failed" and summary["cleanup"] == "completed"
    assert summary["case"]["served_referrals"] == 1


def test_authority_readiness_waits_for_an_authoritative_answer_then_stops(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from dns_mitigation_lab.lab import delegation as module
    from dns_mitigation_lab.lab.smoke import LabError

    good = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa rd; QUERY: 1\n"
        "b0.b-x.home.lan. 86400 IN A 127.0.0.212\n"
    )
    replies = iter(
        [
            SimpleNamespace(returncode=9, stdout="", stderr=";; connection timed out"),
            SimpleNamespace(returncode=0, stdout=good.replace(" aa", ""), stderr=""),
            SimpleNamespace(returncode=0, stdout=good, stderr=""),
        ]
    )
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    out = tmp_path / "authority-readiness.txt"
    module.wait_authority(lambda: next(replies), out, "b0.b-x.home.lan.", "127.0.0.212")
    assert out.read_text().count("HEADER") == 2 and "connection timed out" in out.read_text()
    monkeypatch.setattr(module.time, "monotonic", iter([0, 0, 100, 100]).__next__)
    with pytest.raises(LabError):
        module.wait_authority(
            lambda: SimpleNamespace(returncode=9, stdout="", stderr=""), tmp_path / "x.txt", "n.", "1.1.1.1"
        )
