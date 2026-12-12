"""The follow-up preserves attack inputs and explicitly validates cross-zone legitimate answers."""

from pathlib import Path

import dns.flags
import dns.message
import dns.rrset
import pytest

from dns_mitigation_lab.experiments.budget_cost import (
    CONDITIONS,
    event,
    inventory,
    kernel_condition,
    read_events,
    workload,
)
from dns_mitigation_lab.lab.smoke import LabError
from dns_mitigation_lab.measurements.client import answer_kind
from dns_mitigation_lab.workloads.dnssim import INPUTS, adapt_inputs


@pytest.fixture
def original_inputs():
    inputs = dict.fromkeys(INPUTS, b"pinned generator fixture\n")
    inputs[INPUTS[0]] = b"b0.home.lan. A\n"
    inputs[INPUTS[1]] = b"attack0.home.lan. A\nattack0.home.lan. A\n"
    inputs[INPUTS[2]] = (
        b"$ORIGIN home.lan.\n$TTL 86400\nfirewall IN A 127.0.0.207\n"
        b"attack0 IN NS ns0.fake0.fake0.\n* IN A 127.0.0.212\n"
    )
    inputs[INPUTS[3]] = b"a.root-servers.net. IN A 127.0.0.2\n* IN A 127.0.0.89\n"
    return inputs


def response():
    reply = dns.message.make_response(dns.message.make_query("b0.s0.home.lan.", "A"))
    reply.flags |= dns.flags.RA
    reply.answer = [
        dns.rrset.from_text("b0.s0.home.lan.", 60, "IN", "CNAME", "b0.s1.home.lan."),
        dns.rrset.from_text("b0.s1.home.lan.", 60, "IN", "A", "127.0.0.212"),
    ]
    return reply


def test_cname_policy_is_explicit_and_does_not_weaken_original_a_only_validation():
    reply = response()
    assert answer_kind(reply, "b0.s0.home.lan.", "127.0.0.212") == "unexpected-answer"
    assert answer_kind(reply, "b0.s0.home.lan.", "127.0.0.212", cname_links=1) == "valid-expected-answer"
    reply.answer[0] = dns.rrset.from_text("other.home.lan.", 60, "IN", "CNAME", "b0.s1.home.lan.")
    assert answer_kind(reply, "b0.s0.home.lan.", "127.0.0.212", cname_links=1) == "unexpected-answer"


def test_cname_terminal_owner_address_and_record_count_are_required():
    reply = response()
    reply.answer[-1] = dns.rrset.from_text("other.home.lan.", 60, "IN", "A", "127.0.0.212")
    assert answer_kind(reply, "b0.s0.home.lan.", "127.0.0.212", cname_links=1) == "unexpected-answer"
    reply = response()
    reply.answer.append(dns.rrset.from_text("foreign.home.lan.", 60, "IN", "A", "127.0.0.212"))
    assert answer_kind(reply, "b0.s0.home.lan.", "127.0.0.212", cname_links=1) == "unexpected-answer"
    reply = response()
    reply.flags |= dns.flags.TC
    assert answer_kind(reply, "b0.s0.home.lan.", "127.0.0.212", cname_links=1) == "truncated"


def test_budget_conditions_keep_global_and_resetting_unbound_knobs_distinct():
    assert len(CONDITIONS) == 6
    assert {c["value"] for c in CONDITIONS if c["resolver"] == "unbound"} == {16, None, 800}
    assert all(c["knob"] == "max-global-quota" for c in CONDITIONS if c["resolver"] == "unbound")


def test_arm_keeps_original_attack_bytes_and_scopes_child_zones_per_legitimate_owner(original_inputs):
    phase = {"run_id": "p" + "a" * 32 + "-u000001-l", "phase": "loaded"}
    phase.update(benign_namespace="b-" + phase["run_id"], attack_namespace="a-" + phase["run_id"])
    addresses = {"root": "172.30.56.2", "authority": "172.30.56.3", "sink": "172.30.56.6"}
    original, _ = adapt_inputs(
        original_inputs, phase, addresses["root"], addresses["authority"], sink_ip=addresses["sink"]
    )
    files, metadata = workload(original_inputs, phase, addresses)
    assert files["attack.txt"] == original["attack.txt"]
    assert files["root.zone"] == original["root.zone"]
    assert len(files["benign.txt"].splitlines()) == 50
    policy = metadata["cname_policy"]
    assert [list(policy.values()).count(n) for n in (0, 4, 8)] == [17, 17, 16]
    assert len(metadata["child_zones"]) == 17 + 17 * 5 + 16 * 9
    assert all(phase["benign_namespace"] in spec["zone"] for spec in metadata["child_zones"].values())
    assert all("IN NS" in files[name] for name in metadata["child_zones"])


def test_inventory_binds_measurement_source_and_protocol_but_not_outputs():
    root = Path(__file__).resolve().parents[2]
    files = inventory(root)
    assert "src/dns_mitigation_lab/measurements/client.py" in files
    assert "docs/decisions/0046-native-budget-mitigation-cost.md" in files
    assert not any(key.startswith(("data/", "reports/")) for key in files)


def test_kernel_identity_uses_verified_nested_observation_and_ignores_namespace_instance():
    snapshot = {
        "status": "completed",
        "container_id": "ephemeral",
        "observation": {
            "status": "passed",
            "kernel": "lab-kernel",
            "values": {"icmp_ratemask": 6168},
            "net_namespace": "net:[123]",
        },
    }
    assert kernel_condition(snapshot) == {"kernel": "lab-kernel", "values": {"icmp_ratemask": 6168}}
    snapshot["observation"]["status"] = "failed"
    with pytest.raises(LabError, match="not verified"):
        kernel_condition(snapshot)


def test_outcome_chain_refuses_edited_prior_events(tmp_path):
    event(tmp_path, {"kind": "pilot", "status": "valid"})
    event(tmp_path, {"kind": "pilot", "status": "failed"})
    assert len(read_events(tmp_path)) == 2
    p = tmp_path / "event-0000.json"
    p.write_text(p.read_text().replace('"valid"', '"failed"'))
    with pytest.raises(LabError, match="hash chain"):
        read_events(tmp_path)
