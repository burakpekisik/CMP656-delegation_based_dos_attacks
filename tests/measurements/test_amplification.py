"""Observed inputs and stream reconstruction define the denominator; captures never get added together."""

import json

import pytest

from dns_mitigation_lab.measurements.amplification import analyze_amplification, namespace
from dns_mitigation_lab.measurements.dnsperf import MeasurementError

ADDR = {
    "root": "172.30.56.2",
    "authority": "172.30.56.3",
    "resolver": "172.30.56.4",
    "client": "172.30.56.5",
    "sink": "172.30.56.6",
    "attack-client": "172.30.56.7",
}


def result(root, phase="loaded"):
    directory = root / phase
    manifest = json.loads((directory / "workload/manifest.json").read_text())
    return analyze_amplification(directory, manifest, ADDR)


def test_udp_tcp_queries_retransmissions_and_packet_counts_are_distinct(pair_archive):
    _, root = pair_archive()
    loaded = result(root)
    assert loaded["incoming"]["attack"]["queries"] == 1
    assert loaded["upstream_dns_queries"]["authority"]["attack.udp"] == 1
    assert loaded["upstream_dns_queries"]["authority"]["attack.tcp"] == 1
    assert loaded["expansion"]["tagged_upstream_dns_queries_per_attack_input"] == 3
    assert loaded["expansion"]["tagged_target_dns_queries_per_attack_input"] == 1
    assert loaded["expansion"]["capture_tagged_outgoing_ipv4_packets_per_attack_input"] == 6
    assert loaded["target_udp_corroboration"] == {"emitted": 1, "received": 1, "matched": True}
    assert loaded["tcp_flows"][0]["request_retransmitted_bytes"] > 0
    assert not loaded["campaign_valid"] and loaded["outstanding_work_drain"] == "not-verified"
    baseline = result(root, "idle-baseline")
    assert baseline["expansion"]["tagged_upstream_dns_queries_per_attack_input"] is None


def test_shared_tcp_connection_does_not_arbitrarily_assign_transport_to_attack(pair_archive):
    _, root = pair_archive(shared=True)
    loaded = result(root)
    assert loaded["tcp_flows"][0]["namespace"] == "unattributed"
    assert loaded["upstream_dns_queries"]["authority"]["benign.tcp"] == 1
    assert loaded["expansion"]["tagged_upstream_dns_queries_per_attack_input"] == 3
    assert loaded["expansion"]["capture_tagged_outgoing_ipv4_packets_per_attack_input"] == 2
    assert loaded["outgoing_transport"]["authority"]["unattributed"]["packets"] == 5


def test_mismatched_target_capture_is_missing_corroboration_not_zero_target_expansion(pair_archive):
    _, root = pair_archive(missing_target=True)
    loaded = result(root)
    assert not loaded["target_udp_corroboration"]["matched"]
    assert loaded["target_udp_corroboration"]["emitted"] == 1
    assert loaded["expansion"]["tagged_target_dns_queries_per_attack_input"] is None
    assert loaded["coverage"]["issues"]


def test_input_type_must_match_the_archived_query_file(pair_archive):
    _, root = pair_archive(wrong_attack_type=True)
    with pytest.raises(MeasurementError, match="immutable query-file prefix"):
        result(root)


@pytest.mark.parametrize(
    "name,expected",
    [
        ("B-RUN.home.lan.", "benign"),
        ("attack0.a-run.home.lan.", "attack"),
        ("ns0.fake0.fake0-a-run.", "attack"),
        ("a-run-other.", "untagged"),
        ("home.lan.", "untagged"),
    ],
)
def test_namespace_scope_includes_ns_target_tlds_without_substring_false_matches(name, expected):
    assert namespace(name, "b-run", "a-run") == expected
