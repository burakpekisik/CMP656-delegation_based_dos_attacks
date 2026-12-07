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


def _loopback_archive(tmp_path, *, received=True, emitted=True):
    import dns.message

    from tests.measurements.conftest import datagram, native_output, pcap

    run_id = "run"
    bname, aname = "b0.b-run.home.lan.", "attack0.a-run.home.lan."
    directory = tmp_path / "loaded"
    (directory / "workload").mkdir(parents=True)
    (directory / "workload/benign.txt").write_text(bname + " A\n")
    (directory / "workload/attack.txt").write_text(aname + " A\n")
    for stream, name in (("benign", bname), ("attack", aname)):
        folder = directory / "events" / stream
        folder.mkdir(parents=True)
        (folder / "stdout.txt").write_text(native_output(name))
    resolver = ADDR["resolver"]
    frames = [
        datagram(dns.message.make_query(bname, "A", id=1), ADDR["client"], resolver, 10000, 53, 10),
        datagram(dns.message.make_query(aname, "A", id=2), ADDR["attack-client"], resolver, 11000, 53, 11),
    ]
    target = dns.message.make_query("ns0.fake0.fake0-a-run.", "A", id=3)
    out = datagram(target, "127.0.0.1", "127.0.0.89", 23000, 53, 11.2)
    host = datagram(target, "127.0.0.1", "127.0.0.89", 23000, 53, 11.2001)

    def with_type(frame, kind):
        return frame[0], kind.to_bytes(2, "big") + frame[1][2:]

    if emitted:
        frames.append(with_type(out, 4))
    if received:
        frames.append(with_type(host, 0))
    pcap(directory / "evidence/resolver.pcap", frames)
    manifest = {
        "run_id": run_id,
        "phase": "loaded",
        "target_policy": {
            "mode": "original-loopback",
            "effective_address": "127.0.0.89",
            "sink_address": None,
        },
    }
    addresses = {k: v for k, v in ADDR.items() if k != "sink"}
    return directory, manifest, addresses


def test_original_loopback_packets_seen_once_as_host_incoming_are_counted_once(tmp_path):
    directory, manifest, addresses = _loopback_archive(tmp_path, emitted=False)
    loaded = analyze_amplification(directory, manifest, addresses)
    assert loaded["upstream_dns_queries"]["loopback"]["attack.udp"] == 1
    assert loaded["target_udp_corroboration"]["matched"] is True
    assert loaded["expansion"]["tagged_target_dns_queries_per_attack_input"] == 1


def test_original_loopback_targets_use_one_capture_with_emitted_received_cross_check(tmp_path):
    directory, manifest, addresses = _loopback_archive(tmp_path)
    loaded = analyze_amplification(directory, manifest, addresses)
    assert loaded["upstream_dns_queries"]["loopback"]["attack.udp"] == 1
    assert loaded["target_udp_corroboration"] == {"emitted": 1, "received": 1, "matched": True}
    # Duplicate observation directions of the same packet are never summed.
    assert loaded["outgoing_transport"]["loopback"]["attack"]["packets"] == 1
    assert loaded["expansion"]["tagged_target_dns_queries_per_attack_input"] == 1
    assert loaded["loopback_target"]["address"] == "127.0.0.89"
    assert "sink" not in loaded["upstream_dns_queries"]


def test_unreceived_loopback_emission_is_a_visible_coverage_issue(tmp_path):
    directory, manifest, addresses = _loopback_archive(tmp_path, received=False)
    loaded = analyze_amplification(directory, manifest, addresses)
    assert not loaded["target_udp_corroboration"]["matched"]
    assert loaded["expansion"]["tagged_target_dns_queries_per_attack_input"] is None
    assert loaded["coverage"]["issues"]


def test_microsecond_timestamp_inversion_does_not_reorder_a_clients_query_stream(tmp_path):
    import dns.message

    from tests.measurements.conftest import datagram

    directory, manifest, addresses = _loopback_archive(tmp_path, emitted=False)
    names = ["attack0.a-run.home.lan.", "attack1.a-run.home.lan."]
    (directory / "workload/attack.txt").write_text("".join(n + " A\n" for n in names))
    resolver = addresses["resolver"]
    # The second query is captured first in the file but carries an earlier (inverted) timestamp.
    frames = [
        datagram(
            dns.message.make_query(names[0], "A", id=1), addresses["attack-client"], resolver, 1, 53, 11.0
        ),
        datagram(
            dns.message.make_query(names[1], "A", id=2), addresses["attack-client"], resolver, 1, 53, 10.9999
        ),
    ]
    import struct

    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 262144, 113)
    for stamp, data in frames:  # keep the capture (file) order; the shared helper sorts by time
        raw += (
            struct.pack("<IIII", int(stamp), round((stamp - int(stamp)) * 1e6), len(data), len(data)) + data
        )
    (directory / "evidence/resolver.pcap").write_bytes(raw)
    # The sequence passes the immutable-prefix check in capture order; the later count check is the
    # synthetic native output's fixed single query, proving the prefix stage no longer rejects it.
    with pytest.raises(MeasurementError, match="counts disagree"):
        analyze_amplification(directory, manifest, addresses)
