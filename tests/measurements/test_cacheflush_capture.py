"""CacheFlush capture parsing and classification boundaries on synthetic pcaps."""

import struct

import dns.message
import dns.rrset
import pytest

from dns_mitigation_lab.measurements.cacheflush import classify_window, client_answers, upstream_queries
from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from tests.measurements.conftest import ADDR, datagram, pcap, tcpframe

RESOLVER, CLIENT = ADDR["resolver"], ADDR["client"]
UPSTREAM = {ADDR["root"]: "root", ADDR["authority"]: "authority", ADDR["sink"]: "sink"}


def query(name, identifier=1):
    return dns.message.make_query(name, "A", id=identifier)


def answer(q, ttl=86000):
    reply = dns.message.make_response(q)
    reply.answer.append(dns.rrset.from_text(q.question[0].name, ttl, "IN", "A", "127.0.0.212"))
    return reply


def test_upstream_queries_keep_only_resolver_to_upstream_queries(tmp_path):
    q1, q2 = query("a.test.", 1), query("b.test.", 2)
    fragmented = bytearray(datagram(q1, RESOLVER, ADDR["authority"], 4000, 53, 9)[1])
    fragmented[16 + 6 : 16 + 8] = struct.pack("!H", 0x2000)
    frames = [
        datagram(q1, RESOLVER, ADDR["authority"], 4000, 53, 10.5),
        datagram(answer(q1), ADDR["authority"], RESOLVER, 53, 4000, 10.6),  # response, wrong direction
        datagram(q2, RESOLVER, ADDR["root"], 4001, 53, 10.2),
        datagram(q2, CLIENT, ADDR["authority"], 4001, 53, 10.3),  # other source
        datagram(q2, RESOLVER, "172.30.56.9", 4001, 53, 10.4),  # other destination
        datagram(q2, RESOLVER, ADDR["sink"], 4001, 5353, 10.45),  # non-53 port
        datagram(answer(q2), RESOLVER, ADDR["sink"], 4001, 53, 10.47),  # QR=1 sent to port 53
        (9, bytes(fragmented)),
    ]
    pcap(tmp_path / "r.pcap", frames)
    result = upstream_queries(tmp_path / "r.pcap", RESOLVER, UPSTREAM)
    assert [(q["qname"], q["role"], q["proto"]) for q in result] == [
        ("b.test.", "root", "udp"),
        ("a.test.", "authority", "udp"),
    ]
    assert result[0]["ts_ns"] == 10_200_000_000 and result[1]["ts_ns"] == 10_500_000_000


def test_upstream_queries_include_tcp_messages_and_skip_tcp_responses(tmp_path):
    wire = query("t.test.", 7).to_wire()
    reply = answer(query("t.test.", 7)).to_wire()
    frames = [
        tcpframe(0, b"", 19.8, flags=0x02),
        tcpframe(0, b"", 19.9, reverse=True, flags=0x12),
        tcpframe(1, struct.pack("!H", len(wire)) + wire, 20.0),
        tcpframe(1, struct.pack("!H", len(reply)) + reply, 20.1, reverse=True),
    ]
    pcap(tmp_path / "t.pcap", frames)
    result = upstream_queries(tmp_path / "t.pcap", RESOLVER, UPSTREAM)
    assert [(q["qname"], q["proto"], q["role"]) for q in result] == [("t.test.", "tcp", "authority")]


def test_client_answers_pair_by_port_id_and_name_and_extract_ttl(tmp_path):
    qa, qb, qc = query("a.test.", 5), query("b.test.", 5), query("c.test.", 6)
    frames = [
        datagram(qa, CLIENT, RESOLVER, 5000, 53, 30.0),
        datagram(qb, CLIENT, RESOLVER, 5001, 53, 30.1),
        datagram(qc, CLIENT, RESOLVER, 5002, 53, 30.2),
        datagram(answer(qb, 77), RESOLVER, CLIENT, 53, 5001, 30.3),
        datagram(answer(qa, 88), RESOLVER, CLIENT, 53, 5000, 30.4),
        datagram(answer(qc, 99), RESOLVER, CLIENT, 53, 5999, 30.5),  # wrong client port: no pairing
    ]
    pcap(tmp_path / "c.pcap", frames)
    seen = client_answers(tmp_path / "c.pcap", CLIENT, RESOLVER)
    assert seen["a.test."]["answer"]["ttl"] == 88 and seen["b.test."]["answer"]["ttl"] == 77
    assert seen["c.test."]["answer"] is None and seen["a.test."]["sent_ns"] == 30_000_000_000


def test_client_answers_reject_a_duplicate_window_query(tmp_path):
    q = query("a.test.", 5)
    pcap(
        tmp_path / "d.pcap",
        [datagram(q, CLIENT, RESOLVER, 5000, 53, 1.0), datagram(q, CLIENT, RESOLVER, 5001, 53, 2.0)],
    )
    with pytest.raises(MeasurementError, match="more than once"):
        client_answers(tmp_path / "d.pcap", CLIENT, RESOLVER)


NS = 10**9
TOL = 5_000_000


def window(queries, samples, ttl=86000, names=("a.",), sent=100 * NS, failures=None):
    spec = {"window_order": list(names), "ns_ttl": 86400}
    answers = {n: {"sent_ns": sent, "answer": None if ttl is None else {"ttl": ttl}} for n in names}
    return classify_window(
        spec, [{"qname": n} for n in samples], failures or {}, len(names), queries, answers
    )


def test_boundary_is_send_time_minus_five_milliseconds():
    at_boundary = window([{"qname": "a.", "ts_ns": 100 * NS - TOL}], ["a."])
    assert at_boundary["misses"] == 1 and not at_boundary["anomalies"]
    just_before = window([{"qname": "a.", "ts_ns": 100 * NS - TOL - 1}], ["a."])
    assert just_before["anomalies"] and just_before["hits"] == 1 and just_before["misses"] == 0


def test_ttl_indicator_cases_never_override_the_capture_rule():
    hit_decremented = window([], ["a."], ttl=86000)["ttl_indicator"]
    hit_full_ttl = window([], ["a."], ttl=86400)["ttl_indicator"]
    miss_full = window([{"qname": "a.", "ts_ns": 100 * NS}], ["a."], ttl=86400)["ttl_indicator"]
    miss_decremented = window([{"qname": "a.", "ts_ns": 100 * NS}], ["a."], ttl=100)["ttl_indicator"]
    unknown = window([], ["a."], ttl=None)
    assert hit_decremented["agree"] == 1 and hit_full_ttl["disagree"] == 1
    assert miss_full["agree"] == 1 and miss_decremented["disagree"] == 1
    assert unknown["ttl_indicator"]["uninformative"] == 1 and unknown["hits"] == 1


def test_invalid_client_sample_is_a_failure_even_when_upstream_was_queried():
    out = window([{"qname": "a.", "ts_ns": 100 * NS + 5}], [], failures={"timeout": 1})
    assert (out["hits"], out["misses"], out["failures"]) == (0, 0, 1)
    assert out["per_name"][0]["status"] == "failure" and out["miss_fraction_of_answered"] is None


def test_window_must_cover_exactly_the_archived_warm_set():
    spec = {"window_order": ["a.", "b."], "ns_ttl": 86400}
    with pytest.raises(MeasurementError):
        classify_window(spec, [], {}, 1, [], {"a.": {"sent_ns": 1, "answer": None}})
