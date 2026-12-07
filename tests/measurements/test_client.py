"""Correct answers require matching native completions and complete client-boundary evidence."""

import struct

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from dns_mitigation_lab.measurements.client import analyze_client
from dns_mitigation_lab.measurements.dnsperf import MeasurementError, parse_dnsperf

CLIENT, RESOLVER = "172.30.56.5", "172.30.56.4"


@pytest.mark.parametrize("foreign", [False, True])
def test_native_verbose_timeout_rows_match_unanswered_client_questions(tmp_path, foreign):
    queries = [query("b0.test.home.lan.", 1), query("b1.test.home.lan.", 2)]
    frames = [frame(queries[0], 10), frame(response(queries[0]), 10.005, reply=True), frame(queries[1], 11)]
    root = evidence(tmp_path, queries, frames, [("NOERROR", "b0.test.home.lan.", 0.01)])
    path = root / "events/benign/stdout.txt"
    name = "foreign.test.home.lan." if foreign else "b1.test.home.lan."
    path.write_text(path.read_text().replace("[Status]", "> T " + name + " A\n[Status]"))
    if foreign:
        with pytest.raises(MeasurementError, match="timeout questions"):
            analyze_client(root, RESOLVER, CLIENT)
    else:
        result = analyze_client(root, RESOLVER, CLIENT)
        assert result["native_timeout_records"] == result["failures"]["timeout"] == 1
        assert len(result["samples"]) == 1 and result["valid_expected_answers"] == 1


def frame(message, stamp, *, reply=False, source=None):
    payload = message if isinstance(message, bytes) else message.to_wire()
    a, b = (RESOLVER, CLIENT) if reply else (CLIENT, RESOLVER)
    a = source or a

    def ip(x):
        return bytes(int(part) for part in x.split("."))

    udp = struct.pack("!HHHH", 53 if reply else 10000, 10000 if reply else 53, len(payload) + 8, 0) + payload
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, len(udp) + 20, 0, 0, 64, 17, 0, ip(a), ip(b))
    return stamp, b"\0" * 14 + b"\x08\0" + header + udp


def query(name="b0.test.home.lan.", identifier=1):
    return dns.message.make_query(name, "A", id=identifier)


def response(q, *, address="127.0.0.212", rcode="NOERROR"):
    r = dns.message.make_response(q, recursion_available=True)
    r.set_rcode(dns.rcode.from_text(rcode))
    if address is not None:
        r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", address))
    return r


def evidence(root, queries, frames, events):
    for path in ("events/benign", "workload", "evidence"):
        (root / path).mkdir(parents=True, exist_ok=True)
    (root / "workload/benign.txt").write_text("".join(q.question[0].name.to_text() + " A\n" for q in queries))
    native = "DNS Performance Testing Tool\nVersion 2.11.2\n"
    native += "".join(f"> {rcode} {name} A {latency:.6f}\n" for rcode, name, latency in events)
    native += f"""[Status] Testing complete (time limit)
Statistics:
 Queries sent: {len(queries)}
 Queries completed: {len(events)} (0%)
 Queries lost: {len(queries) - len(events)} (0%)
 Run time (s): 3.0
 Queries per second: 1.0
"""
    (root / "events/benign/stdout.txt").write_text(native)
    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 262144, 113)
    for stamp, data in frames:
        sec = int(stamp)
        fraction = round((stamp - sec) * 1e6)
        raw += struct.pack("<IIII", sec, fraction, len(data), len(data)) + data
    (root / "evidence/benign.pcap").write_bytes(raw)
    return root


def test_valid_expected_answers_and_native_client_latency_exclude_rcode_wrong_content_and_timeouts(tmp_path):
    queries = [query(f"b{i}.test.home.lan.", i) for i in range(5)]
    frames = []
    events = []
    for i, q in enumerate(queries):
        stamp = 10 + i
        frames.append(frame(q, stamp))
        if i == 4:
            continue
        r = response(
            q,
            rcode="SERVFAIL" if i == 2 else "NOERROR",
            address=None if i == 2 else "127.0.0.213" if i == 3 else "127.0.0.212",
        )
        frames.append(frame(r, stamp + 0.005, reply=True))
        events.append(("SERVFAIL" if i == 2 else "NOERROR", q.question[0].name.to_text(), 0.01 + i * 0.01))
    result = analyze_client(evidence(tmp_path, queries, frames, events), RESOLVER, CLIENT)
    assert result["valid_expected_answers"] == 2 and result["valid_answer_success_rate"] == 0.4
    assert result["failures"] == {"SERVFAIL": 1, "unexpected-answer": 1, "timeout": 1}
    assert result["median_valid_client_latency_seconds"] == pytest.approx(0.015)
    assert result["samples"][0]["client_wire_latency_seconds"] == pytest.approx(0.005)
    assert result["tail_latencies"] is None and not result["campaign_valid"]


@pytest.mark.parametrize(
    "kind", ["wrong-answer", "truncated", "no-ra", "late", "malformed", "wrong-source", "wrong-question"]
)
def test_noerror_or_an_observed_packet_alone_never_proves_client_success(tmp_path, kind):
    q = query()
    r = response(q)
    events = [("NOERROR", q.question[0].name.to_text(), 0.01)]
    stamp = 10.005
    source = None
    if kind == "wrong-answer":
        r = response(q, address="127.0.0.213")
    elif kind == "truncated":
        r.flags |= dns.flags.TC
    elif kind == "no-ra":
        r.flags &= ~dns.flags.RA
    elif kind == "late":
        stamp = 13
        events = []
    elif kind == "malformed":
        r = b"\x00\x01bad"
        events = []
    elif kind == "wrong-source":
        source = "172.30.56.99"
        events = []
    else:
        r = response(query("other.home.lan."))
        events = []
    result = analyze_client(
        evidence(tmp_path, [q], [frame(q, 10), frame(r, stamp, reply=True, source=source)], events),
        RESOLVER,
        CLIENT,
    )
    assert result["valid_expected_answers"] == 0 and result["valid_answer_success_rate"] == 0
    assert result["median_valid_client_latency_seconds"] is None
    assert result["samples"] == []


def test_duplicate_reply_is_one_answer_and_file_order_does_not_override_packet_timestamps(tmp_path):
    q = query()
    r = response(q)
    frames = [frame(r, 10.005, reply=True), frame(q, 10), frame(r, 10.006, reply=True)]
    result = analyze_client(
        evidence(tmp_path, [q], frames, [("NOERROR", q.question[0].name.to_text(), 0.01)]), RESOLVER, CLIENT
    )
    assert result["valid_expected_answers"] == 1 and result["duplicate_response_packets"] == 1


@pytest.mark.parametrize(
    "mutation", ["no-query", "native-lost", "wrong-rcode", "early-native-latency", "active-name"]
)
def test_missing_mismatched_or_ambiguous_evidence_fails_instead_of_producing_zeros(tmp_path, mutation):
    q = query()
    r = response(q)
    queries = [q]
    frames = [frame(q, 10), frame(r, 10.01, reply=True)]
    events = [("NOERROR", q.question[0].name.to_text(), 0.02)]
    if mutation == "no-query":
        frames = []
    elif mutation == "native-lost":
        events = []
    elif mutation == "wrong-rcode":
        events = [("SERVFAIL", q.question[0].name.to_text(), 0.02)]
    elif mutation == "early-native-latency":
        events = [("NOERROR", q.question[0].name.to_text(), 0.001)]
    else:
        q2 = query(identifier=2)
        queries.append(q2)
        frames.append(frame(q2, 11))
    evidence(tmp_path, queries, frames, events)
    with pytest.raises(MeasurementError):
        analyze_client(tmp_path, RESOLVER, CLIENT)


def test_native_parser_rejects_truncated_statistics_and_unaccounted_completions(tmp_path):
    q = query()
    evidence(tmp_path, [q], [frame(q, 10)], [])
    text = (tmp_path / "events/benign/stdout.txt").read_text()
    for broken in (
        text.replace("Queries lost: 1", "Queries lost: 0"),
        text.replace("[Status] Testing complete", "partial"),
        text + "\n> NOERROR b0.test.home.lan. A .5\n",
    ):
        with pytest.raises(MeasurementError):
            parse_dnsperf(broken)


def icmp_frame(reply_frame, stamp, *, kind=3, code=3, cut=None, source=CLIENT):
    """Client->resolver ICMP quoting the given resolver->client reply frame (IP header onward)."""
    quoted = reply_frame[1][16:]
    if cut is not None:
        quoted = quoted[:cut]
    payload = struct.pack("!BBHI", kind, code, 0, 0) + quoted

    def ip(x):
        return bytes(int(part) for part in x.split("."))

    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, len(payload) + 20, 0, 0, 64, 1, 0, ip(source), ip(RESOLVER)
    )
    return stamp, b"\0" * 14 + b"\x08\0" + header + payload


def late_scenario(tmp_path, mutate=None):
    q = query("b1.test.home.lan.", 7)
    reply = frame(response(q), 13.5, reply=True)  # 2.5 s after the query: past the 2 s deadline
    frames = [frame(q, 11), reply, icmp_frame(reply, 13.5001)]
    if mutate:
        frames = mutate(frames, reply)
    return evidence(tmp_path, [q], frames, [])


def test_matched_icmp_for_a_late_reply_is_a_separate_legitimate_failure(tmp_path):
    result = analyze_client(late_scenario(tmp_path), RESOLVER, CLIENT)
    assert result["failures"] == {"late_reply_after_deadline": 1, "timeout": 0}
    assert result["late_reply_icmp_matched"] == 1 and result["valid_expected_answers"] == 0
    assert result["late_response_packets"] == 1 and result["native_lost"] == 1


@pytest.mark.parametrize("case", ["wrong-id", "truncated", "wrong-code", "no-late-reply"])
def test_unmatched_foreign_or_truncated_icmp_stays_invalid(tmp_path, case):
    def mutate(frames, reply):
        if case == "wrong-id":
            other = frame(response(query("b1.test.home.lan.", 8)), 13.5, reply=True)
            return [frames[0], reply, icmp_frame(other, 13.5001)]
        if case == "truncated":
            return [frames[0], reply, icmp_frame(reply, 13.5001, cut=40)]
        if case == "wrong-code":
            return [frames[0], reply, icmp_frame(reply, 13.5001, code=1)]
        return [frames[0], icmp_frame(reply, 13.5001)]  # ICMP without any captured reply

    with pytest.raises(MeasurementError):
        analyze_client(late_scenario(tmp_path, mutate), RESOLVER, CLIENT)


def test_traffic_without_icmp_keeps_the_archived_output_shape(tmp_path):
    q = query("b0.test.home.lan.", 1)
    frames = [frame(q, 10), frame(response(q), 10.005, reply=True)]
    result = analyze_client(
        evidence(tmp_path, [q], frames, [("NOERROR", "b0.test.home.lan.", 0.01)]), RESOLVER, CLIENT
    )
    assert "late_reply_icmp_matched" not in result and "late_reply_after_deadline" not in result["failures"]


def test_icmp_from_a_foreign_address_is_outside_the_client_boundary_and_never_counts(tmp_path):
    def mutate(frames, reply):
        return [frames[0], reply, icmp_frame(reply, 13.5001, source="172.30.56.99")]

    result = analyze_client(late_scenario(tmp_path, mutate), RESOLVER, CLIENT)
    assert result["failures"] == {"timeout": 1} and "late_reply_icmp_matched" not in result
