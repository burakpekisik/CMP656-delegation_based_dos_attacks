"""Native T rows are losses, never DNS RCODE completions or fabricated latency samples."""

import struct
from collections import Counter
from ipaddress import IPv4Address

import dns.message
import pytest

from dns_mitigation_lab.measurements.delivery import match_client_feedback
from dns_mitigation_lab.measurements.dnsperf import MeasurementError, parse_dnsperf
from dns_mitigation_lab.measurements.network import IPv4Packet


def output(rows, *, sent=2, completed=1, lost=1):
    return f"""Version 2.11.2
{rows}
[Status] Testing complete (time limit)
Queries sent: {sent}
Queries completed: {completed}
Queries lost: {lost}
Run time (s): 2.1
Queries per second: 0.5
"""


def test_native_timeout_is_retained_separately_without_a_latency_or_completion():
    parsed = parse_dnsperf(output("> SERVFAIL attack0.test. A 0.001\n> T attack1.test. A"))
    assert parsed["sent"] == 2 and parsed["completed"] == parsed["lost"] == 1
    assert len(parsed["events"]) == 1
    assert parsed["timeout_events"] == [{"qname": "attack1.test.", "qtype": "A"}]
    assert "client_latency_seconds" not in parsed["timeout_events"][0]


@pytest.mark.parametrize(
    "row,lost",
    [
        ("> T attack1.test. A 2.0", 1),
        ("> T attack1.test. AAAA", 1),
        ("> I attack1.test. A", 1),
        ("> T attack1.test. A", 0),
        ("> T attack1.test. A\n> T attack1.test. A", 1),
    ],
)
def test_malformed_interrupted_or_overcounted_timeout_rows_stay_invalid(row, lost):
    with pytest.raises(MeasurementError):
        parse_dnsperf(output("> SERVFAIL attack0.test. A 0.001\n" + row, sent=1 + lost, lost=lost))


def test_historical_missing_timeout_rows_stay_missing():
    parsed = parse_dnsperf(output("> SERVFAIL attack0.test. A 0.001"))
    assert parsed["lost"] == 1 and "timeout_events" not in parsed


@pytest.mark.parametrize("change", [None, "unmatched", "code", "foreign", "truncated", "duplicate", "opaque"])
def test_client_icmp_requires_a_captured_quoted_resolver_response(change):
    resolver, client = "172.30.56.4", "172.30.56.7"
    reply = dns.message.make_response(dns.message.make_query("attack0.test.", "A")).to_wire()
    if change == "opaque":
        reply = b"opaque malformed DNS content"
    source = IPv4Address("172.30.56.2" if change == "foreign" else resolver).packed
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 28 + len(reply), 1, 0, 64, 17, 0, source, IPv4Address(client).packed
    )
    quote = ip + struct.pack("!HHHH", 53, 12345, 8 + len(reply), 0) + reply
    if change == "truncated":
        quote = quote[:20]
    payload = (b"\x03\x01" if change == "code" else b"\x03\x03") + b"\0" * 6 + quote
    packet = IPv4Packet(1, client, resolver, 1, False, 20 + len(payload), payload)
    matches = Counter() if change == "unmatched" else Counter({(resolver, client, 53, 12345, reply): 1})
    if change in (None, "duplicate", "opaque"):
        match_client_feedback(packet, resolver, matches)
        assert not matches[(resolver, client, 53, 12345, reply)]
        if change == "duplicate":
            with pytest.raises(MeasurementError):
                match_client_feedback(packet, resolver, matches)
    else:
        with pytest.raises(MeasurementError):
            match_client_feedback(packet, resolver, matches)
