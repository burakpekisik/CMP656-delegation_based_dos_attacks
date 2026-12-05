"""DNS-over-TCP framing must survive segmentation/reordering/retransmission without inventing queries."""

import struct

import dns.message
import pytest

from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.network import IPv4Packet
from dns_mitigation_lab.measurements.tcp import MAX_DIRECTION_BYTES, conversations

RESOLVER, SERVER = "172.30.56.4", "172.30.56.3"
SENDER = (RESOLVER, 40000)


def packet(sequence, data=b"", *, flags=0x18, stamp=1, reverse=False):
    a, b = (SERVER, RESOLVER) if reverse else (RESOLVER, SERVER)
    source, destination = (53, 40000) if reverse else (40000, 53)
    header = struct.pack(
        "!HHIIBBHHH", source, destination, sequence & 0xFFFFFFFF, 0, 0x50, flags, 65535, 0, 0
    )
    return IPv4Packet(stamp, a, b, 6, False, 40 + len(data), header + data)


def framed(name="example.test."):
    wire = dns.message.make_query(name, "A").to_wire()
    return len(wire).to_bytes(2, "big") + wire


def test_reassembly_keeps_pipelined_messages_and_first_copy_timestamps():
    first, second = framed("one.test."), framed("two.test.")
    data = first + second
    base = 1001
    packets = [
        packet(1000, flags=2),
        packet(base + 10, data[10:25], stamp=2),
        packet(base, data[:11], stamp=3),
        packet(base + 25, data[25:], stamp=4),
        packet(base, data, stamp=99),
    ]
    (flow,) = conversations(packets)
    result = flow.direction(SENDER)
    assert [m["wire"] for m in result["messages"]] == [first[2:], second[2:]]
    assert not result["issues"]
    assert result["retransmitted_bytes"] == len(data) + 1
    assert max(m["complete_timestamp_ns"] for m in result["messages"]) == 4


def test_length_prefix_split_across_segments_and_sequence_wrap_are_supported():
    data = framed()
    base = 0xFFFFFFFE
    (flow,) = conversations(
        [
            packet(base - 1, flags=2),
            packet(base, data[:1], stamp=2),
            packet(base + 1, data[1:3], stamp=3),
            packet(1, data[3:], stamp=4),
        ]
    )
    assert flow.direction(SENDER)["messages"][0]["wire"] == data[2:]


def test_fast_open_data_and_repeated_syn_are_one_message():
    data = framed()
    (flow,) = conversations([packet(1000, data, flags=2), packet(1000, data, flags=2, stamp=2)])
    result = flow.direction(SENDER)
    assert len(result["messages"]) == 1 and result["retransmitted_bytes"] == len(data)


@pytest.mark.parametrize("mode", ["missing-syn", "gap", "partial"])
def test_unknown_prefix_and_incomplete_data_remain_explicit(mode):
    data = framed()
    packets = [packet(1000, flags=2)]
    if mode == "missing-syn":
        packets = [packet(1001, data)]
    elif mode == "gap":
        packets += [packet(1001, data[:4], stamp=2), packet(1007, data[6:], stamp=3)]
    else:
        packets.append(packet(1001, data[:-1], stamp=2))
    result = conversations(packets)[0].direction(SENDER)
    assert result["issues"] and result["messages"] == []


def test_conflicting_tcp_bytes_and_unbounded_gaps_fail():
    data = framed()
    for extra in (packet(1001, b"bad", stamp=3), packet(1001 + MAX_DIRECTION_BYTES, b"x", stamp=3)):
        (flow,) = conversations([packet(1000, flags=2), packet(1001, data, stamp=2), extra])
        with pytest.raises(MeasurementError):
            flow.direction(SENDER)


@pytest.mark.parametrize("reset", [False, True])
def test_reused_four_tuple_starts_a_new_connection_epoch(reset):
    data = framed()
    end = (
        [packet(5000, flags=4, stamp=3, reverse=True)]
        if reset
        else [packet(1001 + len(data), flags=0x11, stamp=3), packet(5000, flags=0x11, stamp=4, reverse=True)]
    )
    flows = conversations(
        [
            packet(1000, flags=2),
            packet(1001, data, stamp=2),
            *end,
            packet(1000, flags=2, stamp=5),
            packet(1001, data, stamp=6),
        ]
    )
    assert len(flows) == 2 and flows[0].closed
    assert all(len(f.direction(SENDER)["messages"]) == 1 for f in flows)
    assert flows[0].reset_observed is reset
