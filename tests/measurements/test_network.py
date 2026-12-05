"""Explicit link-layer and IPv4/UDP boundaries reject silent truncation or fragmentation."""

import struct

import pytest

from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import Packet


def ip(payload, *, fragment=0):
    return (
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            len(payload) + 20,
            0,
            fragment,
            64,
            17,
            0,
            b"\x01\x02\x03\x04",
            b"\x05\x06\x07\x08",
        )
        + payload
    )


@pytest.mark.parametrize(
    "linktype,prefix",
    [
        (113, b"\0" * 14 + b"\x08\0"),
        (276, b"\x08\0" + b"\0" * 18),
        (1, b"\0" * 12 + b"\x08\0"),
        (1, b"\0" * 12 + b"\x81\0" + b"\0\1\x08\0"),
    ],
)
def test_supported_link_layers_and_padding_preserve_udp_payload(linktype, prefix):
    body = struct.pack("!HHHH", 10000, 53, 11, 0) + b"abc"
    packet = ipv4(Packet(123, linktype, prefix + ip(body) + b"padding"))
    assert packet.source == "1.2.3.4" and packet.destination == "5.6.7.8"
    assert packet.timestamp_ns == 123 and udp(packet) == (10000, 53, b"abc")


def test_fragments_and_inconsistent_lengths_are_visible_not_partial_dns_messages():
    body = struct.pack("!HHHH", 10000, 53, 11, 0) + b"abc"
    prefix = b"\0" * 14 + b"\x08\0"
    fragmented = ipv4(Packet(1, 113, prefix + ip(body, fragment=0x2000)))
    assert fragmented.fragmented
    with pytest.raises(MeasurementError):
        udp(fragmented)
    short = body[:-1]
    with pytest.raises(MeasurementError):
        udp(ipv4(Packet(1, 113, prefix + ip(short))))
    with pytest.raises(MeasurementError):
        ipv4(Packet(1, 113, prefix + ip(body)[:-1]))
