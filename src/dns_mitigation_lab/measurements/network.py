"""Decode explicit IPv4/UDP observation boundaries; unsupported TCP/fragments remain visible."""

import struct
from dataclasses import dataclass
from ipaddress import IPv4Address

from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.pcap import Packet


@dataclass(frozen=True)
class IPv4Packet:
    timestamp_ns: int
    source: str
    destination: str
    protocol: int
    fragmented: bool
    ip_length: int
    payload: bytes


def ipv4(packet: Packet) -> IPv4Packet:
    data = packet.data
    if packet.linktype == 113:
        offset, protocol = 16, int.from_bytes(data[14:16], "big")
    elif packet.linktype == 276:
        offset, protocol = 20, int.from_bytes(data[:2], "big")
    else:
        offset, protocol = 14, int.from_bytes(data[12:14], "big")
        tags = 0
        while protocol in (0x8100, 0x88A8):
            tags += 1
            if tags > 2 or len(data) < offset + 4:
                raise MeasurementError("Unsupported/truncated Ethernet VLAN header")
            protocol = int.from_bytes(data[offset + 2 : offset + 4], "big")
            offset += 4
    if protocol != 0x0800 or len(data) < offset + 20:
        raise MeasurementError("Capture contains unsupported/truncated non-IPv4 data")
    ip = data[offset:]
    ihl = (ip[0] & 15) * 4
    length = int.from_bytes(ip[2:4], "big")
    if ip[0] >> 4 != 4 or not 20 <= ihl <= length <= len(ip):
        raise MeasurementError("Incomplete IPv4 header/length")
    return IPv4Packet(
        packet.timestamp_ns,
        str(IPv4Address(ip[12:16])),
        str(IPv4Address(ip[16:20])),
        ip[9],
        bool(int.from_bytes(ip[6:8], "big") & 0x3FFF),
        length,
        ip[ihl:length],
    )


def udp(packet: IPv4Packet) -> tuple[int, int, bytes]:
    if packet.protocol != 17 or packet.fragmented or len(packet.payload) < 8:
        raise MeasurementError("Unsupported fragmented or incomplete UDP packet")
    source, destination, length, _ = struct.unpack("!HHHH", packet.payload[:8])
    if length != len(packet.payload) or length < 8:
        raise MeasurementError("UDP/IP payload lengths disagree")
    return source, destination, packet.payload[8:]
