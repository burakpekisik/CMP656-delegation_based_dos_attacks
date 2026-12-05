"""Bounded DNS-over-TCP reconstruction with retransmission, sequence wrap and gaps made explicit."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.network import IPv4Packet

MASK = 0xFFFFFFFF
MAX_DIRECTION_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class Segment:
    packet: IPv4Packet
    source_port: int
    destination_port: int
    sequence: int
    flags: int
    data: bytes

    @property
    def sender(self):
        return self.packet.source, self.source_port


def segment(packet: IPv4Packet) -> Segment:
    payload = packet.payload
    if packet.protocol != 6 or packet.fragmented or len(payload) < 20:
        raise MeasurementError("Unsupported fragmented/incomplete TCP packet")
    offset = (payload[12] >> 4) * 4
    if not 20 <= offset <= len(payload):
        raise MeasurementError("Invalid TCP header length")
    source, destination, sequence = struct.unpack("!HHI", payload[:8])
    return Segment(packet, source, destination, sequence, payload[13], payload[offset:])


@dataclass
class Conversation:
    segments: list[Segment] = field(default_factory=list)
    reset_observed: bool = False
    fin_senders: set[tuple[str, int]] = field(default_factory=set)

    @property
    def closed(self):
        return self.reset_observed or len(self.fin_senders) == 2

    def direction(self, sender: tuple[str, int]) -> dict:
        segments = [s for s in self.segments if s.sender == sender]
        payloads = [s for s in segments if s.data]
        if not payloads:
            return {"messages": [], "issues": [], "retransmitted_bytes": 0}
        starts = {((s.sequence + 1) & MASK) for s in segments if s.flags & 2}
        if len(starts) != 1:
            return {
                "messages": [],
                "issues": ["missing/ambiguous initial TCP sequence"],
                "retransmitted_bytes": 0,
            }
        base = starts.pop()
        ranges = []
        for s in payloads:
            offset = ((s.sequence + bool(s.flags & 2)) - base) & MASK
            end = offset + len(s.data)
            if end > MAX_DIRECTION_BYTES:
                raise MeasurementError("TCP direction exceeds the bounded reconstruction budget")
            ranges.append((offset, s))
        size = max(offset + len(s.data) for offset, s in ranges)
        data, seen = bytearray(size), bytearray(size)
        spans, retransmitted = [], 0
        for offset, s in ranges:
            run = None
            for i, value in enumerate(s.data, offset):
                if seen[i]:
                    if data[i] != value:
                        raise MeasurementError("Conflicting TCP retransmission bytes")
                    retransmitted += 1
                    if run is not None:
                        spans.append((run, i, s.packet.timestamp_ns))
                        run = None
                else:
                    data[i], seen[i] = value, 1
                    if run is None:
                        run = i
            if run is not None:
                spans.append((run, offset + len(s.data), s.packet.timestamp_ns))
        messages, issues, position = [], [], 0
        while position < size:
            if position + 2 > size or not all(seen[position : position + 2]):
                issues.append("incomplete DNS length prefix or TCP gap")
                break
            length = int.from_bytes(data[position : position + 2], "big")
            if length < 12:
                raise MeasurementError("Invalid DNS-over-TCP message length")
            end = position + 2 + length
            if end > size or not all(seen[position:end]):
                issues.append("incomplete DNS message or TCP gap")
                break
            timestamps = [t for a, b, t in spans if a < end and b > position]
            messages.append(
                {
                    "wire": bytes(data[position + 2 : end]),
                    "first_timestamp_ns": min(timestamps),
                    "complete_timestamp_ns": max(timestamps),
                }
            )
            position = end
        return {"messages": messages, "issues": issues, "retransmitted_bytes": retransmitted}


def conversations(packets: list[IPv4Packet]) -> list[Conversation]:
    active, result = {}, []
    for packet in sorted(packets, key=lambda p: p.timestamp_ns):
        s = segment(packet)
        key = tuple(sorted((s.sender, (packet.destination, s.destination_port))))
        current = active.get(key)
        # A new client SYN starts a new connection epoch, while a repeated SYN with the same
        # sequence is a transport retransmission within the existing connection.
        if current is not None and s.flags & 2 and not s.flags & 16:
            same = any(
                t.sender == s.sender and t.flags & 2 and t.sequence == s.sequence for t in current.segments
            )
            if current.closed or not same:
                current = None
        if current is None:
            current = Conversation()
            active[key] = current
            result.append(current)
        current.segments.append(s)
        current.reset_observed |= bool(s.flags & 4)
        if s.flags & 1:
            current.fin_senders.add(s.sender)
    return result
