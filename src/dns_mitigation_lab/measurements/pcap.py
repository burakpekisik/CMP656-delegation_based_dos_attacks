"""Read complete classic-PCAP records without silently accepting capture truncation."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Packet:
    timestamp_ns: int
    linktype: int
    data: bytes


def read_pcap(path: Path):
    with path.open("rb") as source:
        header = source.read(24)
        formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1000),
            b"\xa1\xb2\xc3\xd4": (">", 1000),
            b"\x4d\x3c\xb2\xa1": ("<", 1),
            b"\xa1\xb2\x3c\x4d": (">", 1),
        }
        if len(header) != 24 or header[:4] not in formats:
            raise ValueError("Missing or unsupported classic-PCAP header")
        endian, scale = formats[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHiiII", header[4:])
        if (major, minor) != (2, 4) or not 0 < snaplen <= 16_777_216 or linktype not in (1, 113, 276):
            raise ValueError("Unsupported PCAP version, snapshot length or link type")
        while True:
            row = source.read(16)
            if not row:
                return
            if len(row) != 16:
                raise ValueError("Truncated PCAP record header")
            seconds, fraction, captured, original = struct.unpack(endian + "IIII", row)
            if not 0 <= fraction * scale < 1_000_000_000 or captured != original or captured > snaplen:
                raise ValueError("Truncated or invalid PCAP packet/timestamp")
            payload = source.read(captured)
            if len(payload) != captured:
                raise ValueError("Truncated PCAP record payload")
            yield Packet(seconds * 1_000_000_000 + fraction * scale, linktype, payload)
