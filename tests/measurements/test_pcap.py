"""Classic PCAP precision, endian modes, empty sink observations and truncation detection."""

import struct

import pytest

from dns_mitigation_lab.lab.loopback import capture_stats
from dns_mitigation_lab.measurements.pcap import read_pcap


@pytest.mark.parametrize(
    "endian,magic,scale",
    [
        ("<", b"\xd4\xc3\xb2\xa1", 1000),
        (">", b"\xa1\xb2\xc3\xd4", 1000),
        ("<", b"\x4d\x3c\xb2\xa1", 1),
        (">", b"\xa1\xb2\x3c\x4d", 1),
    ],
)
def test_classic_pcap_preserves_exact_timestamps_and_frames(tmp_path, endian, magic, scale):
    path = tmp_path / "capture.pcap"
    raw = magic + struct.pack(endian + "HHiiII", 2, 4, 0, 0, 262144, 113)
    raw += struct.pack(endian + "IIII", 3, 42, 3, 3) + b"abc"
    path.write_bytes(raw)
    (packet,) = read_pcap(path)
    assert packet.timestamp_ns == 3_000_000_000 + 42 * scale
    assert packet.data == b"abc" and packet.linktype == 113


@pytest.mark.parametrize("bad", [b"", b"badheader", b"header", b"payload", b"snaplen", b"fraction"])
def test_damaged_capture_cannot_silently_produce_metrics(tmp_path, bad):
    path = tmp_path / "capture.pcap"
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 262144, 113)
    row = struct.pack("<IIII", 3, 42, 3, 3) + b"abc"
    cases = {
        b"": b"",
        b"badheader": b"not a pcap file",
        b"header": header + b"abc",
        b"payload": header + row[:-1],
        b"snaplen": header + struct.pack("<IIII", 3, 42, 3, 4) + b"abc",
        b"fraction": header + struct.pack("<IIII", 3, 1_000_000, 3, 3) + b"abc",
    }
    path.write_bytes(cases[bad])
    with pytest.raises(ValueError):
        list(read_pcap(path))


def test_empty_sink_capture_is_valid_but_drops_or_missing_counters_never_are(tmp_path):
    path = tmp_path / "empty.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 262144, 113))
    assert list(read_pcap(path)) == []
    log = "0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n"
    assert capture_stats(log, allow_empty=True)["captured"] == 0
    with pytest.raises(ValueError):
        capture_stats(log)
    with pytest.raises(ValueError):
        capture_stats(log.replace("0 packets dropped", "1 packets dropped"), allow_empty=True)
    with pytest.raises(ValueError):
        capture_stats("0 packets captured\n", allow_empty=True)
