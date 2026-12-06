"""Bounded wire pacing distinguishes regular sends from bursts, waits and incompatible clocks."""

import copy
import json
import struct

import dns.message
import pytest

from dns_mitigation_lab.measurements import delivery as module
from dns_mitigation_lab.measurements.delivery import analyze_delivery, delivery
from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.network import IPv4Packet


def clocks():
    return (
        {"wall": 999.9, "monotonic": 99.9},
        {
            "status": "completed",
            "returncode": 0,
            "start_wall": 1000,
            "end_wall": 1005,
            "start_monotonic": 100,
            "end_monotonic": 105,
        },
    )


def stamps(*offsets):
    return [round((1000 + t) * 1e9) for t in offsets]


def test_paced_inputs_use_send_duration_instead_of_process_reply_wait():
    ready, result = clocks()
    data = delivery(stamps(0.01, 1.01, 2.01), ready, result, 1, 3)
    assert data["status"] == "passed"
    assert data["delivered_qps_over_nominal_window"] == 1
    assert data["native_process_duration_seconds"] == 5
    assert data["wire_query_span_seconds"] == 2
    assert data["one_second_input_counts"] == [1, 1, 1]
    assert data["interarrival_seconds"] == {"minimum": 1, "maximum": 1}


def test_equal_average_rate_burst_is_invalid_pacing():
    data = delivery(stamps(0.01, 0.02, 0.03), *clocks(), 1, 3)
    assert data["delivered_qps_over_nominal_window"] == 1
    assert data["status"] == "invalid" and data["maximum_schedule_error_seconds"] > 1
    assert data["one_second_input_counts"] == [3, 0, 0]


def test_baseline_retains_only_benign_delivery_and_no_invented_overlap(pair_archive):
    _, root = pair_archive()
    plan = json.loads((root / "attempt-plan.json").read_text())
    phase = next(u["phases"][0] for u in plan["schedule"] if u["resolver"] == "bind-9.20")
    data = analyze_delivery(
        root / "idle-baseline",
        phase,
        {
            "resolver": "172.30.56.4",
            "client": "172.30.56.5",
            "attack-client": "172.30.56.7",
        },
    )
    assert data["overlap"] is None and set(data["streams"]) == {"benign"}


@pytest.mark.parametrize("offsets", [[], [0.01, 1.01], [0.01, 1.01, 3.1]])
def test_missing_or_late_inputs_are_retained_and_invalid(offsets):
    data = delivery(stamps(*offsets), *clocks(), 1, 3)
    assert data["status"] == "invalid"
    assert data["observed_queries"] == len(offsets)
    if not offsets:
        assert data["wire_query_span_seconds"] is None and data["interarrival_seconds"] is None
    if offsets and offsets[-1] > 3:
        assert data["queries_after_nominal_window"] == 1
        assert data["delivered_qps_over_nominal_window"] == 2 / 3


@pytest.mark.parametrize("mutation", ["clock-step", "ready-clock", "short-process", "nan", "failed"])
def test_inconsistent_native_timing_cannot_establish_a_send_window(mutation):
    ready, result = clocks()
    if mutation == "clock-step":
        result["end_wall"] += 0.1
    elif mutation == "ready-clock":
        ready["wall"] -= 0.1
    elif mutation == "short-process":
        result.update(end_wall=1001, end_monotonic=101)
    elif mutation == "nan":
        result["start_wall"] = float("nan")
    else:
        result["status"] = "failed"
    with pytest.raises(MeasurementError):
        delivery(stamps(0.01, 1.01, 2.01), ready, result, 1, 3)


def packet(address, stamp):
    wire = dns.message.make_query("fixture.test.", "A").to_wire()
    payload = struct.pack("!HHHH", 10000, 53, len(wire) + 8, 0) + wire
    return IPv4Packet(round(stamp * 1e9), address, "172.30.56.4", 17, False, 20 + len(payload), payload)


@pytest.mark.parametrize("mode", ["paced", "burst", "late-start", "clock-offset", "command", "affinity"])
def test_joint_wire_checks_keep_native_and_packet_evidence_distinct(pair_archive, monkeypatch, mode):
    _, root = pair_archive()
    directory = root / "loaded"
    plan = json.loads((root / "attempt-plan.json").read_text())
    phase = next(u["phases"][1] for u in plan["schedule"] if u["resolver"] == "bind-9.20")
    frames = [packet("172.30.56.5", 10.01 + i) for i in range(3)]
    attack_times = [10.015 + i / 2 for i in range(6)]
    if mode == "burst":
        attack_times = [10.015 + i / 100 for i in range(6)]
    elif mode == "late-start":
        attack_times = [t + 0.2 for t in attack_times]
    folder = directory / "events/attack"
    result = json.loads((folder / "result.json").read_text())
    if mode == "clock-offset":
        result["start_wall"] += 1
        result["end_wall"] += 1
        ready = json.loads((folder / "ready.json").read_text())
        ready["wall"] += 1
        (folder / "ready.json").write_text(json.dumps(ready))
    elif mode == "command":
        result["command"] = copy.copy(result["command"])
        result["command"][result["command"].index("-Q") + 1] = "9"
    elif mode == "affinity":
        result["child_cpus"] = [4]
    (folder / "result.json").write_text(json.dumps(result))
    frames += [packet("172.30.56.7", t) for t in attack_times]
    monkeypatch.setattr(module, "read_pcap", lambda path: frames)
    monkeypatch.setattr(module, "ipv4", lambda frame: frame)
    addresses = {"resolver": "172.30.56.4", "client": "172.30.56.5", "attack-client": "172.30.56.7"}
    if mode in {"clock-offset", "command", "affinity"}:
        with pytest.raises(MeasurementError):
            analyze_delivery(directory, phase, addresses)
        return
    data = analyze_delivery(directory, phase, addresses)
    assert data["status"] == ("passed" if mode == "paced" else "invalid")
    assert data["streams"]["attack"]["delivered_qps_over_nominal_window"] == 2
    assert data["overlap"]["observed_query_span_overlap_seconds"] <= 2
    assert not data["campaign_valid"] and "not-established" in data["rate_calibration"]


@pytest.mark.parametrize("mutation", [None, "queue", "repeat", "timeout"])
def test_pilot_reparses_native_generator_capacity_and_one_pass_policy(pair_archive, monkeypatch, mutation):
    from dns_mitigation_lab.experiments.streams import command

    _, root = pair_archive()
    directory = root / "loaded"
    phase = {"phase": "loaded", "benign_qps": 5, "attack_qps": 100, "duration_seconds": 10}
    addresses = {"resolver": "172.30.56.4", "client": "172.30.56.5", "attack-client": "172.30.56.7"}
    frames = []
    for stream, address, cpu in [
        ("benign", addresses["client"], 4),
        ("attack", addresses["attack-client"], 2),
    ]:
        qps = phase[stream + "_qps"]
        args = command(addresses["resolver"], stream, qps, 10, calibration=True)
        if stream == "attack" and mutation:
            flag, value = {"queue": ("-q", "64"), "repeat": ("-n", "2"), "timeout": ("-t", "3")}[mutation]
            args[args.index(flag) + 1] = value
        folder = directory / "events" / stream
        (folder / "command.json").write_text(json.dumps({"command": args, "cpu": cpu}))
        (folder / "ready.json").write_text(json.dumps({"wall": 999.9, "monotonic": 99.9, "cpu": [cpu]}))
        (folder / "result.json").write_text(
            json.dumps(
                {
                    "command": args,
                    "stream": stream,
                    "status": "completed",
                    "returncode": 0,
                    "child_cpus": [cpu],
                    "start_wall": 1000,
                    "end_wall": 1012,
                    "start_monotonic": 100,
                    "end_monotonic": 112,
                }
            )
        )
        frames.extend(packet(address, 1000.001 + i / qps) for i in range(qps * 10))
    monkeypatch.setattr(module, "read_pcap", lambda _: frames)
    monkeypatch.setattr(module, "ipv4", lambda frame: frame)
    if mutation:
        with pytest.raises(MeasurementError, match="command"):
            analyze_delivery(directory, phase, addresses, calibration=True)
    else:
        result = analyze_delivery(directory, phase, addresses, calibration=True)
        assert result["status"] == "passed"
        assert result["thresholds"]["schedule_tolerance_seconds"] == 0.01
