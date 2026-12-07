"""Check bounded input pacing against native clocks without treating reply waits as send duration."""

from __future__ import annotations

import json
import math
from collections import Counter
from itertools import pairwise
from pathlib import Path

import dns.flags

from dns_mitigation_lab.measurements.client import decode
from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import Packet, read_pcap
from dns_mitigation_lab.workloads.pacing import QUERY_TIMEOUT_SECONDS, stream_limit

CLOCK_TOLERANCE_SECONDS = 0.005
PACING_TOLERANCE_SECONDS = 0.1


def finite(data: dict, name: str) -> float:
    value = data[name]
    if type(value) not in (int, float) or not math.isfinite(value):
        raise MeasurementError("Invalid native clock value")
    return value


def delivery(
    timestamps_ns: list[int],
    ready: dict,
    result: dict,
    qps: int,
    duration: int,
    *,
    calibration=False,
    passes: int = 1,
) -> dict:
    try:
        stream_limit("attack", qps, duration, calibration=calibration, passes=passes)
    except ValueError as exc:
        raise MeasurementError(str(exc)) from exc
    pacing_tolerance = 0.01 if calibration else PACING_TOLERANCE_SECONDS
    if result["status"] != "completed" or result["returncode"] != 0:
        raise MeasurementError("Native stream did not complete")
    start, end = (finite(result, n) for n in ("start_wall", "end_wall"))
    monotonic_start, monotonic_end = (finite(result, n) for n in ("start_monotonic", "end_monotonic"))
    ready_wall, ready_monotonic = (finite(ready, n) for n in ("wall", "monotonic"))
    offsets = [ready_wall - ready_monotonic, start - monotonic_start, end - monotonic_end]
    if (
        max(offsets) - min(offsets) > CLOCK_TOLERANCE_SECONDS
        or not ready_monotonic <= monotonic_start < monotonic_end
        or monotonic_end - monotonic_start < duration - CLOCK_TOLERANCE_SECONDS
    ):
        raise MeasurementError("Inconsistent native wall/monotonic clocks or process lifetime")
    stamps = sorted(timestamps_ns)
    native_start_ns = round(start * 1e9)
    # The wrapper's timestamp precedes Popen and is not dnsperf's internal send epoch.
    # Keep startup independently bounded; the pilot's ingress anchor is explicitly observable.
    start_ns = stamps[0] if calibration and stamps else native_start_ns
    end_ns = start_ns + duration * 1_000_000_000 if calibration else round((start + duration) * 1e9)
    relative = [(t - start_ns) / 1e9 for t in stamps]
    in_window = [t for t in relative if 0 <= t < duration]
    gaps = [(b - a) / 1e9 for a, b in pairwise(stamps)]
    schedule_error = max((abs(t - i / qps) for i, t in enumerate(relative)), default=None)
    violations = []
    startup_delay = (stamps[0] - native_start_ns) / 1e9 if stamps else None
    if calibration and (startup_delay is None or not 0 <= startup_delay <= 0.1):
        violations.append("first ingress query does not meet the independent native startup bound")
    if len(stamps) != qps * duration:
        violations.append("observed input count differs from the bounded nominal schedule")
    if any(t < -CLOCK_TOLERANCE_SECONDS or t >= duration + CLOCK_TOLERANCE_SECONDS for t in relative):
        violations.append("input outside the nominal send window")
    if schedule_error is None or schedule_error > pacing_tolerance:
        violations.append("input pacing differs from the bounded nominal schedule")
    return {
        "status": "passed" if not violations else "invalid",
        "violations": violations,
        "requested_qps": qps,
        "nominal_duration_seconds": duration,
        "nominal_window_start_ns": start_ns,
        "nominal_window_end_ns": end_ns,
        "native_process_duration_seconds": monotonic_end - monotonic_start,
        "observed_queries": len(stamps),
        "queries_in_nominal_window": len(in_window),
        "queries_before_nominal_window": sum(t < 0 for t in relative),
        "queries_after_nominal_window": sum(t >= duration for t in relative),
        "delivered_qps_over_nominal_window": len(in_window) / duration,
        "one_second_input_counts": [sum(i <= t < i + 1 for t in in_window) for i in range(duration)],
        "first_query_ns": stamps[0] if stamps else None,
        "last_query_ns": stamps[-1] if stamps else None,
        "wire_query_span_seconds": (stamps[-1] - stamps[0]) / 1e9 if len(stamps) >= 2 else None,
        "maximum_schedule_error_seconds": schedule_error,
        "interarrival_seconds": {"minimum": min(gaps), "maximum": max(gaps)} if gaps else None,
        "wall_monotonic_offset_seconds": start - monotonic_start,
        "clock_offset_spread_seconds": max(offsets) - min(offsets),
        **(
            {
                "window_origin": "first observed resolver-ingress query; not native internal start",
                "pacing_policy": "first-ingress-anchored-v1",
                "native_process_start_ns": native_start_ns,
                "first_ingress_delay_seconds": startup_delay,
                "maximum_startup_delay_seconds": 0.1,
            }
            if calibration
            else {}
        ),
    }


def match_client_feedback(packet, resolver: str, replies: Counter) -> None:
    """Accept only type3/code3 quoting a complete previously captured resolver UDP response."""
    if (
        packet.protocol != 1
        or packet.fragmented
        or len(packet.payload) < 28
        or packet.payload[:2] != b"\x03\x03"
    ):
        raise MeasurementError("Unsupported client delivery transport")
    quote = ipv4(Packet(packet.timestamp_ns, 1, b"\0" * 12 + b"\x08\x00" + packet.payload[8:]))
    source, destination, payload = udp(quote)
    key = (quote.source, quote.destination, source, destination, payload)
    if quote.source != resolver or quote.destination != packet.source or source != 53 or not replies[key]:
        raise MeasurementError("Client ICMP does not quote a captured resolver DNS response")
    replies[key] -= 1


def analyze_delivery(directory: Path, phase: dict, addresses: dict, *, calibration=False) -> dict:
    streams = {"benign": addresses["client"]}
    if phase["phase"] == "loaded":
        streams["attack"] = addresses["attack-client"]
    observed = {s: [] for s in streams}
    packets = [ipv4(frame) for frame in read_pcap(directory / "evidence/resolver.pcap")]
    replies, feedback = Counter(), Counter()
    for p in packets:
        if (
            p.source == addresses["resolver"]
            and p.destination in streams.values()
            and p.protocol == 17
            and not p.fragmented
        ):
            source, destination, payload = udp(p)
            # Feedback association is transport evidence; DNS content validity is a separate metric.
            if source == 53:
                replies[(p.source, p.destination, source, destination, payload)] += 1
        if p.destination != addresses["resolver"] or p.source not in streams.values():
            continue
        if p.protocol == 1:
            match_client_feedback(p, addresses["resolver"], replies)
            feedback[next(s for s, address in streams.items() if address == p.source)] += 1
            continue
        if p.protocol != 17 or p.fragmented:
            raise MeasurementError("Unsupported client delivery transport")
        _, destination, payload = udp(p)
        if destination == 53 and not decode(payload).flags & dns.flags.QR:
            stream = next(s for s, address in streams.items() if address == p.source)
            observed[stream].append(p.timestamp_ns)
    results = {}
    for stream, stamps in observed.items():
        folder = directory / "events" / stream
        spec, ready, result = (
            json.loads((folder / (n + ".json")).read_text()) for n in ("command", "ready", "result")
        )
        qps, duration = phase[stream + "_qps"], phase["duration_seconds"]
        passes = phase.get("passes", 1)
        cmd = spec["command"]
        # Validate the archived invocation rather than reconstructing it from today's runner.
        expected = {
            "-Q": str(qps),
            "-l": str(duration),
            "-s": addresses["resolver"],
            "-d": "/workload/" + stream + ".txt",
            "-m": "udp",
        }
        if calibration:
            expected.update(
                {
                    "-q": str(stream_limit(stream, qps, duration, calibration=True, passes=passes)),
                    "-t": str(QUERY_TIMEOUT_SECONDS),
                    "-n": "1",
                    "-c": "1",
                    "-T": "1",
                    "-f": "inet",
                }
            )
        if (
            not cmd
            or cmd[0] != "dnsperf"
            or result["command"] != cmd
            or any(
                cmd.count(k) != 1 or cmd.index(k) + 1 >= len(cmd) or cmd[cmd.index(k) + 1] != v
                for k, v in expected.items()
            )
            or result["stream"] != stream
            or ready["cpu"] != [spec["cpu"]]
            or result["child_cpus"] != [spec["cpu"]]
        ):
            raise MeasurementError("Native delivery command/affinity differs from its archived plan")
        results[stream] = delivery(
            stamps, ready, result, qps, duration, calibration=calibration, passes=passes
        )
    overlap = None
    violations = [f"{s}: {v}" for s, r in results.items() for v in r["violations"]]
    if len(results) == 2:
        a, b = results.values()
        if (
            abs(a["wall_monotonic_offset_seconds"] - b["wall_monotonic_offset_seconds"])
            > CLOCK_TOLERANCE_SECONDS
        ):
            raise MeasurementError("Generator clocks do not establish a common Docker-host time base")
        start = max(r["nominal_window_start_ns"] for r in results.values())
        end = min(r["nominal_window_end_ns"] for r in results.values())
        common = max(0, end - start) / 1e9
        first_skew = (
            abs(a["first_query_ns"] - b["first_query_ns"]) / 1e9
            if a["first_query_ns"] is not None and b["first_query_ns"] is not None
            else None
        )
        spans = all(r["wire_query_span_seconds"] is not None for r in results.values())
        wire_overlap = (
            max(
                0, min(a["last_query_ns"], b["last_query_ns"]) - max(a["first_query_ns"], b["first_query_ns"])
            )
            / 1e9
            if spans
            else None
        )
        overlap = {
            "common_nominal_send_window_seconds": common,
            "first_query_skew_seconds": first_skew,
            "observed_query_span_overlap_seconds": wire_overlap,
            "queries_in_common_nominal_window": {
                s: sum(start <= t < end for t in stamps) for s, stamps in observed.items()
            },
            "interpretation": (
                "paced discrete inputs in overlapping nominal windows; "
                "no continuous wire occupancy or resolver load proof"
            ),
        }
        if (
            common < phase["duration_seconds"] * 0.8
            or first_skew is None
            or first_skew > PACING_TOLERANCE_SECONDS
        ):
            violations.append("loaded streams do not meet bounded wire start/window overlap conditions")
        if not spans:
            violations.append("insufficient input samples to assess wire span overlap")
    return {
        "status": "passed" if not violations else "invalid",
        "violations": violations,
        "streams": results,
        **(
            {
                "client_icmp_feedback": {
                    "records": dict(feedback),
                    "scope": "matched type3/code3 feedback; excluded from DNS input counts",
                }
            }
            if feedback
            else {}
        ),
        "overlap": overlap,
        "thresholds": {
            "clock_tolerance_seconds": CLOCK_TOLERANCE_SECONDS,
            "schedule_tolerance_seconds": 0.01 if calibration else PACING_TOLERANCE_SECONDS,
            "minimum_common_window_fraction": 0.8,
            "input_count": "exact bounded qps times duration",
        },
        "campaign_valid": False,
        "rate_calibration": "not-established; bounded pacing check only",
    }
