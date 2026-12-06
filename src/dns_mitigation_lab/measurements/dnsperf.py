"""Read the audited native verbose/terminal dnsperf format without equating completion with success."""

import math
import re


class MeasurementError(ValueError):
    """Missing, inconsistent or ambiguous evidence cannot produce a valid measurement."""


def parse_dnsperf(text: str) -> dict:
    def one(pattern):
        matches = re.findall(pattern, text, re.M)
        if len(matches) != 1:
            raise MeasurementError("Missing or ambiguous native dnsperf statistics")
        return matches[0]

    if len(re.findall(r"^\[Status\] Testing complete", text, re.M)) != 1:
        raise MeasurementError("Native dnsperf output is incomplete")
    counts = {
        name: int(one(r"^\s*Queries " + field + r":\s+(\d+)\b"))
        for name, field in (("sent", "sent"), ("completed", "completed"), ("lost", "lost"))
    }
    if not counts["sent"] or counts["completed"] + counts["lost"] != counts["sent"]:
        raise MeasurementError("Native dnsperf sent/completed/lost totals do not reconcile")
    events = []
    timeouts = []
    for line in text.splitlines():
        if not line.startswith("> "):
            continue
        if line.startswith("> T "):
            timeout = re.fullmatch(r"> T ([a-zA-Z0-9_.-]+) A", line)
            if not timeout:
                raise MeasurementError("Unrecognized native dnsperf timeout record")
            timeouts.append({"qname": timeout[1].lower(), "qtype": "A"})
            continue
        match = re.fullmatch(r"> ([A-Z0-9]+) ([a-zA-Z0-9_.-]+) A ([0-9]+(?:\.[0-9]+)?)", line)
        if not match:
            raise MeasurementError("Unrecognized native dnsperf completion record")
        rcode, qname, latency = match.groups()
        latency = float(latency)
        if not math.isfinite(latency):
            raise MeasurementError("Invalid native latency")
        events.append({"rcode": rcode, "qname": qname.lower(), "client_latency_seconds": latency})
    if len(events) != counts["completed"]:
        raise MeasurementError("Verbose completions do not match native completed count")
    if timeouts and len(timeouts) != counts["lost"]:
        raise MeasurementError("Native timeout rows do not reconcile with the reported loss count")
    return {
        **counts,
        "events": events,
        **({"timeout_events": timeouts} if timeouts else {}),
        "completion_window_seconds": float(one(r"^\s*Run time \(s\):\s+([0-9.]+)")),
        "reported_completion_throughput": float(one(r"^\s*Queries per second:\s+([0-9.]+)")),
    }
