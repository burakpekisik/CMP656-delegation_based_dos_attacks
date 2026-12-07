"""Windowed namespace-scoped DNS query and capture-observed outgoing transport expansion."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

import dns.flags
import dns.rdatatype

from dns_mitigation_lab.measurements.client import decode, question
from dns_mitigation_lab.measurements.dnsperf import MeasurementError, parse_dnsperf
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import read_pcap
from dns_mitigation_lab.measurements.tcp import conversations, segment


def namespace(name: str, benign: str, attack: str) -> str:
    labels = name.lower().rstrip(".").split(".")
    # Multi-pass workloads append '-p<k>' to their per-pass namespace tokens (ADR0038).
    plain = [re.sub(r"-p[0-9]+$", "", label) for label in labels]
    if benign in labels or benign in plain:
        return "benign"
    if attack in labels or attack in plain or any(label.endswith("-" + attack) for label in labels + plain):
        return "attack"
    return "untagged"


def link_direction(packet) -> int | None:
    """Linux cooked-capture packet type (0 host-incoming, 4 outgoing); None when unavailable."""
    if packet.linktype == 113 and len(packet.data) >= 2:
        return int.from_bytes(packet.data[:2], "big")
    if packet.linktype == 276 and len(packet.data) >= 11:
        return packet.data[10]
    return None


def analyze_amplification(directory: Path, manifest: dict, addresses: dict) -> dict:
    resolver = addresses["resolver"]
    # Original-loopback has no sink: the original 127.0.0.89 targets stay inside the resolver
    # namespace and are observed on its loopback by the same '-i any' resolver capture.
    loopback = manifest["target_policy"]["mode"] == "original-loopback"
    loop_address = manifest["target_policy"]["effective_address"] if loopback else None
    upstream = {addresses[k]: k for k in ("root", "authority", *(() if loopback else ("sink",)))}
    run_id = manifest["run_id"]
    benign, attack = "b-" + run_id, "a-" + run_id
    frames = list(read_pcap(directory / "evidence/resolver.pcap"))
    packets = [ipv4(p) for p in frames]
    directions = [link_direction(p) for p in frames]
    incoming = {"benign": [], "attack": []}
    expected_questions = {
        s: [
            (line.split()[0].lower(), dns.rdatatype.from_text(line.split()[1]), 1)
            for line in (directory / "workload" / (s + ".txt")).read_text().splitlines()
        ]
        for s in incoming
    }
    roles = [*upstream.values(), *(["loopback"] if loopback else [])]
    counts = {role: Counter() for role in roles}
    transport = {role: defaultdict(lambda: Counter(packets=0, ipv4_bytes=0)) for role in roles}
    loop_tcp = Counter()
    tcp_packets = []
    target_emitted, target_received = Counter(), Counter()
    issues = []
    fragments = 0
    other_ip = 0

    def scope(message):
        qname, qtype, qclass = question(message)
        return namespace(qname, benign, attack), qname, qtype, qclass

    def target_key(packet, source, destination, message):
        return (packet.source, source, packet.destination, destination, message.id, *question(message))

    # Client inputs are validated in capture (file) order: per-interface kernel timestamps can invert
    # by microseconds, which must not reorder a single generator's sequential query stream.
    for p in packets:
        client = {addresses["client"]: "benign", addresses["attack-client"]: "attack"}.get(p.source)
        if not client or p.fragmented or p.protocol != 17 or p.destination != resolver:
            continue
        source, destination, payload = udp(p)
        if destination != 53:
            continue
        message = decode(payload)
        if message.flags & dns.flags.QR:
            continue
        label, qname, qtype, qclass = scope(message)
        if label != client:
            raise MeasurementError("Incoming stream namespace does not match its generator address")
        n = len(incoming[client])
        if (
            message.opcode() != 0
            or n >= len(expected_questions[client])
            or (qname, qtype, qclass) != expected_questions[client][n]
        ):
            raise MeasurementError("Captured input differs from its immutable query-file prefix")
        incoming[client].append({"timestamp_ns": p.timestamp_ns, "ipv4_bytes": p.ip_length})

    for p, direction in sorted(zip(packets, directions, strict=True), key=lambda x: x[0].timestamp_ns):
        if loopback and p.destination == loop_address and p.source.startswith("127."):
            # The loopback interface records each packet once as host-incoming (observed natively in
            # the original-loopback pilots); packets are counted from that direction only. Any
            # outgoing-type duplicates are cross-checked but never summed.
            if p.fragmented:
                issues.append("fragmented loopback target traffic")
            elif p.protocol == 6:
                loop_tcp["segments"] += 1
            elif p.protocol == 17:
                source, destination, payload = udp(p)
                if destination == 53:
                    message = decode(payload)
                    if not message.flags & dns.flags.QR:
                        if direction == 4:
                            target_emitted[target_key(p, source, destination, message)] += 1
                        elif direction == 0:
                            label = scope(message)[0]
                            counts["loopback"][label + ".udp"] += 1
                            transport["loopback"][label]["packets"] += 1
                            transport["loopback"][label]["ipv4_bytes"] += p.ip_length
                            target_received[target_key(p, source, destination, message)] += 1
            continue
        if p.fragmented:
            fragments += 1
            if p.source == resolver and p.destination in upstream:
                issues.append("fragmented outgoing upstream traffic")
            continue
        if p.protocol == 6:
            if (p.source == resolver and p.destination in upstream) or (
                p.destination == resolver and p.source in upstream
            ):
                s = segment(p)
                if 53 in (s.source_port, s.destination_port):
                    tcp_packets.append(p)
            continue
        if p.protocol != 17:
            other_ip += 1
            continue
        client = {addresses["client"]: "benign", addresses["attack-client"]: "attack"}.get(p.source)
        if not (
            (p.destination == resolver and client) or (p.source == resolver and p.destination in upstream)
        ):
            continue
        source, destination, payload = udp(p)
        if 53 not in (source, destination):
            continue
        if not (
            (p.destination == resolver and destination == 53 and client)
            or (p.source == resolver and p.destination in upstream and destination == 53)
        ):
            continue
        message = decode(payload)
        if message.flags & dns.flags.QR:
            continue
        label, qname, qtype, qclass = scope(message)
        if p.destination == resolver and destination == 53 and client:
            continue  # validated in capture order by the input pre-pass above
        if p.source == resolver and p.destination in upstream and destination == 53:
            role = upstream[p.destination]
            counts[role][label + ".udp"] += 1
            transport[role][label]["packets"] += 1
            transport[role][label]["ipv4_bytes"] += p.ip_length
            if role == "sink":
                target_emitted[target_key(p, source, destination, message)] += 1

    flow_diagnostics = []
    for flow in conversations(tcp_packets):
        outgoing = [
            s for s in flow.segments if s.packet.source == resolver and s.packet.destination in upstream
        ]
        if not outgoing:
            continue
        roles = {upstream[s.packet.destination] for s in outgoing}
        if len(roles) != 1:
            raise MeasurementError("TCP conversation has inconsistent upstream role")
        role = roles.pop()
        sender = outgoing[0].sender
        reconstruction = flow.direction(sender)
        labels = set()
        for item in reconstruction["messages"]:
            m = decode(item["wire"])
            if m.flags & dns.flags.QR:
                raise MeasurementError("Upstream TCP request direction contains a DNS response")
            label, _, _, _ = scope(m)
            labels.add(label)
            counts[role][label + ".tcp"] += 1
        issues.extend(reconstruction["issues"])
        label = next(iter(labels)) if len(labels) == 1 and not reconstruction["issues"] else "unattributed"
        transport[role][label]["packets"] += len(outgoing)
        transport[role][label]["ipv4_bytes"] += sum(s.packet.ip_length for s in outgoing)
        flow_diagnostics.append(
            {
                "role": role,
                "request_messages": len(reconstruction["messages"]),
                "request_issues": reconstruction["issues"],
                "request_retransmitted_bytes": reconstruction["retransmitted_bytes"],
                "namespace": label,
                "reset_observed": flow.reset_observed,
            }
        )

    for frame in [] if loopback else read_pcap(directory / "evidence/sink.pcap"):
        p = ipv4(frame)
        if p.source != resolver or p.destination != addresses["sink"] or p.protocol != 17 or p.fragmented:
            continue
        a, b, payload = udp(p)
        if b != 53:
            continue
        m = decode(payload)
        if not m.flags & dns.flags.QR:
            target_received[target_key(p, a, b, m)] += 1
    if loopback and not target_emitted:
        pass  # single host-incoming observation per loopback packet; nothing to cross-check
    elif target_emitted != target_received:
        issues.append(
            "resolver loopback emitted/received UDP query observations differ; not merged"
            if loopback
            else "resolver/sink UDP query observations differ; observation windows are not merged"
        )

    native = {}
    for stream in incoming:
        path = directory / "events" / stream / "stdout.txt"
        if not path.exists():
            if stream == "attack" and manifest["phase"] == "idle-baseline" and not incoming[stream]:
                continue
            raise MeasurementError("Missing native stream output for its captured input")
        native[stream] = parse_dnsperf(path.read_text())
        if native[stream]["sent"] != len(incoming[stream]):
            raise MeasurementError("Native/captured input counts disagree")
    if manifest["phase"] == "idle-baseline" and (
        incoming["attack"] or any(v.get("attack.udp", 0) + v.get("attack.tcp", 0) for v in counts.values())
    ):
        raise MeasurementError("Baseline contains unexpected attack-namespace traffic")
    denominator = len(incoming["attack"])
    input_bytes = sum(p["ipv4_bytes"] for p in incoming["attack"])
    total = sum(v["attack.udp"] + v["attack.tcp"] for v in counts.values())
    target_role = "loopback" if loopback else "sink"
    target = counts[target_role]["attack.udp"] + counts[target_role]["attack.tcp"]
    tagged_packets = sum(v["attack"]["packets"] for v in transport.values())
    tagged_bytes = sum(v["attack"]["ipv4_bytes"] for v in transport.values())
    return {
        "scope": "namespace-tagged counts within the recorded resolver observation window",
        **(
            {
                "native_timeouts": {
                    stream: {
                        "reported_lost": data["lost"],
                        "observed_records": len(data["timeout_events"]),
                        "question_counts": dict(
                            sorted(Counter(event["qname"] for event in data["timeout_events"]).items())
                        ),
                        "scope": "native verbose timeout questions; no per-ID association or latency",
                    }
                    for stream, data in native.items()
                    if "timeout_events" in data
                }
            }
            if any("timeout_events" in data for data in native.values())
            else {}
        ),
        "campaign_valid": False,
        "outstanding_work_drain": "not-verified",
        "incoming": {
            k: {
                "queries": len(v),
                "ipv4_bytes": sum(p["ipv4_bytes"] for p in v),
                "first_query_ns": v[0]["timestamp_ns"] if v else None,
                "last_query_ns": v[-1]["timestamp_ns"] if v else None,
            }
            for k, v in incoming.items()
        },
        "upstream_dns_queries": {k: dict(v) for k, v in counts.items()},
        "outgoing_transport": {
            k: {tag: dict(v) for tag, v in groups.items()} for k, groups in transport.items()
        },
        "expansion": {
            "interpretation": "attributable subset; partial lower bound when coverage issues exist",
            "tagged_upstream_dns_queries_per_attack_input": total / denominator if denominator else None,
            "tagged_target_dns_queries_per_attack_input": target / denominator
            if denominator and ((not target_emitted and loopback) or target_emitted == target_received)
            else None,
            "capture_tagged_outgoing_ipv4_packets_per_attack_input": tagged_packets / denominator
            if denominator
            else None,
            "capture_tagged_outgoing_ipv4_bytes_per_attack_input_ipv4_bytes": tagged_bytes / input_bytes
            if input_bytes
            else None,
        },
        "coverage": {
            "issues": sorted(set(issues)),
            "request_streams_complete": not issues,
            "ipv4_fragments": fragments,
            "other_ip_packets": other_ip,
            "large_ipv4_records_over_1500": sum(p.ip_length > 1500 for p in packets),
            "max_observed_ipv4_length": max((p.ip_length for p in packets), default=None),
            "physical_wire_equivalence": "not-established; kernel capture/offload semantics",
            "attribution": (
                "TCP transport uses one fully observed query namespace; shared/unknown flows stay separate"
            ),
            "completeness": "tagged subset; untagged work and pending work beyond the window excluded",
        },
        "target_udp_corroboration": {
            "emitted": sum(target_emitted.values()),
            "received": sum(target_received.values()),
            "matched": (not target_emitted and loopback) or target_emitted == target_received,
        },
        "tcp_flows": flow_diagnostics,
        **(
            {
                "loopback_target": {
                    "address": loop_address,
                    "udp_query_observation": "one resolver capture; lo packets counted once (host-incoming)",
                    "tcp_segments_to_target": loop_tcp["segments"],
                }
            }
            if loopback
            else {}
        ),
    }
