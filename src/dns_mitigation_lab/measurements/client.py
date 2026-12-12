"""Validate native client completions against expected answers at the client network boundary."""

import statistics
import struct
from collections import Counter, defaultdict, deque
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from dns_mitigation_lab.measurements.dnsperf import MeasurementError, parse_dnsperf
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import read_pcap


def decode(data: bytes):
    try:
        return dns.message.from_wire(data)
    except dns.exception.DNSException as exc:
        raise MeasurementError(f"Malformed DNS message: {exc}") from exc


def question(message) -> tuple[str, int, int]:
    if len(message.question) != 1:
        raise MeasurementError("Expected exactly one DNS question")
    q = message.question[0]
    return q.name.to_text().lower(), q.rdtype, q.rdclass


def answer_kind(message, qname: str, expected: str, *, cname_links: int = 0) -> str:
    if message.opcode() != dns.opcode.QUERY:
        return "unexpected-opcode"
    if message.flags & dns.flags.TC:
        return "truncated"
    code = dns.rcode.to_text(message.rcode())
    if code != "NOERROR":
        return code
    if (message.flags & (dns.flags.RD | dns.flags.RA)) != (dns.flags.RD | dns.flags.RA):
        return "invalid-recursion-flags"
    if cname_links:
        if type(cname_links) is not int or not 1 <= cname_links <= 8:
            raise MeasurementError("Unsupported expected CNAME chain length")
        owner = dns.name.from_text(qname)
        used = []
        for _ in range(cname_links):
            matches = [rr for rr in message.answer if rr.name == owner and rr.rdtype == dns.rdatatype.CNAME]
            if len(matches) != 1 or len(matches[0]) != 1 or matches[0].rdclass != dns.rdataclass.IN:
                return "unexpected-answer"
            used.append(matches[0])
            owner = matches[0][0].target
        if len(message.answer) != cname_links + 1:
            return "unexpected-answer"
        terminal = [rr for rr in message.answer if rr not in used]
        if len(terminal) != 1:
            return "unexpected-answer"
        rr = terminal[0]
        return (
            "valid-expected-answer"
            if (
                rr.name == owner
                and rr.rdtype == dns.rdatatype.A
                and rr.rdclass == dns.rdataclass.IN
                and len(rr) == 1
                and next(iter(rr)).address == expected
            )
            else "unexpected-answer"
        )
    if len(message.answer) != 1:
        return "unexpected-answer"
    rrset = message.answer[0]
    if (
        rrset.name.to_text().lower() != qname
        or rrset.rdtype != dns.rdatatype.A
        or rrset.rdclass != dns.rdataclass.IN
        or len(rrset) != 1
        or next(iter(rrset)).address != expected
    ):
        return "unexpected-answer"
    return "valid-expected-answer"


def late_reply_icmp(packet, resolver_ip: str, client_ip: str) -> dict:
    """Accept only a complete ICMP port-unreachable quoting a resolver reply to this client."""
    payload = packet.payload
    if packet.fragmented or len(payload) < 8 + 20 or payload[0] != 3 or payload[1] != 3:
        raise MeasurementError("Unsupported client ICMP message")
    quoted = payload[8:]
    ihl = (quoted[0] & 15) * 4
    if quoted[0] >> 4 != 4 or ihl < 20 or len(quoted) < ihl + 8 or quoted[9] != 17:
        raise MeasurementError("Unsupported client ICMP quotation")
    source = ".".join(str(b) for b in quoted[12:16])
    destination = ".".join(str(b) for b in quoted[16:20])
    sport, dport, length, _ = struct.unpack("!HHHH", quoted[ihl : ihl + 8])
    datagram = quoted[ihl + 8 :]
    if source != resolver_ip or destination != client_ip or sport != 53 or len(datagram) != length - 8:
        raise MeasurementError("Client ICMP does not quote a complete resolver reply to this client")
    message = decode(datagram)
    q = question(message)
    if not message.flags & dns.flags.QR:
        raise MeasurementError("Client ICMP quotes a DNS query, not a reply")
    return {"port": dport, "id": message.id, "qname": q[0], "ns": packet.timestamp_ns}


def match_late_reply_icmp(icmp: list[dict], late_replies: list[dict]) -> int:
    """One-to-one match to captured replies that arrived after the deadline; anything else is invalid."""
    available = list(late_replies)
    for item in icmp:
        for reply in available:
            if (reply["port"], reply["id"], reply["qname"]) == (item["port"], item["id"], item["qname"]) and (
                reply["ns"] <= item["ns"]
            ):
                available.remove(reply)
                break
        else:
            raise MeasurementError("Client ICMP matches no captured late resolver reply")
    return len(icmp)


def analyze_client(
    directory: Path,
    resolver_ip: str,
    client_ip: str,
    *,
    timeout_seconds=2,
    expected_cname_links: dict[str, int] | None = None,
) -> dict:
    native = parse_dnsperf((directory / "events/benign/stdout.txt").read_text())
    names = [line.split()[0].lower() for line in (directory / "workload/benign.txt").read_text().splitlines()]
    if expected_cname_links is not None and (
        set(expected_cname_links) != set(names)
        or any(type(n) is not int or not 0 <= n <= 8 for n in expected_cname_links.values())
    ):
        raise MeasurementError("CNAME policy must cover every expected name with a supported length")
    expected = "127.0.0.212"
    requests = []
    by_id = defaultdict(list)
    last_name = {}
    malformed, unmatched, duplicates, late = 0, 0, 0, 0
    icmp, late_replies = [], []
    for frame in sorted(read_pcap(directory / "evidence/benign.pcap"), key=lambda frame: frame.timestamp_ns):
        packet = ipv4(frame)
        outgoing = packet.source == client_ip and packet.destination == resolver_ip
        incoming = packet.source == resolver_ip and packet.destination == client_ip
        if not (outgoing or incoming):
            continue
        if packet.protocol == 1 and outgoing:
            icmp.append(late_reply_icmp(packet, resolver_ip, client_ip))
            continue
        if packet.protocol != 17:
            raise MeasurementError("Client DNS exercise requires exclusively UDP peer traffic")
        source, destination, payload = udp(packet)
        if (outgoing and destination != 53) or (incoming and source != 53):
            continue
        try:
            message = decode(payload)
            q = question(message)
        except MeasurementError:
            if outgoing:
                raise
            malformed += 1
            continue
        if outgoing:
            if (
                message.flags & dns.flags.QR
                or not message.flags & dns.flags.RD
                or message.opcode() != dns.opcode.QUERY
                or q[1:] != (dns.rdatatype.A, dns.rdataclass.IN)
            ):
                raise MeasurementError("Unexpected native client query")
            if len(requests) >= len(names) or q[0] != names[len(requests)]:
                raise MeasurementError("Observed query order differs from the original input prefix")
            if q[0] in last_name and packet.timestamp_ns - last_name[q[0]] <= timeout_seconds * 1e9:
                raise MeasurementError("Active name reuse makes verbose completion association ambiguous")
            last_name[q[0]] = packet.timestamp_ns
            item = {
                "qname": q[0],
                "dns_id": message.id,
                "client_port": source,
                "sent_ns": packet.timestamp_ns,
                "response": None,
            }
            requests.append(item)
            by_id[(source, message.id)].append(item)
        else:
            candidates = [
                r
                for r in by_id[(destination, message.id)]
                if r["qname"] == q[0]
                and q[1:] == (dns.rdatatype.A, dns.rdataclass.IN)
                and r["sent_ns"] <= packet.timestamp_ns
            ]
            if not (message.flags & dns.flags.QR) or not candidates:
                unmatched += 1
                continue
            live = [r for r in candidates if packet.timestamp_ns - r["sent_ns"] <= timeout_seconds * 1e9]
            if len(live) > 1:
                raise MeasurementError("Ambiguous reused endpoint/DNS-ID/question")
            if not live:
                late += 1
                late_replies.append(
                    {"port": destination, "id": message.id, "qname": q[0], "ns": packet.timestamp_ns}
                )
                continue
            item = live[0]
            if item["response"] is not None:
                duplicates += 1
                continue
            item["response"] = {
                "received_ns": packet.timestamp_ns,
                "rcode": dns.rcode.to_text(message.rcode()),
                "kind": answer_kind(
                    message,
                    item["qname"],
                    expected,
                    cname_links=(expected_cname_links or {}).get(item["qname"], 0),
                ),
            }
    late_icmp = match_late_reply_icmp(icmp, late_replies)
    if len(requests) != native["sent"]:
        raise MeasurementError("Client capture/native sent counts differ")
    responses = defaultdict(deque)
    for item in requests:
        if item["response"]:
            responses[(item["qname"], item["response"]["rcode"])].append(item)
    if sum(len(q) for q in responses.values()) != native["completed"]:
        raise MeasurementError("On-time client wire responses/native completions differ")
    if "timeout_events" in native and Counter(e["qname"] for e in native["timeout_events"]) != Counter(
        r["qname"] for r in requests if r["response"] is None
    ):
        raise MeasurementError("Native timeout questions differ from unanswered client-wire questions")
    samples, failures = [], Counter()
    for event in native["events"]:
        queue = responses[(event["qname"], event["rcode"])]
        if not queue:
            raise MeasurementError("Native completion lacks unambiguous client-wire evidence")
        item = queue.popleft()
        response = item["response"]
        wire_latency = (response["received_ns"] - item["sent_ns"]) / 1e9
        latency = event["client_latency_seconds"]
        if not wire_latency - 0.001 <= latency <= timeout_seconds + 0.001:
            raise MeasurementError("Native/wire latency or client deadline is inconsistent")
        if response["kind"] == "valid-expected-answer":
            samples.append(
                {
                    "qname": item["qname"],
                    "dns_id": item["dns_id"],
                    "client_port": item["client_port"],
                    "sent_ns": item["sent_ns"],
                    "received_ns": response["received_ns"],
                    "client_latency_seconds": latency,
                    "client_wire_latency_seconds": wire_latency,
                }
            )
        else:
            failures[response["kind"]] += 1
    failures["timeout"] = native["lost"]
    if late_icmp:
        # Matched ICMP proves the reply reached the closed client socket after the deadline.
        failures["timeout"] -= late_icmp
        failures["late_reply_after_deadline"] = late_icmp
    return {
        "status": "validated-bounded-client-observations",
        "campaign_valid": False,
        "decoder_version": dns.__version__,
        "boundary": "benign client namespace, with native application completion association",
        "expected_a": expected,
        "timeout_seconds": timeout_seconds,
        "sent": native["sent"],
        "native_completed": native["completed"],
        "native_lost": native["lost"],
        **(
            {
                "native_timeout_records": len(native["timeout_events"]),
                "native_timeout_association": "matched unanswered questions; no timeout latency",
            }
            if "timeout_events" in native
            else {}
        ),
        "valid_expected_answers": len(samples),
        "valid_answer_success_rate": len(samples) / native["sent"],
        **({"late_reply_icmp_matched": late_icmp} if late_icmp else {}),
        "failures": dict(failures),
        "malformed_response_packets": malformed,
        "unmatched_response_packets": unmatched,
        "duplicate_response_packets": duplicates,
        "late_response_packets": late,
        "median_valid_client_latency_seconds": statistics.median(s["client_latency_seconds"] for s in samples)
        if samples
        else None,
        "tail_latencies": None,
        "tail_status": "bounded sample; tail-latency protocol not frozen",
        "samples": samples,
        "native_completion_window_seconds": native["completion_window_seconds"],
        "reported_completion_throughput": native["reported_completion_throughput"],
        "rate_note": "native completion throughput includes post-send waits; it is not delivered QPS",
    }
