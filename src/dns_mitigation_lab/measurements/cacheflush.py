"""CacheFlush hit/miss classification from independent captures (ADR 0044, decisions 5 and 6).

Pure parsers over archived evidence. A legitimate window query is a miss when the resolver capture shows an
outgoing upstream query whose qname equals that warm name; the client answer TTL is a secondary indicator
that never overrides the capture rule. Missing evidence is reported as missing, never as zero.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

import dns.flags
import dns.rdatatype

from dns_mitigation_lab.measurements.client import decode, question
from dns_mitigation_lab.measurements.delivery import CLOCK_TOLERANCE_SECONDS
from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import read_pcap
from dns_mitigation_lab.measurements.tcp import conversations, segment

# Knot log lines that indicate whole-cache clearing or refused writes (ADR 0044, Knot semantics).
KNOT_LOG_MARKERS = ("stuck cache cleared", "LMDB refusing writes", "CRITICAL")


def upstream_queries(path: Path, resolver_ip: str, upstream: dict[str, str]) -> list[dict]:
    """Outgoing resolver DNS queries (UDP, and TCP messages) toward lab upstream roles, in time order."""
    result, tcp_packets = [], []
    for frame in read_pcap(path):
        p = ipv4(frame)
        if p.fragmented or p.source != resolver_ip or p.destination not in upstream:
            continue
        if p.protocol == 17:
            source, destination, payload = udp(p)
            if destination != 53:
                continue
            message = decode(payload)
            if message.flags & dns.flags.QR:
                continue
            qname, qtype, _ = question(message)
            result.append(
                {
                    "qname": qname,
                    "qtype": dns.rdatatype.to_text(qtype),
                    "ts_ns": p.timestamp_ns,
                    "role": upstream[p.destination],
                    "proto": "udp",
                }
            )
        elif p.protocol == 6 and 53 in (segment(p).destination_port, segment(p).source_port):
            tcp_packets.append(p)
    # Responses toward the resolver are not queries; only the resolver-to-upstream direction is kept above.
    for flow in conversations(tcp_packets):
        outgoing = [s for s in flow.segments if s.packet.source == resolver_ip]
        if not outgoing:
            continue
        for item in flow.direction(outgoing[0].sender)["messages"]:
            message = decode(item["wire"])
            if message.flags & dns.flags.QR:
                continue
            qname, qtype, _ = question(message)
            result.append(
                {
                    "qname": qname,
                    "qtype": dns.rdatatype.to_text(qtype),
                    "ts_ns": item["first_timestamp_ns"],
                    "role": upstream[outgoing[0].packet.destination],
                    "proto": "tcp",
                }
            )
    return sorted(result, key=lambda q: q["ts_ns"])


def client_answers(path: Path, client_ip: str, resolver_ip: str) -> dict[str, dict]:
    """First query and first answer per qname from the client capture (each warm name is queried once)."""
    seen: dict[str, dict] = {}
    by_key = defaultdict(list)
    for frame in sorted(read_pcap(path), key=lambda f: f.timestamp_ns):
        p = ipv4(frame)
        if p.protocol != 17 or p.fragmented:
            continue
        outgoing = p.source == client_ip and p.destination == resolver_ip
        incoming = p.source == resolver_ip and p.destination == client_ip
        if not (outgoing or incoming):
            continue
        source, destination, payload = udp(p)
        message = decode(payload)
        qname, qtype, _ = question(message)
        if outgoing and destination == 53 and not message.flags & dns.flags.QR:
            if qname in seen:
                raise MeasurementError("A warm name was queried more than once in the window")
            item = {"sent_ns": p.timestamp_ns, "answer": None}
            seen[qname] = item
            by_key[(source, message.id, qname)].append(item)
        elif incoming and source == 53 and message.flags & dns.flags.QR:
            for item in by_key.get((destination, message.id, qname), []):
                if item["answer"] is None and item["sent_ns"] <= p.timestamp_ns:
                    ttls = [r.ttl for r in message.answer if r.rdtype == dns.rdatatype.A]
                    item["answer"] = {
                        "received_ns": p.timestamp_ns,
                        "rcode": message.rcode(),
                        "ttl": ttls[0] if len(ttls) == 1 else None,
                    }
                    break
    return seen


def classify_window(
    spec: dict,
    samples: list[dict],
    failures: dict,
    sent: int,
    queries: list[dict],
    answers: dict[str, dict],
) -> dict:
    """Hit/miss/failure per warm name; `spec` is the archived workload cacheflush section."""
    names = spec["window_order"]
    if sent != len(names) or sorted(answers) != sorted(names):
        raise MeasurementError("Window client queries differ from the archived warm set")
    valid = {s["qname"]: s for s in samples}
    tolerance = int(CLOCK_TOLERANCE_SECONDS * 1e9)
    upstream_by_name = defaultdict(list)
    for q in queries:
        upstream_by_name[q["qname"]].append(q)
    full_ttl = spec["ns_ttl"]
    hits = misses = 0
    anomalies, agree, disagree, uninformative = [], 0, 0, 0
    per_name = []
    for name in names:
        sent_ns = answers[name]["sent_ns"]
        related = upstream_by_name.get(name, [])
        early = [q for q in related if q["ts_ns"] < sent_ns - tolerance]
        if early:
            anomalies.append({"qname": name, "kind": "upstream-query-before-client-query"})
        after = [q for q in related if q["ts_ns"] >= sent_ns - tolerance]
        status = "failure"
        if name in valid:
            status = "miss" if after else "hit"
            hits += status == "hit"
            misses += status == "miss"
            ttl = (answers[name]["answer"] or {}).get("ttl")
            if ttl is None:
                uninformative += 1
            elif (ttl < full_ttl) == (status == "hit"):
                agree += 1
            else:
                disagree += 1
        per_name.append(
            {
                "qname": name,
                "status": status,
                "upstream_queries": len(after),
                "answer_ttl": (answers[name]["answer"] or {}).get("ttl"),
            }
        )
    answered = hits + misses
    failed = len(names) - answered
    return {
        "warm_set": len(names),
        "hits": hits,
        "misses": misses,
        "failures": failed,
        "failure_kinds": dict(failures),
        "miss_fraction_of_answered": misses / answered if answered else None,
        "miss_fraction_of_warm_set": misses / len(names),
        "hit_fraction_of_warm_set": hits / len(names),
        "ttl_indicator": {"agree": agree, "disagree": disagree, "uninformative": uninformative},
        "anomalies": anomalies,
        "rule": "miss = upstream query with the exact warm qname at/after the client send time minus the "
        "clock tolerance; hit = valid expected answer without one; anything else is a failure",
        "per_name": per_name,
    }


def check_warmup(spec: dict, warmup: dict, queries: list[dict]) -> dict:
    """Every warm name must be answered with the expected A and fetched upstream during warm-up."""
    names = spec["warm_order"]
    rows = warmup["queries"]
    problems = []
    if [r["qname"] for r in rows] != names:
        problems.append("warm-up queries differ from the archived warm order")
    bad = [
        r["qname"]
        for r in rows
        if r.get("status") != "NOERROR" or r.get("addresses") != [spec["expected_a"]] or not r.get("ra")
    ]
    if bad:
        problems.append(f"{len(bad)} warm-up answers lack the expected content")
    fetched = {q["qname"] for q in queries}
    unfetched = [n for n in names if n not in fetched]
    if unfetched:
        problems.append(f"{len(unfetched)} warm names were not fetched upstream (cache reset in doubt)")
    ttls = Counter(r.get("ttl") for r in rows)
    return {
        "status": "passed" if not problems else "invalid",
        "problems": problems,
        "warm_names": len(names),
        "fetched_upstream": len(names) - len(unfetched),
        "answer_ttls": {str(k): v for k, v in sorted(ttls.items(), key=lambda kv: str(kv[0]))},
        "unfetched": unfetched[:5],
    }


def parse_dig(output: str, qname: str) -> dict:
    """Parse one `dig +noall +answer +comments` reply; anything unusual stays visible as status."""
    status = re.search(r"status: (\w+)", output)
    flags = re.search(r"flags:([^;]*);", output)
    answers = re.findall(rf"(?m)^{re.escape(qname)}\s+(\d+)\s+IN\s+A\s+(\S+)\s*$", output)
    return {
        "qname": qname,
        "status": status[1] if status else "NO-REPLY",
        "ra": bool(flags and re.search(r"\bra\b", flags[1])),
        "addresses": [a for _, a in answers],
        "ttl": int(answers[0][0]) if len(answers) == 1 else None,
    }


def log_markers(text: str) -> dict:
    """Secondary evidence: counts of native log lines that indicate refused writes or cache clearing."""
    return {marker: text.count(marker) for marker in KNOT_LOG_MARKERS}


def analyze_cacheflush(
    directory: Path, bundle: dict, addresses: dict, client: dict, native: dict, unit: dict
) -> dict:
    """One phase: warm-up proof, hit/miss/failure classification and secondary log/TTL indicators."""
    import json

    spec = bundle["workload"]["cacheflush"]
    upstream = {addresses[k]: k for k in ("root", "authority", "sink")}
    resolver, client_ip = addresses["resolver"], addresses["client"]
    warmup = json.loads((directory / "evidence/warmup.json").read_text())
    warm_queries = upstream_queries(directory / "evidence/warmup.pcap", resolver, upstream)
    warm = check_warmup(spec, warmup, warm_queries)
    window_queries = upstream_queries(directory / "evidence/resolver.pcap", resolver, upstream)
    answers = client_answers(directory / "evidence/benign.pcap", client_ip, resolver)
    failures = {k: v for k, v in client["failures"].items() if v}
    window = classify_window(spec, client["samples"], failures, client["sent"], window_queries, answers)
    expected_cache = unit.get("cache_setting")
    if expected_cache is None or native.get("cache_setting") is None:
        raise MeasurementError("CacheFlush phase lacks its declared or observed native cache setting")
    observed = native["cache_setting"]["knobs"]
    requested = {k: v["requested"] for k, v in observed.items() if v.get("requested") is not None}
    if requested != expected_cache["knobs"]:
        raise MeasurementError("Observed native cache setting differs from the planned cache setting")
    log = directory / "containers.log"
    logs = log_markers(log.read_text(errors="replace")) if log.exists() else None
    violations = []
    if warm["status"] != "passed":
        violations += ["warmup:" + p for p in warm["problems"]]
    if window["anomalies"]:
        violations.append("window:upstream-query-before-client-query")
    gap = (answers[spec["window_order"][0]]["sent_ns"] - warmup["ended_wall_ns"]) / 1e9
    return {
        "status": "passed" if not violations else "invalid",
        "violations": violations,
        "warmup": warm,
        "warmup_to_first_window_query_seconds": gap,
        "window": window,
        "native_cache_setting": native["cache_setting"],
        "native_log_markers": logs,
        "log_note": "secondary evidence only; absence of a line is not evidence of absence",
    }
