"""Bounded signed-answer controls and distinct-name NSEC observations, independently packet-backed."""

from collections import Counter

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from dns_mitigation_lab.measurements.delivery import finite
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import read_pcap


def probe_names(phase: dict, bogus: str) -> dict[str, str]:
    return {
        "positive": "firewall.home.lan.",
        "wildcard": "proof." + phase["benign_namespace"] + ".home.lan.",
        "bogus": bogus,
        "checking-disabled": bogus,
        "negative-first": "nx1-" + phase["run_id"] + ".home.lan.",
        "negative-second": "nx2-" + phase["run_id"] + ".home.lan.",
    }


def covers(owner: str, next_name: str, question: str) -> bool:
    a, b, q = (dns.name.from_text(n) for n in (owner, next_name, question))
    return a < q < b if a < b else q > a or q < b


def verify_probes(directory, phase: dict, signing: dict, records: dict, addresses: dict) -> dict:
    names = probe_names(phase, signing["bogus_control"]["name"])
    if set(records) != set(names):
        raise ValueError("DNSSEC proof requires every positive/bogus/CD/distinct-negative control")
    expected = Counter()
    brackets = {}
    replies = {}
    for label, name in names.items():
        record = records[label]
        for key in ("start_wall", "end_wall", "start_monotonic", "end_monotonic"):
            finite(record, key)
        if (
            record["status"] != "completed"
            or record["peer"] != [addresses["resolver"], 53]
            or record["local"][0] != addresses["client"]
            or not record["start_wall"] <= record["end_wall"]
            or not record["start_monotonic"] < record["end_monotonic"]
            or abs(
                (record["end_wall"] - record["start_wall"])
                - (record["end_monotonic"] - record["start_monotonic"])
            )
            > 0.005
        ):
            raise ValueError("Incomplete or foreign native DNSSEC probe")
        query, response = (dns.message.from_wire(bytes.fromhex(record[k])) for k in ("query", "response"))
        if (
            len(query.question) != 1
            or query.question[0].name.to_text() != name
            or query.question[0].rdtype != dns.rdatatype.A
            or query.question[0].rdclass != 1
            or not query.ednsflags & dns.flags.DO
            or query.flags & dns.flags.AD
            or bool(query.flags & dns.flags.CD) != (label == "checking-disabled")
            or not query.is_response(response)
            or response.flags & dns.flags.TC
        ):
            raise ValueError("DNSSEC probe question, flags or response association differs")
        for source, destination, source_port, destination_port, wire in (
            (addresses["client"], addresses["resolver"], record["local"][1], 53, record["query"]),
            (addresses["resolver"], addresses["client"], 53, record["local"][1], record["response"]),
        ):
            expected[(source, destination, source_port, destination_port, bytes.fromhex(wire))] += 1
            brackets[(source, destination, source_port, destination_port, bytes.fromhex(wire))] = (
                record["start_wall"],
                record["end_wall"],
            )
        replies[label] = response
        ad = bool(response.flags & dns.flags.AD)
        if label == "bogus":
            if response.rcode() != dns.rcode.SERVFAIL or ad or response.answer:
                raise ValueError("Corrupted signature was not rejected by the native validator")
        elif label.startswith("negative-"):
            if response.rcode() != dns.rcode.NXDOMAIN or not ad or response.answer:
                raise ValueError("Negative DNSSEC control lacks authenticated denial")
            nsec_sets = [rr for rr in response.authority if rr.rdtype == dns.rdatatype.NSEC and rr.ttl > 0]
            if not nsec_sets or any(
                not any(
                    sig.name == rr.name
                    and sig.rdtype == dns.rdatatype.RRSIG
                    and any(item.type_covered == dns.rdatatype.NSEC for item in sig)
                    for sig in response.authority
                )
                for rr in nsec_sets
            ):
                raise ValueError("Authenticated denial lacks its explicit NSEC signature evidence")
        else:
            answer = {item.to_text() for rr in response.answer if rr.rdtype == dns.rdatatype.A for item in rr}
            if any(
                rr.name != query.question[0].name or rr.rdclass != 1 or rr.ttl <= 0
                for rr in response.answer
                if rr.rdtype == dns.rdatatype.A
            ):
                raise ValueError("Signed address answer owner/class/TTL differs from its question")
            wanted = {
                "positive": "127.0.0.207",
                "wildcard": "127.0.0.212",
                "checking-disabled": "127.0.0.214",
            }[label]
            signatures = any(
                rr.rdtype == dns.rdatatype.RRSIG
                and rr.name == query.question[0].name
                and any(item.type_covered == dns.rdatatype.A for item in rr)
                for rr in response.answer
            )
            if (
                response.rcode() != dns.rcode.NOERROR
                or answer != {wanted}
                or not signatures
                or ad != (label != "checking-disabled")
            ):
                raise ValueError("Positive/CD control lacks expected signed content and native AD behavior")
    packets = {}
    resolver_packets = []
    for point in ("benign", "resolver"):
        observed = Counter()
        for frame in read_pcap(directory / "evidence" / (point + ".pcap")):
            p = ipv4(frame)
            if point == "resolver":
                resolver_packets.append(p)
            if p.protocol != 17 or p.fragmented:
                continue
            source, destination, payload = udp(p)
            if {p.source, p.destination} == {addresses["client"], addresses["resolver"]} and 53 in (
                source,
                destination,
            ):
                key = p.source, p.destination, source, destination, payload
                observed[key] += 1
                if key in brackets:
                    start, end = brackets[key]
                    if not start - 0.005 <= p.timestamp_ns / 1e9 <= end + 0.005:
                        raise ValueError("Native DNSSEC probe clocks do not bracket independent packets")
        if observed != expected:
            raise ValueError("Independent native client/resolver DNSSEC packet evidence differs")
        packets[point] = sum(observed.values())
    nsecs = []
    first = replies["negative-first"]
    for rr in first.authority:
        if rr.rdtype == dns.rdatatype.NSEC and rr.ttl > 0:
            for item in rr:
                if all(
                    covers(rr.name.to_text(), item.next.to_text(), names[label])
                    for label in ("negative-first", "negative-second")
                ):
                    nsecs.append({"owner": rr.name.to_text(), "next": item.next.to_text(), "ttl": rr.ttl})
    outgoing = {}
    for label in ("negative-first", "negative-second"):
        record = records[label]
        outgoing[label] = sum(
            p.source == addresses["resolver"]
            and p.destination in {addresses["root"], addresses["authority"]}
            and p.protocol in (6, 17)
            and record["start_wall"] - 0.005 <= p.timestamp_ns / 1e9 <= record["end_wall"] + 0.005
            for p in resolver_packets
        )
    synthesized = bool(nsecs and outgoing["negative-first"] and outgoing["negative-second"] == 0)
    return {
        "status": "passed",
        "positive_expected_answers": 2,
        "bogus_signature_rejected": True,
        "checking_disabled_content_observed": True,
        "authenticated_negative_answers": 2,
        "independent_client_datagrams": packets,
        "shared_nsec_coverage": nsecs,
        "negative_probe_upstream_ipv4_transport_records": outgoing,
        "distinct_name_aggressive_cache": "observed" if synthesized else "not-established",
        "cache_interpretation": (
            "two distinct authenticated negative names; conservative whole-probe packet intervals"
        ),
        "attack_protection": "not-measured",
        "campaign_valid": False,
    }
