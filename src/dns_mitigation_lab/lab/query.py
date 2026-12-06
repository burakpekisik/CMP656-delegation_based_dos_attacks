"""A bounded native UDP probe with retained wire and clocks, outside workload measurements."""

import hashlib
import json
import math
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

CLIENT = r"""
import json, os, socket, sys, time
resolver, local, wire = sys.argv[1:]
state = {'status':'failed', 'query':wire, 'cpus':sorted(os.sched_getaffinity(0))}
s = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
try:
    s.bind((local,0));s.settimeout(3)
    state.update(local=list(s.getsockname()), start_wall=time.time(), start_monotonic=time.monotonic())
    s.sendto(bytes.fromhex(wire),(resolver,53))
    response, peer = s.recvfrom(65535)
    state.update(status='completed',response=response.hex(),peer=list(peer))
except BaseException as exc: state['error']=str(exc)
finally:
    state.update(end_wall=time.time(),end_monotonic=time.monotonic());s.close()
    print(json.dumps(state))
"""


def validate_positive(record: dict, resolver: str, client: str, cpu: int) -> dict:
    if (
        record["status"] != "completed"
        or record["peer"] != [resolver, 53]
        or record["local"][0] != client
        or record["cpus"] != [cpu]
        or type(record["local"][1]) is not int
        or not 0 < record["local"][1] <= 65535
    ):
        raise ValueError("Positive DNSSEC probe has incomplete/foreign socket or CPU evidence")
    for key in ("start_wall", "end_wall", "start_monotonic", "end_monotonic"):
        if type(record[key]) not in (int, float) or not math.isfinite(record[key]):
            raise ValueError("Positive DNSSEC probe has invalid native clocks")
    if (
        not record["start_monotonic"] < record["end_monotonic"]
        or abs(
            (record["end_wall"] - record["start_wall"])
            - (record["end_monotonic"] - record["start_monotonic"])
        )
        > 0.005
    ):
        raise ValueError("Positive DNSSEC probe clocks disagree")
    try:
        query, reply = (dns.message.from_wire(bytes.fromhex(record[k])) for k in ("query", "response"))
    except dns.exception.DNSException as exc:
        raise ValueError("Malformed positive DNSSEC wire evidence") from exc
    if (
        len(query.question) != 1
        or query.question[0].name.to_text() != "firewall.home.lan."
        or query.question[0].rdtype != dns.rdatatype.A
        or query.question[0].rdclass != 1
        or not query.ednsflags & dns.flags.DO
        or query.flags & (dns.flags.AD | dns.flags.CD)
        or not query.is_response(reply)
        or reply.flags & dns.flags.TC
        or not reply.flags & dns.flags.AD
        or reply.rcode() != dns.rcode.NOERROR
    ):
        raise ValueError("Positive DNSSEC probe lacks the expected authenticated question/reply")
    addresses = [rr for rr in reply.answer if rr.rdtype == dns.rdatatype.A]
    if (
        not addresses
        or any(rr.name != query.question[0].name or rr.rdclass != 1 or rr.ttl <= 0 for rr in addresses)
        or {item.to_text() for rr in addresses for item in rr} != {"127.0.0.207"}
        or not any(
            rr.rdtype == dns.rdatatype.RRSIG
            and rr.name == query.question[0].name
            and rr.rdclass == 1
            and rr.ttl > 0
            and any(item.type_covered == dns.rdatatype.A for item in rr)
            for rr in reply.answer
        )
    ):
        raise ValueError("Positive DNSSEC probe lacks expected signed A207 content")
    return {
        "status": "passed",
        "expected_a": "127.0.0.207",
        "authenticated": True,
        "question": "firewall.home.lan.",
        "cpu": cpu,
        "query_sha256": hashlib.sha256(bytes.fromhex(record["query"])).hexdigest(),
        "response_sha256": hashlib.sha256(bytes.fromhex(record["response"])).hexdigest(),
    }


def positive_probe(execute_client, resolver: str, client: str, cpu: int, output: Path) -> dict:
    query = dns.message.make_query("firewall.home.lan.", "A", want_dnssec=True, payload=1232)
    text = execute_client(["python3", "-c", CLIENT, resolver, client, query.to_wire().hex()])
    with output.open("x") as file:
        file.write(text)
    return validate_positive(json.loads(text), resolver, client, cpu)
