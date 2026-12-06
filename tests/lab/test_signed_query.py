"""Authenticated pre-reset checks require exact signed content and native socket/clock identity."""

import copy

import dns.flags
import dns.message
import dns.rrset
import pytest

from dns_mitigation_lab.lab.query import validate_positive


def record():
    query = dns.message.make_query("firewall.home.lan.", "A", want_dnssec=True)
    reply = dns.message.make_response(query)
    reply.flags |= dns.flags.AD
    reply.answer.append(dns.rrset.from_text("firewall.home.lan.", 60, "IN", "A", "127.0.0.207"))
    reply.answer.append(
        dns.rrset.from_text(
            "firewall.home.lan.",
            60,
            "IN",
            "RRSIG",
            "A 13 3 60 20300101000000 20200101000000 12345 home.lan. YWJj",
        )
    )
    return {
        "status": "completed",
        "query": query.to_wire().hex(),
        "response": reply.to_wire().hex(),
        "peer": ["172.30.56.4", 53],
        "local": ["172.30.56.5", 12345],
        "cpus": [2],
        "start_wall": 1000.0,
        "end_wall": 1000.01,
        "start_monotonic": 10.0,
        "end_monotonic": 10.01,
    }


@pytest.mark.parametrize(
    "change",
    [
        None,
        "ad",
        "content",
        "signature",
        "id",
        "tc",
        "cd",
        "peer",
        "cpu",
        "clock",
        "nan",
        "ttl",
        "sig-ttl",
        "class",
    ],
)
def test_positive_check_preserves_authenticated_question_content_and_native_context(change):
    data = copy.deepcopy(record())
    reply = dns.message.from_wire(bytes.fromhex(data["response"]))
    if change == "ad":
        reply.flags &= ~dns.flags.AD
    elif change == "content":
        reply.answer[0] = dns.rrset.from_text("firewall.home.lan.", 60, "IN", "A", "127.0.0.214")
    elif change == "signature":
        reply.answer.pop()
    elif change == "id":
        reply.id ^= 1
    elif change == "tc":
        reply.flags |= dns.flags.TC
    elif change == "ttl":
        reply.answer[0].ttl = 0
    elif change == "sig-ttl":
        reply.answer[1].ttl = 0
    elif change == "class":
        reply.answer[0].rdclass = 3
    elif change == "cd":
        query = dns.message.from_wire(bytes.fromhex(data["query"]))
        query.flags |= dns.flags.CD
        data["query"] = query.to_wire().hex()
    elif change == "peer":
        data["peer"][0] = "172.30.56.3"
    elif change == "cpu":
        data["cpus"] = [2, 4]
    elif change == "clock":
        data["end_wall"] += 1
    elif change == "nan":
        data["start_wall"] = float("nan")
    data["response"] = reply.to_wire().hex()
    if change is None:
        assert validate_positive(data, "172.30.56.4", "172.30.56.5", 2)["authenticated"]
    else:
        with pytest.raises(ValueError):
            validate_positive(data, "172.30.56.4", "172.30.56.5", 2)
