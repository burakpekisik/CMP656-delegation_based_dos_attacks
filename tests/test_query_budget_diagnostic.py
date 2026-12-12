"""Binding diagnostics require real chain content, not merely NOERROR or an unrelated A212."""

import importlib.util
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest


def module():
    path = Path(__file__).resolve().parents[1] / "scripts/query_budget_diagnostic.py"
    spec = importlib.util.spec_from_file_location("query_budget_diagnostic", path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def reply():
    response = dns.message.make_response(dns.message.make_query("x.s0.test.home.lan.", "A"))
    response.flags |= dns.flags.RA
    response.answer = [
        dns.rrset.from_text("x.s0.test.home.lan.", 60, "IN", "CNAME", "x.s1.test.home.lan."),
        dns.rrset.from_text("x.s1.test.home.lan.", 60, "IN", "A", "127.0.0.212"),
    ]
    return response


def test_expected_answer_follows_actual_chain_and_rejects_missing_or_unrelated_answers():
    check = module().expected_answer
    response = reply()
    assert check(response, "x.s0.test.home.lan.", 1)
    assert not check(response, "x.s0.test.home.lan.", 0)
    response.answer.pop(0)
    assert not check(response, "x.s0.test.home.lan.", 1)


def test_noerror_without_expected_address_and_native_failure_are_not_success():
    check = module().expected_answer
    response = reply()
    response.set_rcode(dns.rcode.SERVFAIL)
    assert not check(response, "x.s0.test.home.lan.", 1)
    response = reply()
    response.answer[-1] = dns.rrset.from_text("x.s1.test.home.lan.", 60, "IN", "A", "127.0.0.207")
    assert not check(response, "x.s0.test.home.lan.", 1)


def test_child_delegation_is_not_swallowed_by_original_terminal_comment(tmp_path):
    loaded = module()
    (tmp_path / "authority.zone").write_text("$ORIGIN home.lan.\n; no terminal newline")
    for role in ("root", "authority"):
        (tmp_path / f"{role}.conf").write_text("server:\n")
    probes = loaded.chain_zones(tmp_path, "test", {"root": "172.30.56.2", "authority": "172.30.56.3"})
    zone = (tmp_path / "authority.zone").read_text()
    assert "\ns0.test.home.lan. 60 IN NS ns0.test.home.lan.\n" in zone
    assert len(probes) == 15
    assert len({p["qname"] for p in probes}) == 15
    assert all(sum(p["links"] == depth for p in probes) == 5 for depth in (0, 4, 8))
    assert 'name: "s0.test.home.lan."' in (tmp_path / "root.conf").read_text()
    assert 'name: "s1.test.home.lan."' in (tmp_path / "authority.conf").read_text()


def publisher():
    path = Path(__file__).resolve().parents[1] / "scripts/publish_query_budgets.py"
    spec = importlib.util.spec_from_file_location("publish_query_budgets", path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def test_diagnostic_summary_preserves_failures_and_separate_timeout_counts():
    rows = [
        {
            "repetition": i,
            "expected": i == 1,
            "rcode": "NOERROR" if i == 1 else "SERVFAIL",
            "upstream_udp_queries_during_probe": 4,
        }
        for i in range(1, 6)
    ]
    rows[-1].update(rcode=None, timed_out=True)
    result = publisher().summarize(rows)
    assert result["probes"] == 5
    assert result["expected_answers"] == 1
    assert result["servfail"] == 3
    assert result["timeouts"] == 1
    assert result["upstream_udp_queries"] == [4] * 5


def test_duplicate_repetitions_cannot_be_published_as_five_distinct_probes():
    with pytest.raises(ValueError, match="five distinct"):
        publisher().summarize([{"repetition": 1}] * 5)
