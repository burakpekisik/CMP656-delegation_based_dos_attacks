"""CacheFlush arm: workload generation, calibration search logic, hit/miss rule, config and plan binding."""

import json

import pytest

from dns_mitigation_lab.config import load_config, load_experiment_config
from dns_mitigation_lab.experiments import cache_calibration as cc
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.measurements.cacheflush import (
    check_warmup,
    classify_window,
    log_markers,
    parse_dig,
)
from dns_mitigation_lab.workloads.cacheflush import adapt_cacheflush, seeded_order
from dns_mitigation_lab.workloads.dnssim import INPUTS, WorkloadError

ZONE = (
    b"$ORIGIN home.lan.\n$TTL 86400\nns1 IN A 127.0.0.200\n"
    b"attack0 IN NS ns0.fake0.fake0.\n* IN A 127.0.0.212\n"
)


def inputs():
    data = [b"", b"", ZONE, b"a.root-servers.net. IN A 127.0.0.2\n* IN A 127.0.0.89\n", b"", b""]
    return dict(zip(INPUTS, data, strict=True))


def phase(kind="loaded", warm=4, delegations=6):
    run_id = f"p{'a' * 32}-u000001-{'l' if kind == 'loaded' else 'b'}"
    return {
        "run_id": run_id,
        "phase": kind,
        "benign_qps": 2,
        "attack_qps": 3 if kind == "loaded" else 0,
        "duration_seconds": 2,
        "benign_namespace": "b-" + run_id,
        "attack_namespace": "a-" + run_id if kind == "loaded" else None,
        "cacheflush": {
            "variant": "ns-referral",
            "warm_names": warm,
            "delegations": delegations,
            "ns_per_delegation": 90,
            "ns_ttl": 86400,
            "seed": 656,
        },
    }


def test_workload_structure_and_determinism():
    files, meta = adapt_cacheflush(inputs(), phase(), "172.30.56.2", "172.30.56.3", sink_ip="172.30.56.6")
    zone = files["authority.zone"]
    assert zone.count(" 86400 IN NS ") == 540
    assert sorted(files["benign.txt"].split("\n")[:-1]) == sorted(
        f"{n} A" for n in meta["cacheflush"]["window_order"]
    )
    assert len(files["attack.txt"].splitlines()) == 6
    assert meta["cacheflush"]["warm_order"] != meta["cacheflush"]["window_order"]
    assert sorted(meta["cacheflush"]["warm_order"]) == sorted(meta["cacheflush"]["window_order"])
    again, meta2 = adapt_cacheflush(inputs(), phase(), "172.30.56.2", "172.30.56.3", sink_ip="172.30.56.6")
    assert again == files and meta2 == meta
    base_files, _ = adapt_cacheflush(inputs(), phase("idle-baseline"), "172.30.56.2", "172.30.56.3")
    assert base_files["attack.txt"] == ""


def test_workload_rejects_inconsistent_rates():
    bad = phase()
    bad["cacheflush"]["warm_names"] = 5
    with pytest.raises(WorkloadError):
        adapt_cacheflush(inputs(), bad, "172.30.56.2", "172.30.56.3")


def test_seeded_order_is_a_stable_permutation():
    items = [str(n) for n in range(20)]
    assert seeded_order(1, "r", "x", items) == seeded_order(1, "r", "x", items)
    assert sorted(seeded_order(1, "r", "x", items)) == sorted(items)
    assert seeded_order(1, "r", "x", items) != seeded_order(1, "r", "y", items)


def test_search_lattice_and_stop_bounds():
    assert cc.sizes("bind-9.18")[0] == 2 * 1024 * 1024 and cc.sizes("bind-9.18")[-1] == 256 * 1024 * 1024
    assert cc.sizes("powerdns")[-1] == 1_048_576
    assert cc.sizes("hickory")[0] == 1
    assert cc.knobs_for("powerdns", 1024) == {"recordcache.max_entries": 1024, "packetcache.max_entries": 512}
    with pytest.raises(ValueError):
        cc.knobs_for("nope", 1)


def test_search_requires_three_clean_runs_and_doubles_margin():
    calls = []

    def run(size):
        calls.append(size)
        return {"valid": True, "all_hits": size >= 8192 * 4}

    result = cc.search("knot-6", run)
    assert result["status"] == "found" and result["s_min"] == 32768 and result["study_size"] == 65536
    assert calls.count(32768) == 3 and calls.count(8192) == 1


def test_search_invalid_runs_never_count_and_abort_after_bound():
    result = cc.search("knot-6", lambda size: {"valid": False, "all_hits": False})
    assert result["status"] == "aborted" and len(result["history"]) == cc.INFRASTRUCTURE_RETRIES
    assert cc.search("knot-6", lambda size: {"valid": True, "all_hits": False})["status"] == "not-found"


def test_classification_rule_and_failures():
    spec = {"window_order": ["a.", "b.", "c."], "ns_ttl": 86400}
    ns = 10**9
    answers = {
        n: {"sent_ns": 100 * ns, "answer": {"ttl": 86000 if n != "b." else 86400}}
        for n in spec["window_order"]
    }
    samples = [{"qname": "a."}, {"qname": "b."}]
    queries = [{"qname": "b.", "ts_ns": 100 * ns + 1}, {"qname": "other.", "ts_ns": 100 * ns}]
    out = classify_window(spec, samples, {"timeout": 1}, 3, queries, answers)
    assert (out["hits"], out["misses"], out["failures"]) == (1, 1, 1)
    assert out["miss_fraction_of_answered"] == 0.5 and out["miss_fraction_of_warm_set"] == pytest.approx(
        1 / 3
    )
    assert out["ttl_indicator"]["agree"] == 2
    early = classify_window(spec, samples, {}, 3, [{"qname": "a.", "ts_ns": 1}], answers)
    assert early["anomalies"] and early["hits"] == 2


def test_warmup_requires_upstream_fetch_and_content():
    spec = {"warm_order": ["a.", "b."], "expected_a": "127.0.0.212"}
    rows = [
        {"qname": n, "status": "NOERROR", "addresses": ["127.0.0.212"], "ra": True, "ttl": 86400}
        for n in "ab"
    ]
    rows = [{**r, "qname": r["qname"] + "."} for r in rows]
    ok = check_warmup(spec, {"queries": rows}, [{"qname": "a."}, {"qname": "b."}])
    assert ok["status"] == "passed"
    bad = check_warmup(spec, {"queries": rows}, [{"qname": "a."}])
    assert bad["status"] == "invalid" and bad["fetched_upstream"] == 1


def test_dig_and_log_parsing():
    text = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        ";; flags: qr rd ra; QUERY: 1\nx.b. 86399 IN A 1.2.3.4\n"
    )
    assert parse_dig(text, "x.b.") == {
        "qname": "x.b.",
        "status": "NOERROR",
        "ra": True,
        "addresses": ["1.2.3.4"],
        "ttl": 86399,
    }
    assert parse_dig("", "x.b.")["status"] == "NO-REPLY"
    assert log_markers("stuck cache cleared\nstuck cache cleared\n")["stuck cache cleared"] == 2


def test_default_plan_binds_cache_setting_and_calibrated_requires_values():
    project = load_config(".")
    plan = build_plan(project, load_experiment_config(project, "delegation-cacheflush-study"))
    unit = plan["schedule"][0]
    assert unit["scenario"] == "cacheflush-default-cache" and unit["cache_setting"]["knobs"] == {}
    assert unit["phases"][1]["cacheflush"]["delegations"] == 10000
    assert json.dumps(plan)  # serialisable
    assert len(plan["schedule"]) == 20  # four measurable resolvers x five repetitions


def large_zone(run_id_counter="u1234567"):
    run_id = f"p{'a' * 32}-{run_id_counter}-l"
    selected = phase(warm=100, delegations=10000)
    selected.update(
        run_id=run_id,
        benign_qps=10,
        attack_qps=1000,
        duration_seconds=10,
        benign_namespace="b-" + run_id,
        attack_namespace="a-" + run_id,
    )
    files, meta = adapt_cacheflush(inputs(), selected, "172.30.56.2", "172.30.56.3", sink_ip="172.30.56.6")
    return selected, files, meta


def test_largest_workload_edges():
    import collections

    import dns.name

    selected, files, meta = large_zone()
    records = [line.split() for line in files["authority.zone"].splitlines() if " IN NS " in line]
    assert len(records) == 900_000
    per_owner = collections.Counter(r[0] for r in records)
    assert len(per_owner) == 10_000 and set(per_owner.values()) == {90}
    targets = [r[-1] for r in records]
    assert len(set(targets)) == len(targets)
    assert "attack0 " not in files["authority.zone"] and not any(
        line.startswith("attack0") for line in files["authority.zone"].splitlines()
    )
    attack_token = selected["attack_namespace"]
    warm = meta["cacheflush"]["warm_order"]
    assert all(attack_token not in name for name in warm) and not set(warm) & set(per_owner)
    longest = max(records, key=lambda r: len(r[0]) + len(r[-1]))
    for name in (longest[0], longest[-1], warm[0]):
        parsed = dns.name.from_text(name)
        assert all(len(label) <= 63 for label in parsed.labels) and len(parsed.to_wire()) <= 255


def test_distinct_run_ids_give_distinct_orders_and_targets():
    _, files_a, meta_a = large_zone("u000001")
    _, files_b, meta_b = large_zone("u000002")
    assert meta_a["cacheflush"]["warm_order"] != meta_b["cacheflush"]["warm_order"]
    assert files_a["attack.txt"] != files_b["attack.txt"]


def test_cache_section_validation():
    from dns_mitigation_lab.config import ConfigError, _cache_section

    resolvers = ["bind-9.18", "unbound"]
    ok = {
        "values": {
            "bind-9.18": {"max-cache-size": 4194304},
            "unbound": {"msg-cache-size": 1, "rrset-cache-size": 1},
        }
    }

    def exp(scenario="cacheflush-calibrated-cache", dnssec="unsigned", chosen=resolvers):
        return {"scenario": scenario, "dnssec_mode": dnssec, "resolvers": chosen}

    assert _cache_section(ok, exp())["values"]["bind-9.18"] == {"max-cache-size": 4194304}
    bad = [
        (ok, exp("nrdelegation-reproduction")),
        (ok, exp(dnssec="owned-signed")),
        ({"values": {"bind-9.18": ok["values"]["bind-9.18"]}}, exp()),
        ({"values": {**ok["values"], "bind-9.18": {"bogus": 1}}}, exp()),
        ({"values": {**ok["values"], "bind-9.18": {"max-cache-size": 1.5}}}, exp()),
        ({"values": {**ok["values"], "bind-9.18": {"max-cache-size": 0}}}, exp()),
        ({"values": {**ok["values"], "bind-9.18": {"max-cache-size": True}}}, exp()),
        ({"values": {**ok["values"], "unbound": {"msg-cache-size": 1}}}, exp()),
        (ok, exp("cacheflush-default-cache")),
        (ok, exp("cacheflush-calibration")),
        ({"values": {"nope": {"x": 1}}}, exp(chosen=["nope"])),
    ]
    for section, experiment in bad:
        with pytest.raises(ConfigError):
            _cache_section(section, experiment)
    assert _cache_section(None, exp("cacheflush-default-cache")) == {"values": {}}


def test_first_size_pass_is_an_upper_bound_and_not_found_reaches_the_stop():
    first = cc.search("hickory", lambda size: {"valid": True, "all_hits": True})
    assert first["s_min"] == 1 and first["s_min_is_upper_bound"] is True and first["study_size"] == 2
    seen = []
    failing = cc.search("hickory", lambda size: seen.append(size) or {"valid": True, "all_hits": False})
    assert failing["status"] == "not-found" and seen == cc.sizes("hickory") and seen[-1] == 2 * 1_048_576


def test_failure_after_two_clean_runs_resets_the_size_and_history_keeps_every_run():
    script = iter(
        [
            {"valid": True, "all_hits": True},
            {"valid": False, "all_hits": False},  # invalid: retained, never counts
            {"valid": True, "all_hits": True},
            {"valid": True, "all_hits": False},  # fails the size after two clean runs
        ]
        + [{"valid": True, "all_hits": True}] * 3
    )
    result = cc.search("knot-6", lambda size: next(script))
    assert result["s_min"] == 16384 and result["s_min_is_upper_bound"] is False
    assert [h["size"] for h in result["history"]] == [8192] * 4 + [16384] * 3
    assert sum(not h["valid"] for h in result["history"]) == 1


def test_native_cache_refusal_is_a_failed_size_only_with_log_proof(tmp_path):
    phase = tmp_path / "idle-baseline"
    phase.mkdir()
    message = (
        "Namespaced benign control did not resolve within the bounded readiness window; "
        f"phase evidence preserved at {phase}; paired evidence: {tmp_path}"
    )
    assert cc.unusable_cache_evidence(message) is None  # no log yet
    (phase / "containers.log").write_text("policy-loader: can't open cache path; No space left on device\n")
    assert "No space left on device" in cc.unusable_cache_evidence(message)
    (phase / "containers.log").write_text("something else\n")
    assert cc.unusable_cache_evidence(message) is None
    assert cc.unusable_cache_evidence("other failure; phase evidence preserved at /x;") is None


def test_three_consecutive_warm_proof_failures_fail_the_size_instead_of_aborting():
    def run(size):
        if size < 32768:
            return {"valid": True, "all_hits": False}
        return {"valid": False, "all_hits": False, "warm_proof_failed": size == 32768}

    result = cc.search("knot-6", run)
    assert result["status"] == "aborted" and "65536" in result["reason"]
    assert {"size": 32768, "size_failed": "warm-proof-failed-3-consecutive"} in result["history"]
    other = cc.search("knot-6", lambda size: {"valid": False, "all_hits": False, "warm_proof_failed": False})
    assert other["status"] == "aborted" and other["history"][-1]["size"] == 8192
