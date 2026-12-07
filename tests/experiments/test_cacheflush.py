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
    assert len(plan["schedule"]) == 30
