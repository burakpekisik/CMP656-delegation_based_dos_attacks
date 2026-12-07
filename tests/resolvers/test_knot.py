"""Cache counter evidence, asynchronous reset and unavailable profiles must fail honestly."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_resolver_config
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.resolvers.knot import KnotAdapter, answer_counters, clear_completed, probe_is_cached


def metrics(total: int, cached: int) -> dict:
    return {"kresd:kresd0": {"answer": {"total": total, "cached": cached}}}


def probe(total: int, cached: int) -> str:
    return json.dumps(
        {
            "before": metrics(10, 5),
            "after": metrics(total, cached),
            "answer": "status: NOERROR\nflags: qr rd ra;\nfirewall.home.lan. 86400 IN A 127.0.0.207\n",
        }
    )


def test_cached_and_uncached_answers_use_different_native_counter_deltas():
    assert probe_is_cached(probe(11, 6), 1)
    assert not probe_is_cached(probe(11, 6), 0)
    assert probe_is_cached(probe(11, 5), 0)


@pytest.mark.parametrize("total,cached", [(10, 5), (12, 6), (9, 5), (11, 4)])
def test_stale_reset_or_ambiguous_counters_cannot_prove_a_cache_probe(total: int, cached: int):
    assert not probe_is_cached(probe(total, cached), 1)
    assert not probe_is_cached(probe(total, cached), 0)


@pytest.mark.parametrize("value", [None, [], {}, {"kresd:kresd0": {}}, metrics(1, 2), metrics(True, 0)])
def test_missing_invalid_or_non_numeric_metrics_are_rejected(value):
    with pytest.raises(ValueError):
        answer_counters(json.dumps(value))


def test_multiple_workers_cannot_masquerade_as_one_isolated_query():
    value = metrics(10, 5) | {"kresd:kresd1": {"answer": {"total": 10, "cached": 5}}}
    with pytest.raises(ValueError, match="exactly one"):
        answer_counters(json.dumps(value))


def test_failed_dns_answer_cannot_be_a_cache_hit():
    output = probe(11, 6).replace("NOERROR", "SERVFAIL")
    assert not probe_is_cached(output, 1)


def test_asynchronous_clear_is_not_reported_as_completed():
    assert not clear_completed('{"count": 100, "chunk_limit": true}')
    assert clear_completed('{"count": 1}')


@pytest.mark.parametrize("value", [{}, {"count": True}, {"count": -1}, {"count": 1, "chunk_limit": "false"}])
def test_malformed_clear_acknowledgment_is_rejected(value):
    with pytest.raises(ValueError):
        clear_completed(json.dumps(value))


def test_nondefault_profile_is_explicitly_unsupported(project: Path):
    config = load_resolver_config(load_config(project), "knot-6")
    assert isinstance(create_adapter(config, "default"), KnotAdapter)
    for profile in ("tightened", "relaxed"):
        with pytest.raises(ConfigError, match="only default"):
            create_adapter(config, profile)


def test_config_cannot_invent_a_knot_query_budget(project: Path):
    path = project / "configs/resolvers/knot-6.toml"
    path.write_text(path.read_text() + "\n[profiles.tightened]\nmax-recursion-queries=25\n")
    with pytest.raises(ConfigError, match="unknown keys"):
        load_resolver_config(load_config(project), "knot-6")


def test_reset_waits_for_a_completion_acknowledgment(project: Path):
    adapter = KnotAdapter(load_resolver_config(load_config(project), "knot-6"))
    outputs = iter(['{"count": 100, "chunk_limit": true}', '{"count": 3, "chunk_limit": false}'])
    result = json.loads(adapter.reset_cache(lambda _: next(outputs)))
    assert len(result) == 2
    assert result[-1]["chunk_limit"] is False


def test_render_does_not_disable_the_native_no_rd_guard(project: Path, tmp_path: Path):
    KnotAdapter(load_resolver_config(load_config(project), "knot-6")).render(tmp_path, "172.30.56.2")
    config = json.loads((tmp_path / "knot.json").read_text())
    assert "refuse-no-rd" not in config.get("options", {})
    assert "rate-limiting" not in config


@pytest.mark.parametrize(
    "case", ["cold-internal", "warm", "mixed-cache", "foreign-client", "pending", "missing"]
)
def test_signed_cache_proof_accounts_for_internal_answers_without_assigning_mixed_hits(case):
    before, after = metrics(1, 1), metrics(3, 1)
    before["kresd:kresd0"]["request"] = {"total": 1, "total4": 1, "total6": 0, "internal": 0}
    after["kresd:kresd0"]["request"] = {"total": 3, "total4": 2, "total6": 0, "internal": 1}
    if case == "warm":
        after["kresd:kresd0"] = {
            "answer": {"total": 2, "cached": 2},
            "request": {"total": 2, "total4": 2, "total6": 0, "internal": 0},
        }
    elif case == "mixed-cache":
        after["kresd:kresd0"]["answer"]["cached"] = 2
    elif case == "foreign-client":
        after["kresd:kresd0"]["request"].update(total4=3, internal=0)
    elif case == "pending":
        after["kresd:kresd0"]["request"].update(total=4, internal=2)
    elif case == "missing":
        del after["kresd:kresd0"]["request"]["internal"]
    value = json.dumps(
        {
            "before": before,
            "after": after,
            "dnssec_validating": True,
            "answer": "status: NOERROR\nflags: qr rd ra ad;\nfirewall.home.lan. 86400 IN A 127.0.0.207\n",
        }
    )
    if case == "missing":
        with pytest.raises(ValueError, match="internal"):
            probe_is_cached(value, 0)
    else:
        assert probe_is_cached(value, 0) is (case == "cold-internal")
        assert probe_is_cached(value, 1) is (case == "warm")


def test_signed_producer_cannot_fall_back_to_unsigned_proof_with_pending_internal_work(project, monkeypatch):
    adapter = KnotAdapter(load_resolver_config(load_config(project), "knot-6"))
    adapter.dnssec_anchor = "123 13 2 " + "ab" * 32
    before, after = metrics(0, 0), metrics(1, 1)
    before["kresd:kresd0"]["request"] = {"total": 0, "total4": 0, "total6": 0, "internal": 0}
    after["kresd:kresd0"]["request"] = {"total": 2, "total4": 1, "total6": 0, "internal": 1}
    calls = []

    def execute(args):
        calls.append(args)
        return json.dumps(before if len(calls) == 1 else after)

    monkeypatch.setattr("dns_mitigation_lab.resolvers.knot.time.sleep", lambda _: None)
    with pytest.raises(ValueError):
        adapter.probe_cache(
            execute, lambda _: "status: NOERROR\nfirewall.home.lan. 3600 IN A 127.0.0.207\n", "172.30.56.4"
        )


PROVENANCE = "/usr/share/knot-resolver-lab-provenance/"


SPECS = {
    "knot-6-iter": ("KR_ITER_LIMIT", "iter", "%dx", {"default": 100, "tightened": 50, "relaxed": 400}),
    "knot-6-src": (
        "KR_COUNT_NO_NSADDR_LIMIT",
        "nsaddr",
        "%eax",
        {"default": 5, "tightened": 2, "relaxed": 20},
    ),
}


def variant_execute(
    resolver: str,
    profile: str,
    sha: str | None = None,
    define: int | None = None,
    immediate: int | None = None,
    libkres: str | None = None,
):
    name, stem, register, limits = SPECS[resolver]
    config = load_resolver_config(load_config(Path(__file__).parents[2]), resolver)
    limit = limits[profile]
    pinned = config.profiles[profile]
    compare = f"cmp    $0x{immediate or limit:x},{register}\n"
    outputs = {
        "sha256sum /usr/sbin/kresd": (sha or pinned["kresd-sha256"]) + "  /usr/sbin/kresd\n",
        "sha256sum /usr/lib/libkres.so.9": (libkres or pinned["libkres-sha256"]) + "  libkres\n",
        "cat " + PROVENANCE + stem + "-compare.txt": "<fn>:    10:\tcmp    $0x2,%rax\n<fn>:    20:\t"
        + compare,
        "cat " + PROVENANCE + stem + "-limit-define.txt": f"#define {name} {define or limit}    /* x */\n",
        "cat " + PROVENANCE + "source-commit.txt": "dc7030fd6bf93e22feb52f8956477f8c55626441\n",
    }
    if stem == "iter":
        outputs["cat " + PROVENANCE + "iter-compare.txt"] = outputs.pop(
            "cat " + PROVENANCE + "iter-compare.txt"
        )

    def execute(command):
        key = " ".join(command)
        if command[:2] == ["sh", "-c"]:
            return "abc  file\n"
        return outputs[key]

    return create_adapter(config, profile), execute


@pytest.mark.parametrize("resolver", ["knot-6-iter", "knot-6-src"])
@pytest.mark.parametrize("profile", ["default", "tightened", "relaxed"])
def test_source_variant_binary_identity_and_compare_immediate_are_verified(resolver, profile, tmp_path):
    adapter, execute = variant_execute(resolver, profile)
    evidence = adapter.variant_evidence(execute, tmp_path)
    assert evidence["limit"] == SPECS[resolver][3][profile] and evidence["lab_build"] is True
    assert evidence["limit_name"] == SPECS[resolver][0]
    assert adapter.config.image == adapter.config.profiles[profile]["image"]


@pytest.mark.parametrize("resolver", ["knot-6-iter", "knot-6-src"])
@pytest.mark.parametrize(
    "kwargs", [{"sha": "0" * 64}, {"libkres": "1" * 64}, {"define": 99}, {"immediate": 0x65}]
)
def test_source_variant_rejects_wrong_binary_define_or_immediate(resolver, kwargs, tmp_path):
    adapter, execute = variant_execute(resolver, "tightened", **kwargs)
    with pytest.raises(ValueError, match="source-variant"):
        adapter.variant_evidence(execute, tmp_path)


def test_official_knot_stays_default_only_and_study_matrix_excludes_the_extension():
    from dns_mitigation_lab.config import EXTENSION_RESOLVERS, STUDY_RESOLVERS, SUPPORTED_RESOLVERS

    project = load_config(Path(__file__).parents[2])
    with pytest.raises(ConfigError):
        create_adapter(load_resolver_config(project, "knot-6"), "tightened")
    assert "knot-6-src" not in STUDY_RESOLVERS and len(STUDY_RESOLVERS) == 5
    assert EXTENSION_RESOLVERS == ("knot-6-src",)
    assert set(SUPPORTED_RESOLVERS) >= set(STUDY_RESOLVERS + EXTENSION_RESOLVERS + ("knot-6-iter",))
