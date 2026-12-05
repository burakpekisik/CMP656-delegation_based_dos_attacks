"""Native parameter provenance and complete, live PowerDNS cache evidence."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_resolver_config
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.resolvers.powerdns import (
    PowerDNSAdapter,
    cached_benign_answer,
    integer_parameter,
)


def cache_dump(record: str = "") -> str:
    count = int(bool(record))
    return (
        f"; main record cache dump follows\n;\n; record cache shard 0; size {count} bytes {count * 255}\n"
        f"{record}\n; main record cache size: {count}/1000000 shards: 1 min/max shard size: {count}/{count}\n"
        f"dumped {count} records\n"
    )


@pytest.fixture
def adapter(project: Path) -> PowerDNSAdapter:
    return PowerDNSAdapter(load_resolver_config(load_config(project), "powerdns"))


@pytest.mark.parametrize("ttl,expected", [(86399, True), (0, False), (-1, False)])
def test_remaining_ttl_proves_liveness_instead_of_original_ttl(ttl: int, expected: bool):
    assert (
        cached_benign_answer(cache_dump(f"firewall.home.lan. 86400 {ttl} IN A 127.0.0.207 ; auth=1"))
        is expected
    )


@pytest.mark.parametrize(
    "output",
    [
        "",
        "error: connection refused",
        "; main record cache dump follows\n",
        cache_dump().replace("; record cache shard 0; size 0 bytes 0\n", ""),
        cache_dump().replace("shards: 1", "shards: 2"),
        cache_dump().replace("dumped 0 records\n", ""),
    ],
)
def test_truncated_or_missing_shards_cannot_prove_cache_absence(output: str):
    with pytest.raises(ValueError, match="incomplete"):
        cached_benign_answer(output)


def test_unrecognized_record_format_cannot_be_a_cache_miss():
    with pytest.raises(ValueError, match="format"):
        cached_benign_answer(cache_dump("firewall.home.lan. 86400 IN A 127.0.0.207"))


def test_live_packet_cache_prevents_accepting_a_record_cache_miss(adapter: PowerDNSAdapter):
    assert not adapter.cache_miss(json.dumps({"records": cache_dump(), "packet_cache_entries": 1}))
    assert adapter.cache_miss(json.dumps({"records": cache_dump(), "packet_cache_entries": 0}))


@pytest.mark.parametrize("count", [None, True, -1, "0"])
def test_invalid_packet_cache_statistics_cannot_prove_reset(adapter: PowerDNSAdapter, count):
    with pytest.raises(ValueError, match="packet-cache"):
        adapter.cache_miss(json.dumps({"records": cache_dump(), "packet_cache_entries": count}))


def test_active_and_default_values_allow_native_unset_comment():
    assert (
        integer_parameter(
            "outgoing.max_qperq",
            "# outgoing.max_qperq: not explicitly set, default value(s) listed below:\n"
            "outgoing:\n  max_qperq: 50\n",
        )
        == 50
    )


@pytest.mark.parametrize("output", ["", "max_qperq: false", "max_qperq: -1", "max_qperq: 50\nmax_qperq: 25"])
def test_missing_or_ambiguous_limit_is_rejected(output: str):
    with pytest.raises(ValueError, match="unambiguous"):
        integer_parameter("outgoing.max_qperq", output)


def test_partial_control_ping_does_not_establish_readiness(adapter: PowerDNSAdapter):
    assert adapter.ready("pong \npong tcpworker\npong task\n")
    assert not adapter.ready("pong\n")
    assert not adapter.ready("pong\npong tcpworker\npong tcpworker\n")


def limits(query_budget: int = 50) -> dict[str, int]:
    return {
        "outgoing.max_qperq": query_budget,
        "outgoing.max_bytesperq": 100000,
        "recursor.max_recursion_depth": 16,
        "recursor.max_total_msec": 7000,
    }


def test_binary_default_is_observed_without_hardcoding(adapter: PowerDNSAdapter):
    evidence = adapter.inspect("5.4.9\n", limits(60), limits(60))
    assert evidence["native_limits"]["outgoing.max_qperq"] == {
        "value": 60,
        "binary_default": 60,
        "source": "binary-default",
    }


@pytest.mark.parametrize("profile,value", [("default", 50), ("tightened", 25), ("relaxed", 200)])
def test_factory_render_and_runtime_agree_on_native_profile(project: Path, tmp_path: Path, profile, value):
    config = load_resolver_config(load_config(project), "powerdns")
    adapter = create_adapter(config, profile)
    assert isinstance(adapter, PowerDNSAdapter)
    adapter.render(tmp_path, "172.30.56.2")
    rendered = json.loads((tmp_path / "powerdns/recursor.yml").read_text())
    assert rendered["outgoing"].get("max_qperq", 50) == value
    if profile == "default":
        assert "max_qperq" not in rendered["outgoing"]
    assert adapter.inspect("5.4.9", limits(value), limits())["profile"] == profile
    with pytest.raises(ValueError, match="selected profile"):
        adapter.inspect("5.4.9", limits(999), limits())


def test_different_binary_or_missing_limits_cannot_masquerade_as_verified(adapter: PowerDNSAdapter):
    with pytest.raises(ValueError, match="pinned version"):
        adapter.inspect("5.4.8", limits(), limits())
    with pytest.raises(ValueError, match="incomplete"):
        adapter.inspect("5.4.9", {}, limits())


def test_bind_knob_cannot_be_substituted_for_a_powerdns_setting(project: Path):
    path = project / "configs/resolvers/powerdns.toml"
    path.write_text(path.read_text().replace("outgoing.max_qperq", "max-recursion-queries"))
    with pytest.raises(ConfigError, match="outgoing.max_qperq"):
        load_resolver_config(load_config(project), "powerdns")
