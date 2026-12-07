"""Native cache evidence and Unbound-specific profiles must not inherit BIND assumptions."""

from dataclasses import replace
from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_resolver_config
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.resolvers.unbound import UnboundAdapter, cached_benign_answer


def cache_dump(record: str = "") -> str:
    return f"START_RRSET_CACHE\n{record}\nEND_RRSET_CACHE\nSTART_MSG_CACHE\nEND_MSG_CACHE\nEOF\n"


@pytest.fixture
def adapter(project: Path) -> UnboundAdapter:
    return UnboundAdapter(load_resolver_config(load_config(project), "unbound"))


@pytest.mark.parametrize("ttl,expected", [(86400, True), (0, False), (-1, False)])
def test_expired_rrset_is_not_a_live_cached_answer(ttl: int, expected: bool):
    output = cache_dump(f"firewall.home.lan. {ttl} IN A 127.0.0.207")
    assert cached_benign_answer(output) is expected


def test_complete_empty_dump_proves_no_cached_answer():
    assert not cached_benign_answer(cache_dump())


@pytest.mark.parametrize("output", ["", "error: connection refused", "START_RRSET_CACHE\nEOF\n"])
def test_failed_or_incomplete_dump_cannot_prove_cache_miss(output: str):
    with pytest.raises(ValueError, match="incomplete"):
        cached_benign_answer(output)


def test_message_cache_reference_is_not_a_positive_rrset():
    output = cache_dump().replace(
        "START_MSG_CACHE", "START_MSG_CACHE\nfirewall.home.lan. 86400 IN A 127.0.0.207"
    )
    assert not cached_benign_answer(output)


def test_unbound_and_bind_ids_select_different_adapters(project: Path):
    project_config = load_config(project)
    assert isinstance(
        create_adapter(load_resolver_config(project_config, "unbound"), "default"), UnboundAdapter
    )
    with pytest.raises(ConfigError, match="Unsupported"):
        create_adapter(replace(load_resolver_config(project_config, "unbound"), family="unknown"), "default")


def test_default_is_observed_without_being_hardcoded(adapter: UnboundAdapter):
    defaults = {
        "max-sent-count": 64,
        "max-query-restarts": 11,
        "max-global-quota": 200,
        "num-queries-per-thread": 2048,
    }
    evidence = adapter.inspect("Version 1.26.2\n", defaults, defaults, defaults)
    assert evidence["native_limits"]["max-sent-count"] == {
        "value": 64,
        "binary_default": 64,
        "source": "binary-default",
    }


def test_running_configuration_must_match_file(adapter: UnboundAdapter):
    defaults = {
        "max-sent-count": 32,
        "max-query-restarts": 11,
        "max-global-quota": 200,
        "num-queries-per-thread": 2048,
    }
    with pytest.raises(ValueError, match="do not agree"):
        adapter.inspect("Version 1.26.2\n", defaults, defaults, defaults | {"max-sent-count": 16})


def test_mismatched_patch_version_is_rejected(adapter: UnboundAdapter):
    with pytest.raises(ValueError, match="pinned version"):
        adapter.inspect("Version 1.26.1\n", {}, {}, {})


def test_bind_knob_is_not_silently_translated(project: Path):
    path = project / "configs/resolvers/unbound.toml"
    path.write_text(path.read_text().replace("max-sent-count", "max-recursion-queries"))
    with pytest.raises(ConfigError, match="max-sent-count"):
        load_resolver_config(load_config(project), "unbound")


def test_default_render_keeps_native_knob_unset(adapter: UnboundAdapter, tmp_path: Path):
    adapter.render(tmp_path, "172.30.56.2")
    assert "max-sent-count" not in (tmp_path / "unbound.conf").read_text()


def test_reset_uses_native_response_negative_and_infrastructure_cache_commands(adapter: UnboundAdapter):
    calls = []

    def execute(command):
        calls.append(command)
        return "ok\n"

    adapter.reset_cache(execute)
    assert [call[3:] for call in calls] == [["flush_zone", "."], ["flush_negative"], ["flush_infra", "all"]]


def test_cache_knobs_render_only_when_requested(project: Path, tmp_path: Path):
    config = load_resolver_config(load_config(project), "unbound")
    default, sized = tmp_path / "d", tmp_path / "s"
    default.mkdir()
    sized.mkdir()
    UnboundAdapter(config).render(default, "172.30.56.2")
    UnboundAdapter(config, cache={"msg-cache-size": 65536, "rrset-cache-size": 65536}).render(
        sized, "172.30.56.2"
    )
    assert "cache-size" not in (default / "unbound.conf").read_text()
    text = (sized / "unbound.conf").read_text()
    assert "msg-cache-size: 65536" in text and "rrset-cache-size: 65536" in text


def test_cache_setting_rejects_unknown_knob(project: Path):
    config = load_resolver_config(load_config(project), "unbound")
    with pytest.raises(ValueError):
        UnboundAdapter(config, cache={"bogus": 1})
