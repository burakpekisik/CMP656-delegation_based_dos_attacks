"""Native defaults, pinned identity and cache-reset evidence must remain distinguishable."""

import re
from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_resolver_config
from dns_mitigation_lab.resolvers.bind import BindAdapter, cache_miss


@pytest.fixture
def adapter(project: Path) -> BindAdapter:
    return BindAdapter(load_resolver_config(load_config(project), "bind-9.20"))


def test_default_value_comes_from_binary_not_a_hardcoded_number(adapter: BindAdapter):
    defaults = "max-recursion-queries 70;\nmax-query-count 200;\nrecursive-clients 1000;\n"
    evidence = adapter.inspect(f"BIND {adapter.config.version} (Stable Release)", "options {};", defaults)
    assert evidence["native_limits"]["max-recursion-queries"] == {
        "value": 70,
        "binary_default": 70,
        "source": "binary-default",
    }


def test_override_is_distinguished_from_default(adapter: BindAdapter):
    adapter = BindAdapter(adapter.config, "tightened")
    evidence = adapter.inspect(
        f"BIND {adapter.config.version} (Stable Release)",
        "max-recursion-queries 25;\n",
        "max-recursion-queries 50;\nmax-query-count 200;\nrecursive-clients 1000;\n",
    )
    limit = evidence["native_limits"]["max-recursion-queries"]
    assert (limit["value"], limit["binary_default"], limit["source"]) == (25, 50, "explicit")


@pytest.mark.parametrize("version", ["BIND 9.20.3 (Stable Release)", "BIND 9.18.50", "unknown"])
def test_running_version_must_match_entire_patch_release(adapter: BindAdapter, version: str):
    with pytest.raises(ValueError, match="pinned version"):
        adapter.inspect(version, "", "")


def test_profiles_must_bracket_the_observed_default(adapter: BindAdapter):
    with pytest.raises(ValueError, match="bracket"):
        adapter.inspect(
            f"BIND {adapter.config.version}",
            "",
            "max-recursion-queries 10;\nmax-query-count 200;\nrecursive-clients 1000;\n",
        )


def test_missing_default_is_not_invented(adapter: BindAdapter):
    with pytest.raises(ValueError, match="unambiguous"):
        adapter.inspect(f"BIND {adapter.config.version}", "", "max-query-count 200;\n")


def test_canonical_config_must_match_selected_override(adapter: BindAdapter):
    adapter = BindAdapter(adapter.config, "tightened")
    with pytest.raises(ValueError, match="selected profile"):
        adapter.inspect(
            f"BIND {adapter.config.version}",
            "max-recursion-queries 40;\n",
            "max-recursion-queries 50;\nmax-query-count 200;\nrecursive-clients 1000;\n",
        )


@pytest.mark.parametrize(
    "status,flags,count,expected",
    [
        ("NOERROR", "qr ra", 0, True),
        ("REFUSED", "qr ra", 0, False),
        ("SERVFAIL", "qr ra", 0, False),
        ("NOERROR", "qr rd ra", 0, False),
        ("NOERROR", "qr ra", 1, False),
    ],
)
def test_cache_miss_requires_a_successful_cache_only_query(status, flags, count, expected):
    assert cache_miss(f"status: {status}\nflags: {flags}; QUERY: 1, ANSWER: {count}\n") is expected


def test_default_profile_cannot_override_native_limits(project: Path):
    path = project / "configs/resolvers/bind-9.20.toml"
    path.write_text(
        path.read_text().replace("[profiles.default]", "[profiles.default]\nmax-recursion-queries=50")
    )
    with pytest.raises(ConfigError, match="profiles.default: unknown"):
        load_resolver_config(load_config(project), "bind-9.20")


def test_mutable_resolver_image_is_rejected(project: Path):
    path = project / "configs/resolvers/bind-9.20.toml"
    path.write_text(
        re.sub(r'image = ".*"', 'image = "internetsystemsconsortium/bind9:9.20"', path.read_text())
    )
    with pytest.raises(ConfigError, match="digest-pinned"):
        load_resolver_config(load_config(project), "bind-9.20")


def test_resolver_id_cannot_escape_the_config_directory(project: Path):
    with pytest.raises(ConfigError, match="supported IDs"):
        load_resolver_config(load_config(project), "../../upstream")


def test_unknown_profile_does_not_fall_back_to_default(adapter: BindAdapter):
    with pytest.raises(ConfigError, match="Unknown BIND profile"):
        BindAdapter(adapter.config, "typo")


def test_default_render_leaves_query_limit_unset(adapter: BindAdapter, tmp_path: Path):
    adapter.render(tmp_path, "172.30.56.2")
    assert "max-recursion-queries" not in (tmp_path / "named.conf").read_text()
    assert (tmp_path / "control.key").stat().st_mode & 0o777 == 0o640
