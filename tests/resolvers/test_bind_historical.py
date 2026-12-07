"""Historical BIND 9.16 controls: explicit binaries, default-only and honest absent limits."""

import pytest

from dns_mitigation_lab.config import (
    HISTORICAL_RESOLVERS,
    STUDY_RESOLVERS,
    ConfigError,
    load_config,
    load_resolver_config,
)
from dns_mitigation_lab.resolvers.bind import DEFAULTS_DUMP, HISTORICAL_BINARIES, HistoricalBindAdapter
from dns_mitigation_lab.resolvers.factory import create_adapter

VERSIONS = ("9.16.2", "9.16.6", "9.16.33")


@pytest.fixture(params=VERSIONS)
def adapter(project, request):
    config = load_resolver_config(load_config(project), "bind-" + request.param)
    return create_adapter(config, "default")


def test_historical_ids_are_selectable_but_outside_the_frozen_study(project):
    assert HISTORICAL_RESOLVERS == tuple("bind-" + v for v in VERSIONS)
    assert not set(HISTORICAL_RESOLVERS) & set(STUDY_RESOLVERS)
    for resolver_id in HISTORICAL_RESOLVERS:
        config = load_resolver_config(load_config(project), resolver_id)
        assert set(config.profiles) == {"default"} and config.image.startswith("shanist/dnssim@sha256:")


def test_adapter_uses_explicit_version_matched_binaries(adapter):
    assert isinstance(adapter, HistoricalBindAdapter)
    named, rndc, checkconf = HISTORICAL_BINARIES[adapter.config.version]
    assert adapter.version_command == (named, "-V") and adapter.startup_command[0] == named
    assert adapter.canonical_command[0] == checkconf
    assert adapter.control_command("flush")[0] == rndc


@pytest.mark.parametrize("profile", ["tightened", "relaxed", "other"])
def test_only_the_default_profile_exists(project, profile):
    config = load_resolver_config(load_config(project), "bind-9.16.6")
    with pytest.raises(ConfigError):
        create_adapter(config, profile)


def test_absent_limits_are_recorded_not_invented(adapter):
    version = f"BIND {adapter.config.version} (Stable Release) <id:unset_id>\n"
    evidence = adapter.inspect(version, "options {};", "recursive-clients 1000;\n")
    expected = "absent-in-binary" if DEFAULTS_DUMP[adapter.config.version] else "default-not-observable"
    assert evidence["native_limits"]["max-recursion-queries"]["source"] == expected
    assert evidence["native_limits"]["recursive-clients"]["value"] == 1000
    assert evidence["historical_control"] is True


def test_wrong_running_version_is_rejected(adapter):
    with pytest.raises(ValueError, match="pinned version"):
        adapter.inspect("BIND 9.18.1 (Stable Release)", "options {};", "recursive-clients 1000;\n")


def test_binaries_without_a_defaults_dump_skip_named_c_and_say_so(project, tmp_path):
    adapter = create_adapter(load_resolver_config(load_config(project), "bind-9.16.2"), "default")
    commands = []

    def execute(command):
        commands.append(command[0])
        return "BIND 9.16.2 (Stable Release)\n" if command[1] == "-V" else "options {};\n"

    evidence = adapter.snapshot(execute, tmp_path)
    assert (tmp_path / "resolver-defaults.conf").read_text().startswith("named -C is not supported")
    assert evidence["native_limits"]["recursive-clients"]["source"] == "default-not-observable"
