"""Native cache-size evidence (ADR 0044): knobs render only when requested and every mismatch is rejected."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_resolver_config
from dns_mitigation_lab.resolvers.bind import BindAdapter
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.resolvers.hickory import HickoryAdapter
from dns_mitigation_lab.resolvers.knot import KnotAdapter
from dns_mitigation_lab.resolvers.powerdns import PowerDNSAdapter
from dns_mitigation_lab.resolvers.unbound import UnboundAdapter

ROOT = Path(__file__).parents[2]


def resolver(name):
    return load_resolver_config(load_config(ROOT), name)


# The real `named -C` text holds two max-cache-size lines: the options value and the _bind chaos view's 2M.
DEFAULTS = 'options {\n\tmax-cache-size 90%;\n};\nview "_bind" chaos {\n\tmax-cache-size 2M;\n};\n'


def test_bind_binary_default_is_the_first_options_value_not_the_chaos_view():
    adapter = BindAdapter(resolver("bind-9.20"), cache={})
    evidence = adapter.cache_evidence("options {\n};\n", DEFAULTS)
    knob = evidence["knobs"]["max-cache-size"]
    assert (
        knob["binary_default"] == "90%" and knob["source"] == "binary-default" and knob["requested"] is None
    )
    assert evidence["native_floor_bytes"] == 2097152


def test_bind_requested_value_must_be_canonical_and_default_cell_must_be_unset():
    sized = BindAdapter(resolver("bind-9.20"), cache={"max-cache-size": 4194304})
    assert (
        sized.cache_evidence("options {\n\tmax-cache-size 4M;\n};\n", DEFAULTS)["knobs"]["max-cache-size"][
            "canonical"
        ]
        == "4M"
    )
    with pytest.raises(ValueError, match="differs"):
        sized.cache_evidence("options {\n\tmax-cache-size 8M;\n};\n", DEFAULTS)
    with pytest.raises(ValueError, match="native default"):
        BindAdapter(resolver("bind-9.20"), cache={}).cache_evidence("max-cache-size 4M;\n", DEFAULTS)


def test_bind_knob_renders_only_when_requested(tmp_path):
    for cache, present in ((None, False), ({}, False), ({"max-cache-size": 4194304}, True)):
        directory = tmp_path / str(present) / str(cache)
        directory.mkdir(parents=True)
        BindAdapter(resolver("bind-9.20"), cache=cache).render(directory, "172.30.56.2")
        assert ("max-cache-size 4194304;" in (directory / "named.conf").read_text()) is present


def test_knot_size_renders_as_bytes_only_when_requested_and_live_value_is_checked(tmp_path):
    schema = {"cache": {"properties": {"size-max": {"default": "100M"}}}}
    for cache, present in ((None, False), ({}, False), ({"cache.size-max": 65536}, True)):
        adapter = KnotAdapter(resolver("knot-6"), cache=cache)
        directory = tmp_path / str(cache)
        directory.mkdir()
        adapter.render(directory, "172.30.56.2")
        assert ("65536B" in "".join(p.read_text() for p in directory.rglob("*") if p.is_file())) is present
    sized = KnotAdapter(resolver("knot-6"), cache={"cache.size-max": 65536})
    ok = sized.cache_evidence(lambda command: "12345\n", {"cache": {"size-max": "65536B"}}, schema)
    assert ok["knobs"]["cache.size-max"]["live"] == "65536B" and ok["lmdb_data_file_bytes"] == 12345
    with pytest.raises(ValueError, match="differs"):
        sized.cache_evidence(lambda command: "1", {"cache": {"size-max": "100M"}}, schema)
    with pytest.raises(ValueError, match="native default"):
        KnotAdapter(resolver("knot-6"), cache={}).cache_evidence(
            lambda c: "1", {"cache": {"size-max": "4K"}}, schema
        )


def powerdns_execute(current, default=None):
    default = default or {"recordcache.max_entries": 1000000, "packetcache.max_entries": 500000}

    def execute(command):
        table = default if "get-default-parameter" in command else current
        return f"{command[-1]}={table[command[-1]]}\n"

    return execute


def test_powerdns_running_values_must_match_request_and_default_cell_must_run_defaults():
    sized = PowerDNSAdapter(
        resolver("powerdns"), cache={"recordcache.max_entries": 4096, "packetcache.max_entries": 2048}
    )
    running = {"recordcache.max_entries": 4096, "packetcache.max_entries": 2048}
    assert (
        sized.cache_evidence(powerdns_execute(running))["knobs"]["recordcache.max_entries"]["running"] == 4096
    )
    with pytest.raises(ValueError, match="differs"):
        sized.cache_evidence(powerdns_execute({**running, "packetcache.max_entries": 500000}))
    default = PowerDNSAdapter(resolver("powerdns"), cache={})
    assert default.cache_evidence(
        powerdns_execute({"recordcache.max_entries": 1000000, "packetcache.max_entries": 500000})
    )
    with pytest.raises(ValueError, match="native default"):
        default.cache_evidence(powerdns_execute(running))


def test_powerdns_knobs_render_only_when_requested(tmp_path):
    for index, (cache, present) in enumerate(
        (
            (None, False),
            ({}, False),
            ({"recordcache.max_entries": 4096, "packetcache.max_entries": 2048}, True),
        )
    ):
        directory = tmp_path / str(index)
        directory.mkdir(parents=True)
        PowerDNSAdapter(resolver("powerdns"), cache=cache).render(directory, "172.30.56.2")
        text = (directory / "powerdns/recursor.yml").read_text()
        assert ('"max_entries": 4096' in text) is present


def unbound_execute(configured, running, default=4194304):
    def execute(command):
        if command[0] == "unbound-checkconf":
            return f"{default if 'defaults' in command[-1] else configured}\n"
        return f"{running}\n"

    return execute


def test_unbound_default_cell_and_mismatches():
    sized = UnboundAdapter(resolver("unbound"), cache={"msg-cache-size": 65536, "rrset-cache-size": 65536})
    assert sized.cache_evidence(unbound_execute(65536, 65536))["knobs"]["msg-cache-size"]["running"] == 65536
    with pytest.raises(ValueError, match="differs"):
        sized.cache_evidence(unbound_execute(65536, 4194304))
    default = UnboundAdapter(resolver("unbound"), cache={})
    assert default.cache_evidence(unbound_execute(4194304, 4194304))
    with pytest.raises(ValueError, match="native default"):
        default.cache_evidence(unbound_execute(65536, 65536))


def hickory_snapshot(tmp_path, cache):
    adapter = HickoryAdapter(resolver("hickory"), cache=cache)
    (tmp_path / "config").mkdir()
    adapter.render(tmp_path / "config", "172.30.56.2")

    def execute(command):
        if command[0] == "hickory-dns" and "--version" in command or command == adapter.version_command:
            return f"Hickory DNS named server {adapter.config.version}\n"
        if command[0] == "hickory-dns":
            return "configuration files are validated\n"
        if command[0] == "sha256sum":
            return "a" * 64 + "  /usr/bin/hickory-dns\n"
        return (
            "pid=7\nthreads=4\ncmdline=hickory-dns -q --workers 1 -c /lab/hickory.toml \nudp53=1\ntcp53=1\n"
        )

    return adapter, execute


def test_hickory_key_is_rendered_inside_the_zones_stores_table_only_when_requested(tmp_path):
    adapter, execute = hickory_snapshot(tmp_path, {"response_cache_size": 1234})
    text = (tmp_path / "config/hickory.toml").read_text()
    # Same table the ADR 0044 --validate check used: the key follows allow_server inside [zones.stores].
    assert text.index("[zones.stores]") < text.index("response_cache_size = 1234")
    assert text.index("allow_server") < text.index("response_cache_size = 1234")
    knobs = adapter.snapshot(execute, tmp_path)["cache_setting"]["knobs"]
    assert knobs["response_cache_size"]["rendered"] == 1234 and knobs["ns_cache_size"]["requested"] is None
    assert "not a running-state dump" in adapter.snapshot(execute, tmp_path)["cache_setting"]["evidence"]


def test_hickory_default_cell_has_no_key_and_mismatch_is_rejected(tmp_path):
    default = tmp_path / "d"
    default.mkdir()
    adapter, execute = hickory_snapshot(default, {})
    assert "response_cache_size" not in (default / "config/hickory.toml").read_text()
    assert (
        adapter.snapshot(execute, default)["cache_setting"]["knobs"]["response_cache_size"]["rendered"]
        is None
    )
    sized = tmp_path / "s"
    sized.mkdir()
    adapter, execute = hickory_snapshot(sized, {"response_cache_size": 1234})
    path = sized / "config/hickory.toml"
    path.write_text(path.read_text().replace("= 1234", "= 99"))
    with pytest.raises(ValueError, match="differs"):
        adapter.snapshot(execute, sized)
    stray = tmp_path / "x"
    stray.mkdir()
    adapter, execute = hickory_snapshot(stray, {})
    path = stray / "config/hickory.toml"
    path.write_text(path.read_text() + "response_cache_size = 5\n")
    with pytest.raises(ValueError, match="differs"):
        adapter.snapshot(execute, stray)


def test_factory_and_checked_cache_reject_unknown_knobs_and_historical_bind():
    with pytest.raises(ConfigError):
        create_adapter(resolver("unbound"), "default", {"bogus": 1})
    with pytest.raises(ConfigError):
        create_adapter(resolver("unbound"), "default", {"msg-cache-size": 0})
    assert json.dumps(create_adapter(resolver("unbound"), "default", {}).cache) == "{}"
