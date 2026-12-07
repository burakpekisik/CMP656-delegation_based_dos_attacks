"""Hickory restart-based cache proof, source-variant identity and honest missing capabilities."""

import json
from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_resolver_config
from dns_mitigation_lab.resolvers import hickory
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.resolvers.hickory import (
    HickoryAdapter,
    classify_probe,
    parse_status,
    udp_counters,
)

ROOT = Path(__file__).parents[2]
ANSWER = "status: NOERROR\nflags: qr rd ra;\nfirewall.home.lan. {ttl} IN A 127.0.0.207\n"
SNMP = "Udp: InDatagrams NoPorts InErrors OutDatagrams\nUdp: {i} 0 0 {o}\n"
STATUS = "pid={pid}\nthreads=4\ncmdline=hickory-dns -q --workers 1 -c /lab/hickory.toml \nudp53=1\ntcp53=1\n"


def adapter(resolver="hickory", profile="default"):
    return create_adapter(load_resolver_config(load_config(ROOT), resolver), profile)


def probe(pid, before, after, ttl):
    return json.dumps(
        {
            "status": parse_status(STATUS.format(pid=pid)),
            "before": {"in": before[0], "out": before[1]},
            "after": {"in": after[0], "out": after[1]},
            "answer": ANSWER.format(ttl=ttl),
        }
    )


def test_status_and_udp_counters_are_strict():
    assert parse_status(STATUS.format(pid=7))["threads"] == 4
    assert HickoryAdapter.ready(STATUS.format(pid=7))
    assert not HickoryAdapter.ready(STATUS.format(pid=7).replace("tcp53=1", "tcp53=0"))
    assert not HickoryAdapter.ready("garbage")
    assert udp_counters(SNMP.format(i=5, o=6)) == {"in": 5, "out": 6}
    with pytest.raises(ValueError):
        udp_counters("Udp: InDatagrams\n")


def test_cache_hit_requires_no_upstream_datagrams_and_a_decremented_ttl():
    a = adapter()
    assert a.cache_hit(probe(10, (5, 5), (6, 6), 86390))
    assert not a.cache_hit(probe(10, (5, 5), (6, 6), 86400))  # not decremented
    assert not a.cache_hit(probe(10, (5, 5), (8, 8), 86390))  # upstream traffic


def test_cache_miss_needs_fresh_pid_full_ttl_and_upstream_replies():
    a = adapter()
    assert a.cache_hit(probe(10, (5, 5), (6, 6), 86390))
    miss = probe(11, (0, 0), (4, 4), 86400)
    assert not a.cache_miss(miss)  # no recorded reset yet
    a._reset_pid = 11
    assert a.cache_miss(miss)
    assert not a.cache_miss(probe(11, (0, 0), (2, 2), 86400))  # too little upstream
    assert not a.cache_miss(probe(10, (0, 0), (4, 4), 86400))  # same PID as the warm one
    assert not a.cache_miss(probe(11, (0, 0), (4, 4), 86300))  # TTL shows a cached answer


def test_classification_rejects_incomplete_or_backwards_probes():
    with pytest.raises(ValueError):
        classify_probe(json.dumps({"status": {}}))
    with pytest.raises(ValueError):
        classify_probe(probe(1, (5, 5), (4, 6), 86400))


def test_reset_requires_a_fresh_pid_and_records_the_supervisor_log():
    a = adapter()
    a._sleep = lambda _: None
    states = iter(
        [STATUS.format(pid=10), "", STATUS.format(pid=10), STATUS.format(pid=12), STATUS.format(pid=12)]
    )

    def execute(command):
        if command == a.control_command("status"):
            text = next(states)
            if not text:
                raise RuntimeError("mid-restart")
            return text
        if command == a.control_command("starts"):
            return "start pid=10 epoch=1\nexit pid=10 status=143 epoch=2\nstart pid=12 epoch=2"
        return ""

    result = json.loads(a.reset_cache(execute))
    assert result["old"]["pid"] == 10 and result["new"]["pid"] == 12 and len(result["supervisor_log"]) == 3
    assert a._reset_pid == 12


def test_reset_fails_when_the_pid_never_changes():
    a = adapter()
    a._sleep = lambda _: None
    with pytest.raises(ValueError, match="fresh PID"):
        a.reset_cache(lambda command: STATUS.format(pid=10))


def test_render_allows_only_lab_addresses_and_keeps_native_deny_defaults(tmp_path):
    a = adapter()
    a.render(tmp_path, "10.77.0.2")
    toml = (tmp_path / "hickory.toml").read_text()
    assert 'allow_server = ["10.77.0.2/32", "10.77.0.3/32", "10.77.0.6/32"]' in toml
    assert "deny_server" not in toml and "dnssec_policy" not in toml
    assert "hickory-dns -q --workers 1 -c /lab/hickory.toml" in (tmp_path / "hickory-run.sh").read_text()
    assert "a.root-servers.net. 3600 IN A 10.77.0.2" in (tmp_path / "root.hints").read_text()


def test_official_image_is_default_only_and_outside_existing_arms():
    from dns_mitigation_lab.config import EXTENSION_RESOLVERS, HICKORY_RESOLVERS, STUDY_RESOLVERS

    project = load_config(ROOT)
    with pytest.raises(ConfigError):
        create_adapter(load_resolver_config(project, "hickory"), "tightened")
    assert HICKORY_RESOLVERS == ("hickory", "hickory-src")
    assert not set(HICKORY_RESOLVERS) & (set(STUDY_RESOLVERS) | set(EXTENSION_RESOLVERS))


PROVENANCE = hickory.PROVENANCE


def variant(profile, sha=None, define=None, queries="u8 = 200", commit=None):
    a = adapter("hickory-src", profile)
    pinned = a.config.profiles[profile]
    limit = hickory.VARIANT_LIMITS[profile]
    binary = sha or pinned["hickory-sha256"]
    outputs = {
        "cat " + PROVENANCE + "limit-defines.txt": f"const MAX_GLUELESS_FOLLOW: usize = {define or limit};\n"
        f"const MAX_QUERIES_PER_REQUEST: {queries};\n",
        "cat " + PROVENANCE + "source-commit.txt": (commit or hickory.SOURCE_COMMIT) + "\n",
        "cat " + PROVENANCE + "features.txt": "recursor,dnssec-ring,https-ring\n",
        "cat " + PROVENANCE + "binary-sha256.txt": pinned["hickory-sha256"] + "  /out/usr/bin/hickory-dns\n",
    }

    def execute(command):
        if command[:2] == ["sh", "-c"]:
            return "abc  file\n"
        return outputs[" ".join(command)]

    return a, execute, binary


@pytest.mark.parametrize("profile", ["default", "tightened", "relaxed"])
def test_source_variant_identity_is_verified(profile, tmp_path):
    a, execute, binary = variant(profile)
    evidence = a.variant_evidence(execute, tmp_path, binary)
    assert evidence["limit"] == hickory.VARIANT_LIMITS[profile] and evidence["lab_build"] is True
    assert a.config.image == a.config.profiles[profile]["image"]


@pytest.mark.parametrize(
    "kwargs", [{"sha": "0" * 64}, {"define": 99}, {"queries": "u16 = 200"}, {"commit": "0" * 40}]
)
def test_source_variant_rejects_wrong_binary_define_or_commit(kwargs, tmp_path):
    a, execute, binary = variant("tightened", **kwargs)
    with pytest.raises(ValueError, match="source-variant"):
        a.variant_evidence(execute, tmp_path, binary)


def test_activity_reports_unavailable_gauges_and_a_labeled_task_state_rule():
    from dns_mitigation_lab.resolvers.activity import hickory_activity, native_idle

    idle = hickory_activity("pid=9\nstate=S\nstate=S\nstate=I\n")
    assert idle["observed_all_gauges_zero"] is None and idle["native_gauges"] == "unavailable"
    assert idle["gauges"] == {} and idle["resolver_specific_idle"] is True and idle["worker_pid"] == 9
    assert hickory_activity("pid=9\nstate=S\nstate=R\n")["resolver_specific_idle"] is False
    assert native_idle({"family": "hickory", **idle}) is True
    assert native_idle({"family": "unbound", "observed_all_gauges_zero": False}) is False
    for bad in ("", "pid=9\n", "state=S\n", "pid=1\npid=2\nstate=S\n"):
        with pytest.raises(ValueError):
            hickory_activity(bad)


def _signed_root(tmp_path):
    import dns.dnssec
    import dns.name
    import dns.rdata

    key = dns.rdata.from_text(
        "IN",
        "DNSKEY",
        "257 3 13 "
        + "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
    )
    ds = dns.dnssec.make_ds(dns.name.root, key, "SHA256").to_text()
    (tmp_path / "root.zone").write_text(
        "$ORIGIN .\n$TTL 86400\n@ IN SOA a. b. 1 3600 600 86400 300\n@ IN NS a.root-servers.net.\n"
        "a.root-servers.net. IN A 10.77.0.2\n@ IN DNSKEY 257 3 13 " + key.to_text().split(" ", 3)[3] + "\n"
    )
    return ds


def test_signed_render_derives_the_owned_ksk_dnskey_and_checks_the_ds(tmp_path):
    ds = _signed_root(tmp_path)
    a = adapter()
    a.render(tmp_path, "10.77.0.2", dnssec_anchor=ds)
    assert (
        'dnssec_policy.ValidateWithStaticKey.path = "/lab/root.key"'
        in (tmp_path / "hickory.toml").read_text()
    )
    line = (tmp_path / "root.key").read_text()
    assert line.startswith(". IN DNSKEY 257 3 13 ") and line.count("\n") == 1
    from dns_mitigation_lab.resolvers.dnssec import hickory_configuration

    toml = (tmp_path / "hickory.toml").read_text()
    assert hickory_configuration([toml, line], ds)["anchor_ds"] == ds
    with pytest.raises(ValueError):
        hickory_configuration([toml.replace("ValidateWithStaticKey", "Other"), line], ds)
    with pytest.raises(ValueError):
        hickory_configuration([toml, line.replace("257 3 13 m", "257 3 13 n")], ds)
    with pytest.raises(ValueError):
        hickory_configuration([toml, line], None)


def test_signed_render_rejects_a_ds_that_does_not_match_the_root_zone(tmp_path):
    ds = _signed_root(tmp_path)
    other = ds.replace(ds.split()[0], str(int(ds.split()[0]) ^ 1), 1)
    with pytest.raises(ValueError, match="matching the owned DS"):
        adapter().render(tmp_path, "10.77.0.2", dnssec_anchor=other)


def test_hickory_task_state_idleness_never_replaces_the_kernel_queue_requirement():
    from dns_mitigation_lab.experiments.quiescence import LabError, poll_idle

    clock = [0]

    def busy_queues(index, deadline):
        clock[0] += 1_000_000_000
        # Hickory-style: native_idle True from task states, but kernel queues are never idle.
        return {
            "index": index,
            "start_monotonic_ns": clock[0],
            "end_monotonic_ns": clock[0] + 1,
            "native_idle": True,
            "queues_idle": False,
            "native_wall_ns": clock[0],
        }

    policy = {
        "budget_seconds": 0.2,
        "minimum_samples": 3,
        "minimum_span_seconds": 0,
        "poll_gap_seconds": 0.01,
        "capture_guard_seconds": 0.0,
    }
    with pytest.raises(LabError):
        poll_idle(busy_queues, policy=policy)
