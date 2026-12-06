"""Signed lab controls require real content/flags, independent packets and explicit native TTLs."""

import hashlib
import json
import struct
import subprocess

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import dns.zone
import pytest

from dns_mitigation_lab.common.dnssec import lab_ds
from dns_mitigation_lab.config import load_config, load_resolver_config
from dns_mitigation_lab.lab.smoke import LabError
from dns_mitigation_lab.measurements import dnssec as module
from dns_mitigation_lab.measurements.dnssec import covers, probe_names, verify_probes
from dns_mitigation_lab.measurements.network import IPv4Packet
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.workloads import dnssec as signing_module
from dns_mitigation_lab.workloads.dnssec import preserve_original_records, sign_zones

ANCHOR = "12345 13 2 " + "ab" * 32
ADDR = {"client": "172.30.56.5", "resolver": "172.30.56.4", "root": "172.30.56.2", "authority": "172.30.56.3"}


@pytest.mark.parametrize("resolver", ["bind-9.18", "bind-9.20", "unbound", "knot-6", "powerdns"])
def test_signed_render_uses_only_explicit_owned_anchor_and_retains_native_query_defaults(
    project, tmp_path, resolver
):
    adapter = create_adapter(load_resolver_config(load_config(project), resolver), "default")
    adapter.render(tmp_path, ADDR["root"], dnssec_anchor=ANCHOR)
    assert (tmp_path / "root.ta").read_text() == ". 86400 IN DS " + ANCHOR + "\n"
    if resolver.startswith("bind"):
        config = (tmp_path / "named.conf").read_text()
        assert "dnssec-validation yes;" in config and "static-ds 12345 13 2" in config
        assert "max-recursion-queries" not in config
    elif resolver == "unbound":
        config = (tmp_path / "unbound.conf").read_text()
        assert (
            'module-config: "validator iterator"' in config and 'trust-anchor-file: "/lab/root.ta"' in config
        )
        assert "max-sent-count" not in config and "auto-trust-anchor-file" not in config
    elif resolver == "knot-6":
        config = json.loads((tmp_path / "knot.json").read_text())
        assert config["dnssec"]["enable"]
        assert config["dnssec"]["trust-anchors-files"] == [{"file": "/lab/root.ta", "read-only": True}]
        assert "trust_anchors.remove('.')" in config["lua"]["script"]
    else:
        config = json.loads((tmp_path / "powerdns/recursor.yml").read_text())
        assert config["dnssec"] == {
            "validation": "validate",
            "trustanchors": [{"name": ".", "dsrecords": [ANCHOR]}],
        }
        assert "max_qperq" not in config["outgoing"]


@pytest.mark.parametrize("text", ["", "12345 8 2 " + "ab" * 32, "12345 13 1 " + "ab" * 20, "not-a-DS"])
def test_owned_anchor_rejects_missing_wrong_algorithm_or_malformed_data(text):
    with pytest.raises(ValueError):
        lab_ds(text)


def test_signing_guard_preserves_native_authority_ttl_not_another_parsers_default():
    source = (
        "$ORIGIN .\n@ 3600 IN SOA ns. hostmaster. 1 10 10 10 10\n"
        "@ 3600 IN NS ns.\nns. 3600 IN A 172.30.56.2\n"
    )
    native = dns.zone.from_text(source, origin=".", relativize=False)
    changed = dns.zone.from_text(source.replace("3600", "86400"), origin=".", relativize=False)
    preserve_original_records(native, native, set())
    with pytest.raises(ValueError, match="original"):
        preserve_original_records(native, changed, set())


def test_native_signer_start_failure_retains_failed_manifest_and_removes_tool_container(
    tmp_path, monkeypatch
):
    config = tmp_path / "config"
    config.mkdir()
    for role in ("root", "authority"):
        (config / (role + ".zone")).write_text("fixture retained; native parser is not started\n")
    bundle = {
        "run_id": "p" + "1" * 32 + "-u000001-b",
        "files_sha256": {
            role + ".zone": hashlib.sha256((config / (role + ".zone")).read_bytes()).hexdigest()
            for role in ("root", "authority")
        },
    }
    calls = []

    def checked(args, **kwargs):
        calls.append(args)
        if args[:2] == ["docker", "start"]:
            raise LabError("start RPC timed out")
        return "[]"

    monkeypatch.setattr(signing_module, "_checked", checked)
    monkeypatch.setattr(
        signing_module,
        "_run",
        lambda args: calls.append(args) or subprocess.CompletedProcess(args, 0, "", ""),
    )
    with pytest.raises(LabError, match="timed out"):
        sign_zones(config, bundle, "fixture@sha256:tool", tmp_path)
    manifest = json.loads((tmp_path / "signing-manifest.json").read_text())
    assert manifest["status"] == "failed" and manifest["tool_container_cleanup"] == "completed"
    assert calls[-1][:3] == ["docker", "rm", "-f"]
    assert (tmp_path / "signing-private").stat().st_mode & 0o777 == 0o700


def packet(source, destination, sport, dport, wire, stamp):
    payload = struct.pack("!HHHH", sport, dport, 8 + len(wire), 0) + wire
    return IPv4Packet(round(stamp * 1e9), source, destination, 17, False, 20 + len(payload), payload)


@pytest.mark.parametrize(
    "change",
    [
        None,
        "bogus-accepted",
        "unsigned-positive",
        "wrong-answer",
        "wrong-ad",
        "missing-wire",
        "no-upstream-first",
        "unsigned-negative",
        "wrong-owner",
        "wire-clock",
    ],
)
def test_signed_control_associations_and_distinct_name_cache_evidence(tmp_path, monkeypatch, change):
    phase = {"run_id": "p" + "1" * 32 + "-u000001-b", "benign_namespace": "b-test"}
    signing = {"bogus_control": {"name": "bogus.b-test.home.lan."}}
    records, frames = {}, []
    for index, (label, name) in enumerate(probe_names(phase, signing["bogus_control"]["name"]).items()):
        q = dns.message.make_query(name, "A", want_dnssec=True)
        if label == "checking-disabled":
            q.flags |= dns.flags.CD
        r = dns.message.make_response(q)
        if label == "bogus":
            r.set_rcode(dns.rcode.SERVFAIL)
            if change == "bogus-accepted":
                r.set_rcode(dns.rcode.NOERROR)
        elif label.startswith("negative-"):
            r.flags |= dns.flags.AD
            r.set_rcode(dns.rcode.NXDOMAIN)
            r.authority.append(
                dns.rrset.from_text("ns1.home.lan.", 3600, "IN", "NSEC", "z.home.lan. A RRSIG NSEC")
            )
            r.authority.append(
                dns.rrset.from_text(
                    "ns1.home.lan.",
                    3600,
                    "IN",
                    "RRSIG",
                    "NSEC 13 3 3600 20300101000000 20200101000000 1 home.lan. AA==",
                )
            )
            if change == "unsigned-negative":
                r.authority.pop()
        else:
            address = {
                "positive": "127.0.0.207",
                "wildcard": "127.0.0.212",
                "checking-disabled": "127.0.0.214",
            }[label]
            if label != "checking-disabled":
                r.flags |= dns.flags.AD
            if change == "wrong-answer" and label == "positive":
                address = "127.0.0.99"
            if change == "wrong-ad" and label == "positive":
                r.flags &= ~dns.flags.AD
            owner = "other.home.lan." if change == "wrong-owner" and label == "positive" else name
            r.answer.append(dns.rrset.from_text(owner, 3600, "IN", "A", address))
            if change != "unsigned-positive" or label != "positive":
                r.answer.append(
                    dns.rrset.from_text(
                        name,
                        3600,
                        "IN",
                        "RRSIG",
                        "A 13 3 3600 20300101000000 20200101000000 1 home.lan. AA==",
                    )
                )
        stamp = 1000 + index
        records[label] = {
            "status": "completed",
            "peer": [ADDR["resolver"], 53],
            "local": [ADDR["client"], 41000 + index],
            "start_wall": stamp,
            "end_wall": stamp + 0.02,
            "start_monotonic": stamp - 900,
            "end_monotonic": stamp - 900 + 0.02,
            "query": q.to_wire().hex(),
            "response": r.to_wire().hex(),
        }
        frames.extend(
            [
                packet(
                    ADDR["client"],
                    ADDR["resolver"],
                    41000 + index,
                    53,
                    q.to_wire(),
                    stamp + (1 if change == "wire-clock" else 0.001),
                ),
                packet(ADDR["resolver"], ADDR["client"], 53, 41000 + index, r.to_wire(), stamp + 0.01),
            ]
        )
        if label == "negative-first" and change != "no-upstream-first":
            frames.append(packet(ADDR["resolver"], ADDR["authority"], 50000, 53, q.to_wire(), stamp + 0.002))
    if change == "missing-wire":
        frames.pop(0)
    monkeypatch.setattr(module, "read_pcap", lambda path: frames)
    monkeypatch.setattr(module, "ipv4", lambda frame: frame)
    if change in (None, "no-upstream-first"):
        result = verify_probes(tmp_path, phase, signing, records, ADDR)
        assert result["distinct_name_aggressive_cache"] == (
            "observed" if change is None else "not-established"
        )
        assert not result["campaign_valid"]
    else:
        with pytest.raises(ValueError):
            verify_probes(tmp_path, phase, signing, records, ADDR)


def test_nsec_interval_uses_dns_canonical_order_and_wraparound():
    assert covers("ns1.home.lan.", "z.home.lan.", "nx2.home.lan.")
    assert not covers("ns1.home.lan.", "z.home.lan.", "ns1.home.lan.")
    assert covers("z.home.lan.", "a.home.lan.", "zz.home.lan.")
