"""Native validator evidence must retain exact modes, anchors, worker identity and raw bytes."""

import json
from types import SimpleNamespace

import dns.dnssec
import dns.rdata
import pytest

from dns_mitigation_lab.resolvers.dnssec import (
    KNOT_SUMMARY,
    bind_configuration,
    knot_anchors,
    powerdns_anchors,
    powerdns_mode,
    snapshot_dnssec,
    unbound_configuration,
    verify_snapshot,
)

ANCHOR = "12345 13 2 " + "ab" * 32
BIND = 'dnssec-validation yes;\ntrust-anchors {\n "." static-ds ' + ANCHOR + ";\n};\n"


def test_native_bind_modes_and_owned_anchor_are_explicit():
    assert bind_configuration(BIND, ANCHOR)["anchor"] == ANCHOR
    assert bind_configuration("dnssec-validation no;\n", None)["anchor"] is None
    for text in (BIND.replace("yes", "auto"), BIND.replace("12345", "12346"), BIND + BIND):
        with pytest.raises(ValueError):
            bind_configuration(text, ANCHOR)
    with pytest.raises(ValueError):
        bind_configuration(BIND.replace("yes", "no"), None)


def test_unsigned_native_modes_cannot_claim_validation():
    assert powerdns_mode('dnssec:\n  validation: "off"\n', None) == {"running_mode": "off"}
    assert (
        unbound_configuration(['"iterator"', 'module-config: "iterator"', "", ""], None)["running_modules"]
        == "iterator"
    )
    with pytest.raises(ValueError):
        powerdns_mode("dnssec:\n  validation: validate\n", None)
    with pytest.raises(ValueError):
        unbound_configuration(['"iterator"', 'module-config: "iterator"', "/lab/root.ta", ""], None)


@pytest.mark.parametrize("change", ["modules", "running", "anchor", "auto"])
def test_unbound_rejects_foreign_modules_and_automatic_root_anchor(change):
    texts = ['"validator iterator"\n', 'module-config: "validator iterator"\n', "/lab/root.ta\n", "\n"]
    assert unbound_configuration(texts, ANCHOR)["running_modules"] == "validator iterator"
    index = {"modules": 0, "running": 1, "anchor": 2, "auto": 3}[change]
    texts[index] = "foreign"
    with pytest.raises(ValueError):
        unbound_configuration(texts, ANCHOR)


@pytest.mark.parametrize("change", [None, "extra", "negative", "foreign", "process"])
def test_powerdns_requires_native_validation_and_exact_anchor_set(change):
    text, negative, mode = (
        "Configured Trust Anchors:\n.\n\t\t" + ANCHOR + "\n",
        "Configured Negative Trust Anchors:\n",
        "dnssec:\n  validation: validate\n",
    )
    if change == "extra":
        text += "example.\n" + ANCHOR + "\n"
    elif change == "negative":
        negative += "example.\n"
    elif change == "foreign":
        text = text.replace("12345", "12346")
    elif change == "process":
        mode = mode.replace("validate", "process")
    if change is None:
        assert powerdns_anchors(text, negative, ANCHOR)["negative_anchors"] == []
        assert powerdns_mode(mode, ANCHOR)["running_mode"] == "validate"
    else:
        with pytest.raises(ValueError):
            powerdns_mode(mode, ANCHOR)
            powerdns_anchors(text, negative, ANCHOR)


@pytest.mark.parametrize("change", [None, "foreign", "zsk", "algorithm"])
def test_knot_promoted_native_root_dnskey_must_hash_to_the_owned_ds(change):
    key_text = "257 3 13 " + "YWJj" * 20
    key = dns.rdata.from_text("IN", "DNSKEY", key_text)
    anchor = dns.dnssec.make_ds(".", key, "SHA256").to_text()
    if change == "foreign":
        key_text = key_text[:-4] + "ZGVm"
    elif change == "zsk":
        key_text = key_text.replace("257", "256")
    elif change == "algorithm":
        key_text = key_text.replace("3 13", "3 8")
    summary = ".                   \t86400\tDNSKEY\t" + key_text + " ; Valid: ; KeyTag:12345\n"
    data = {
        "socket": "/run/knot-resolver/control/0",
        "peer_pid": 15,
        "replies": {"worker.pid": "15", KNOT_SUMMARY: json.dumps(summary.encode().hex())},
    }
    if change is None:
        assert knot_anchors(json.dumps(data), "/run/knot-resolver/control", anchor)["anchor"] == anchor
    else:
        with pytest.raises(ValueError):
            knot_anchors(json.dumps(data), "/run/knot-resolver/control", anchor)


@pytest.mark.parametrize("change", [None, "peer", "socket", "extra", "negative", "foreign"])
def test_knot_anchor_observation_is_bound_to_native_worker_and_complete_summary(change):
    summary = ". 86400 IN DS " + ANCHOR + " ; owned root\n"
    if change == "extra":
        summary += summary
    elif change == "negative":
        summary += "example. NTA\n"
    elif change == "foreign":
        summary = summary.replace("12345", "12346")
    native = {
        "socket": "/run/knot-resolver/control/1",
        "peer_pid": 89,
        "replies": {"worker.pid": "89\n", KNOT_SUMMARY: json.dumps(summary.encode().hex())},
    }
    if change == "peer":
        native["peer_pid"] = 90
    elif change == "socket":
        native["socket"] = "/other/control/1"
    if change is None:
        assert knot_anchors(json.dumps(native), "/run/knot-resolver/control", ANCHOR)["worker_pid"] == 89
    else:
        with pytest.raises(ValueError):
            knot_anchors(json.dumps(native), "/run/knot-resolver/control", ANCHOR)


@pytest.mark.parametrize("change", [None, "bytes", "command", "rpc", "terminal", "coverage"])
def test_archived_snapshot_is_reconstructed_from_ordered_hashed_native_outputs(tmp_path, change):
    adapter = SimpleNamespace(
        config=SimpleNamespace(family="bind"),
        canonical_command=["named-checkconf", "-p", "-x", "/lab/named.conf"],
    )
    directory = tmp_path / "snapshot"
    state = snapshot_dnssec(adapter, lambda _: BIND, directory, ANCHOR)
    if change == "bytes":
        (directory / "01.stdout").write_text(BIND + "changed\n")
    elif change == "command":
        state["commands"][0]["command"] = ["echo", "fabricated"]
    elif change == "rpc":
        state["commands"][0]["end_monotonic_ns"] = 0
    elif change == "terminal":
        state["status"] = "failed"
    elif change == "coverage":
        state["commands"] = []
    (directory / "manifest.json").write_text(json.dumps(state))
    if change is None:
        assert verify_snapshot(directory, "bind", ANCHOR) == state
    else:
        with pytest.raises(ValueError):
            verify_snapshot(directory, "bind", ANCHOR)


def test_failed_native_read_retains_terminal_evidence(tmp_path):
    adapter = SimpleNamespace(
        config=SimpleNamespace(family="bind"),
        canonical_command=["named-checkconf", "-p", "-x", "/lab/named.conf"],
    )

    def fail(_):
        raise RuntimeError("native control timeout")

    with pytest.raises(RuntimeError):
        snapshot_dnssec(adapter, fail, tmp_path / "failed", ANCHOR)
    state = json.loads((tmp_path / "failed/manifest.json").read_text())
    assert state["status"] == "failed"
    assert state["commands"][0]["status"] == "failed"
    assert state["commands"][0]["end_monotonic_ns"] >= state["commands"][0]["start_monotonic_ns"]
