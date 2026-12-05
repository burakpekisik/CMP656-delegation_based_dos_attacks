"""A timeout is not proof of a closed listener; require matching client, socket and wire evidence."""

import json
import subprocess
from pathlib import Path

import pytest

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.lab.loopback import (
    audit_loopback,
    capture_command,
    capture_stats,
    cleanup,
    ipv4_dns_sockets,
    packet_evidence,
    probe_result,
    tool_versions,
)
from dns_mitigation_lab.lab.smoke import LabError


def table(*rows: str) -> str:
    return "sl local_address rem_address st\n" + "".join(row + "\n" for row in rows)


def test_socket_parser_separates_all_addresses_from_one_loopback_and_excludes_tcp_connections():
    output = table("0: 0100007F:0035 00000000:0000 0A", "1: 00000000:0035 0100007F:FFFF 01")
    assert ipv4_dns_sockets(output, "tcp") == [{"address": "127.0.0.1", "port": 53, "state": "0A"}]
    assert ipv4_dns_sockets(table("0: 00000000:0035 00000000:0000 07"), "udp") == [
        {"address": "0.0.0.0", "port": 53, "state": "07"}
    ]
    assert ipv4_dns_sockets(table(), "udp") == []


@pytest.mark.parametrize(
    "output",
    ["", "failed to read sockets", table("not a socket row"), table("0: 00000000:0035 00000000:0000 bogus")],
)
def test_invalid_socket_table_cannot_establish_absence(output):
    with pytest.raises(ValueError):
        ipv4_dns_sockets(output, "udp")


def answer(qname="probe.home.lan.", flags="qr ra") -> str:
    return f";; status: REFUSED, id: 7\n;; flags: {flags};\n;{qname}\tIN\tA\n"


def test_refused_dns_is_a_received_response_and_not_an_unanswered_query():
    assert probe_result(0, answer(), "probe.home.lan.") == {
        "outcome": "dns-response",
        "rcode": "REFUSED",
        "dns_id": 7,
    }


def test_unexpected_source_before_timeout_preserves_the_observed_reply():
    output = "reply from unexpected source: 127.0.0.1#53, expected 127.0.0.89#53\nconnection timed out"
    assert probe_result(9, output, "probe.home.lan.") == {
        "outcome": "unexpected-source",
        "rcode": None,
        "reply_from": "127.0.0.1",
    }
    assert probe_result(9, "connection refused", "probe.home.lan.")["outcome"] == "connection-refused"
    assert probe_result(9, "connection timed out", "probe.home.lan.")["outcome"] == "timeout"


@pytest.mark.parametrize(
    "code,text",
    [(0, ""), (0, answer("other.home.lan.")), (0, answer(flags="qr rd ra")), (1, "bad option"), (9, "")],
)
def test_invalid_or_recursive_dig_output_cannot_be_a_valid_diagnostic(code, text):
    with pytest.raises(ValueError):
        probe_result(code, text, "probe.home.lan.")


def stats(captured=24, received=48, drops=0) -> str:
    return (
        f"{captured} packets captured\n{received} packets received by filter\n"
        f"{drops} packets dropped by kernel\n"
    )


def test_filter_counter_difference_is_not_falsely_reported_as_loss():
    result = capture_stats(stats())
    assert result == {"captured": 24, "received_by_filter": 48, "kernel_drops": 0, "interface_drops": None}


@pytest.mark.parametrize(
    "log",
    [
        "",
        stats(drops=1),
        stats(captured=0),
        stats() + stats(),
        stats().replace("0 packets dropped by kernel\n", ""),
        stats() + "1 packet dropped by interface\n",
    ],
)
def test_empty_dropped_or_incomplete_capture_cannot_be_completed(log):
    with pytest.raises(ValueError):
        capture_stats(log)


def test_capture_includes_loopback_and_icmp_and_uses_immediate_delivery(tmp_path: Path):
    cmd = capture_command("image@digest", "capture", "resolver", tmp_path, "audit=1")
    assert cmd[cmd.index("--network") + 1] == "container:resolver"
    assert cmd[cmd.index("-i") + 1] == "any"
    assert "--immediate-mode" in cmd
    assert "icmp" in cmd[-1]


def test_tool_version_evidence_preserves_stderr_on_success(monkeypatch):
    def run(command, **kwargs):
        name = command[-2]
        if name == "uname":
            return subprocess.CompletedProcess(command, 0, "Linux test-kernel\n", "")
        return subprocess.CompletedProcess(command, 0, "", name + " test-version\n")

    monkeypatch.setattr("dns_mitigation_lab.lab.loopback._run", run)
    assert tool_versions("diagnostic") == "dig test-version\ntcpdump test-version\nLinux test-kernel\n"


def test_missing_tool_version_output_cannot_be_silently_omitted(monkeypatch):
    monkeypatch.setattr(
        "dns_mitigation_lab.lab.loopback._run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", "")
    )
    with pytest.raises(LabError, match="version evidence"):
        tool_versions("diagnostic")


def wire(tmp_path: Path, outcome="unexpected-source", copies=1, reply_from="127.0.0.1"):
    probe = {
        "target": "127.0.0.89",
        "protocol": "udp",
        "qname": "probe.home.lan.",
        "outcome": outcome,
        "reply_from": "127.0.0.1",
        "dns_id": 7,
    }

    def execute(command):
        expression = command[-1]
        if "dst port 53" in expression:
            return "1.0 IP 127.0.0.1.10000 > 127.0.0.89.53: 7 A? probe.home.lan. (40)\n" * copies
        if "udp[8:2]" in expression:
            return f"1.1 IP {reply_from}.53 > 127.0.0.1.10000: 7 Refused 0/0/0\n" if reply_from else ""
        return ""

    return probe, execute


def test_wire_corrobates_a_reply_rejected_by_client(tmp_path):
    probe, execute = wire(tmp_path)
    result = packet_evidence(execute, tmp_path, probe)
    assert result["reply_packets"] == 1
    assert result["unique_query_copies"] == 1


@pytest.mark.parametrize("copies", [0, 2])
def test_missing_or_duplicate_probe_copy_is_not_a_valid_capture(tmp_path, copies):
    probe, execute = wire(tmp_path, copies=copies)
    with pytest.raises(ValueError, match="exactly one"):
        packet_evidence(execute, tmp_path, probe)


def test_client_timeout_with_wire_reply_cannot_be_reported_as_unanswered(tmp_path):
    probe, execute = wire(tmp_path, outcome="timeout")
    with pytest.raises(ValueError, match="wire reply"):
        packet_evidence(execute, tmp_path, probe)


def test_mismatched_wire_source_or_dns_id_is_rejected(tmp_path):
    probe, execute = wire(tmp_path, reply_from="127.0.0.89")
    with pytest.raises(ValueError, match="source"):
        packet_evidence(execute, tmp_path, probe)
    probe, execute = wire(tmp_path, outcome="dns-response", reply_from="127.0.0.89")
    probe["dns_id"] = 9
    with pytest.raises(ValueError, match="identifier"):
        packet_evidence(execute, tmp_path, probe)


def test_tcp_accepted_response_requires_a_captured_handshake(tmp_path):
    probe = {"target": "127.0.0.89", "protocol": "tcp", "outcome": "dns-response"}

    def execute(command):
        return "1 IP ... Flags [S]\n" if command[-1].endswith("0x12 = 2") else ""

    with pytest.raises(ValueError, match="handshake"):
        packet_evidence(execute, tmp_path, probe)


def test_log_timeout_cannot_skip_removing_any_audit_container(tmp_path, monkeypatch):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        if command[1] == "logs":
            raise LabError("log collection timeout")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr("dns_mitigation_lab.lab.loopback._run", run)
    monkeypatch.setattr("dns_mitigation_lab.lab.loopback._checked", lambda *a, **k: "")
    errors = cleanup(["capture", "diagnostic", "resolver"], tmp_path, "audit=1")
    assert errors
    assert [cmd[-1] for cmd in commands if cmd[1:3] == ["rm", "-f"]] == ["capture", "diagnostic", "resolver"]


def test_failed_start_retains_failed_evidence_and_attempts_cleanup(project, monkeypatch):
    source = project / "source"
    for name in ["nsd_root/net.forward", "nsd_attack/home.lan.forward"]:
        p = source / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("ns IN A 127.0.0.200\n")
    monkeypatch.setattr("dns_mitigation_lab.lab.loopback._source", lambda *a: source)
    removed = []

    def checked(command, **kwargs):
        if command[1] == "run":
            raise LabError("simulated resolver startup failure")
        return ""

    def clean(names, run_dir, label):
        removed.extend(names)
        return []

    monkeypatch.setattr("dns_mitigation_lab.lab.loopback._checked", checked)
    monkeypatch.setattr("dns_mitigation_lab.lab.loopback.cleanup", clean)
    with pytest.raises(LabError, match="startup failure"):
        audit_loopback(load_config(project))
    assert len(removed) == 3
    (path,) = (project / "data/smoke/raw").glob("*/summary.json")
    summary = json.loads(path.read_text())
    assert summary["status"] == "failed"
    assert summary["cleanup"] == "completed"
