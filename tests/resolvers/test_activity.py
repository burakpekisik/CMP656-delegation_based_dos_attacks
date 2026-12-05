"""Native gauges preserve semantics and incomplete/failed control evidence cannot become zero."""

import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

from dns_mitigation_lab.resolvers.activity import (
    KNOT_ACTIVITY,
    bind_activity,
    knot_activity,
    snapshot_activity,
    unbound_activity,
    unsigned,
)

STATUS = "recursive clients: 2/900/1000\n"
HEADER = ";\n; Recursing Queries\n;\nclient row\n;\n; Active fetch domains [view: _default]\n;\n"
FOOTER = "; Dump complete\n"


def test_bind_native_versions_do_not_share_one_artificial_fetch_definition():
    older = bind_activity(STATUS, HEADER + "home.lan.: 3 active (1 spilled, 4 allowed)\n" + FOOTER, "9.18.50")
    assert older["gauges"] == {"recursive clients": 2, "active fetch-domain count": 3}
    row = (
        "example./A (active), 0x0: started 2026-12-05T00:00:00Z, "
        "fetches: 1 active (4 allowed, 0 dropped), queries: 2, timer expires later\n"
    )
    newer = bind_activity(STATUS, HEADER + "clients-per-query: 10/10/100\n" + row + FOOTER, "9.20.31")
    assert newer["gauges"] == {
        "recursive clients": 2,
        "fetch contexts not done": 1,
        "fetch-context queries": 2,
    }
    assert newer["recursing_client_rows"] == 1


def test_bind_builtin_chaos_view_is_parsed_separately_and_included_in_totals():
    dump = (
        HEADER
        + "home.lan.: 2 active (0 spilled, 3 allowed)\n"
        + ";\n; Active fetch domains [view: _bind]\n;\n"
        + "other.: 1 active (0 spilled, 1 allowed)\n"
        + FOOTER
    )
    result = bind_activity(STATUS, dump, "9.18.50")
    assert result["gauges"]["active fetch-domain count"] == 3
    assert result["views"]["_bind"]["active fetch-domain count"] == 1
    with pytest.raises(ValueError):
        bind_activity(STATUS, dump.replace("_bind", "_default"), "9.18.50")


@pytest.mark.parametrize("mode", ["footer", "view", "row", "status"])
def test_incomplete_ambiguous_or_unknown_bind_dumps_fail(mode):
    dump, status = HEADER + FOOTER, STATUS
    if mode == "footer":
        dump = dump.replace(FOOTER, "")
    elif mode == "view":
        dump = dump.replace("_default", "other")
    elif mode == "row":
        dump = HEADER + "unknown native row\n" + FOOTER
    else:
        status += STATUS
    with pytest.raises(ValueError):
        bind_activity(status, dump, "9.18.50")


def unbound_output(value=0):
    return "".join(
        f"{p}.requestlist.current.{k}={value}\n"
        for p in ("thread0", "total")
        for k in ("all", "user", "replies")
    )


def test_unbound_requires_complete_single_thread_and_total_native_coverage():
    assert all(v == 2 for v in unbound_activity(unbound_output(2))["gauges"].values())
    for output in (
        unbound_output() + "thread1.requestlist.current.all=0\n",
        unbound_output().replace("total.requestlist.current.user=0", "total.requestlist.current.user=1"),
        "",
    ):
        with pytest.raises(ValueError):
            unbound_activity(output)


@pytest.mark.parametrize("text", ["", "-1", "UNKNOWN", "0\n0\n", "True"])
def test_absent_negative_or_ambiguous_numeric_gauges_are_not_zero(text):
    with pytest.raises(ValueError):
        unsigned(text)


def test_knot_missing_pid_or_concurrent_is_not_zero():
    data = {
        "socket": "/run/knot-resolver/control/0",
        "peer_pid": 10,
        "replies": {"worker.pid": "10", "worker.stats().concurrent": "3"},
    }
    assert knot_activity(json.dumps(data))["gauges"] == {"worker.stats().concurrent": 3}
    del data["replies"]["worker.stats().concurrent"]
    with pytest.raises(ValueError):
        knot_activity(json.dumps(data))


@pytest.mark.parametrize("mutation", ["pid", "path"])
def test_knot_native_worker_must_match_the_socket_peer(mutation):
    data = {
        "socket": "/run/knot-resolver/control/0",
        "peer_pid": 10,
        "replies": {"worker.pid": "10", "worker.stats().concurrent": "0"},
    }
    if mutation == "pid":
        data["peer_pid"] = 11
    else:
        data["socket"] = "/unexpected/0"
    with pytest.raises(ValueError):
        knot_activity(json.dumps(data))


def test_zero_snapshot_preserves_raw_commands_but_never_certifies_drain(tmp_path):
    adapter = SimpleNamespace(config=SimpleNamespace(id="powerdns", version="5.4.9", family="powerdns"))
    result = snapshot_activity(adapter, lambda _: "0\n", tmp_path / "activity")
    assert result["observed_all_gauges_zero"] and result["outstanding_work_drain"] == "not-verified"
    saved = json.loads((tmp_path / "activity/manifest.json").read_text())
    assert saved == result and len(saved["commands"]) == 2
    for command in result["commands"]:
        assert (
            command["sha256"]
            == hashlib.sha256((tmp_path / "activity" / command["output"]).read_bytes()).hexdigest()
        )
    with pytest.raises(FileExistsError):
        snapshot_activity(adapter, lambda _: "1", tmp_path / "activity")


def test_failed_control_command_is_retained_with_its_attempt_identity(tmp_path):
    adapter = SimpleNamespace(config=SimpleNamespace(id="unbound", version="1.26.2", family="unbound"))

    def fail(_):
        raise RuntimeError("control unavailable")

    with pytest.raises(RuntimeError):
        snapshot_activity(adapter, fail, tmp_path / "activity")
    saved = json.loads((tmp_path / "activity/manifest.json").read_text())
    assert saved["status"] == "failed" and saved["commands"][0]["status"] == "failed"
    assert saved["commands"][0]["command"][-1] == "stats_noreset"
    assert "gauges" not in saved


@pytest.mark.parametrize("mode", ["complete", "truncated", "oversized"])
def test_native_knot_control_framing_uses_read_only_expressions(tmp_path, mode):
    path = str(tmp_path / "0")
    received = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        server.listen(1)
        server.settimeout(5)

        def serve():
            with server.accept()[0] as client:
                client.settimeout(3)
                client.sendall(b"> ")
                f = client.makefile("rb")
                received.append(f.readline())
                for reply in (str(os.getpid()).encode(), b"2"):
                    received.append(f.readline())
                    if mode == "truncated":
                        client.sendall(struct.pack("!I", 10) + b"1")
                        return
                    if mode == "oversized":
                        client.sendall(struct.pack("!I", 65537))
                        return
                    frame = struct.pack("!I", len(reply)) + reply
                    for byte in frame:
                        client.sendall(bytes([byte]))

        thread = threading.Thread(target=serve)
        thread.start()
        result = subprocess.run(
            [sys.executable, "-c", KNOT_ACTIVITY, str(tmp_path)], capture_output=True, text=True, timeout=6
        )
        thread.join(timeout=5)
        assert not thread.is_alive()
    if mode == "complete":
        assert result.returncode == 0
        assert json.loads(result.stdout)["replies"]["worker.stats().concurrent"] == "2"
        assert json.loads(result.stdout)["peer_pid"] == os.getpid()
        assert received == [b"__binary\n", b"worker.pid\n", b"worker.stats().concurrent\n"]
    else:
        assert result.returncode != 0
