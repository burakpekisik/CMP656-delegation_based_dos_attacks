"""Sampled idle needs consecutive evidence, a bounded guard and independent silent captures."""

import hashlib
import json
import struct
from types import SimpleNamespace

import pytest

from dns_mitigation_lab.experiments import quiescence as module
from dns_mitigation_lab.experiments.quiescence import POLICY, poll_idle, verify_quiet_capture
from dns_mitigation_lab.lab.smoke import LabError
from dns_mitigation_lab.measurements.network import IPv4Packet
from dns_mitigation_lab.measurements.sockets import socket_queues
from dns_mitigation_lab.resolvers.activity import snapshot_activity


class Clock:
    def __init__(self):
        self.now = 0

    def monotonic_ns(self):
        return round(self.now * 1e9)

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(module.time, "monotonic_ns", c.monotonic_ns)
    monkeypatch.setattr(module.time, "sleep", c.sleep)
    return c


def sampler(clock, busy):
    def sample(index, deadline):
        start = clock.monotonic_ns()
        clock.sleep(0.1)
        return {
            "index": index,
            "start_monotonic_ns": start,
            "end_monotonic_ns": clock.monotonic_ns(),
            "native_wall_ns": clock.monotonic_ns() + 1000000000000,
            "native_monotonic_ns": clock.monotonic_ns(),
            "native_idle": index not in busy,
            "queues_idle": True,
        }

    return sample


def test_busy_sample_restarts_the_consecutive_idle_interval(clock):
    result = poll_idle(sampler(clock, {2}))
    assert result["idle_round_indices"][0] == 3
    chain = [result["rounds"][i] for i in result["idle_round_indices"]]
    assert len(chain) >= 4
    assert chain[-2]["start_monotonic_ns"] - chain[0]["end_monotonic_ns"] >= 2e9
    assert chain[-1]["start_monotonic_ns"] - chain[-2]["end_monotonic_ns"] >= 0.5e9


def test_guard_resamples_and_restarts_if_work_returns(clock):
    # Idle candidates normally reach the guard at round 7 with this fake RPC duration.
    calls = []
    original = sampler(clock, set())

    def sample(index, deadline):
        item = original(index, deadline)
        if not calls and index == 7:
            item["queues_idle"] = False
            calls.append(index)
        return item

    result = poll_idle(sample)
    assert calls and result["idle_round_indices"][0] > 7


def test_busy_until_deadline_cannot_become_success(clock):
    with pytest.raises(LabError, match="deadline exceeded"):
        poll_idle(sampler(clock, set(range(100))))
    assert clock.now <= POLICY["budget_seconds"] + 0.2


@pytest.mark.parametrize(
    "change",
    [
        None,
        "native-reply",
        "socket-hash",
        "summary",
        "span",
        "guard",
        "worker",
        "rpc-before",
        "rpc-after",
        "rpc-overlap",
    ],
)
def test_offline_idle_proof_reparses_native_and_kernel_bytes(tmp_path, change):
    # Four known native/queue samples: first three separated by a conservative >=2s,
    # then a fresh sample after the half-second guard. No DNS traffic is generated.
    root = tmp_path / "evidence/quiescence"
    root.mkdir(parents=True)
    adapter = SimpleNamespace(config=SimpleNamespace(id="powerdns", version="5.4.9", family="powerdns"))
    (tmp_path / "resolver-settings.json").write_text(
        json.dumps({"id": "powerdns", "version": "5.4.9", "family": "powerdns"})
    )
    (tmp_path / "containers.json").write_text(
        json.dumps(
            [
                {"Id": "r", "Config": {"Labels": {"com.docker.compose.service": "resolver"}}},
                {
                    "Id": "c",
                    "Config": {"Labels": {"com.docker.compose.service": "capture"}},
                    "HostConfig": {"NetworkMode": "container:r", "CpusetCpus": "10"},
                },
            ]
        )
    )
    header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"

    def socket_row(state):
        return f"0: 00000000:0035 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 0 0 1\n"

    tables = {
        "udp": header + socket_row("07"),
        "tcp": header + socket_row("0A"),
        "udp6": header,
        "tcp6": header,
    }
    rounds = []
    for i, start in enumerate([0, 1.2, 2.4, 3.1]):
        path = root / f"sample-{i:04d}"
        path.mkdir()
        snapshot_activity(adapter, lambda _: "0\n", path / "native")
        manifest = path / "native/manifest.json"
        native = json.loads(manifest.read_text())
        for j, command in enumerate(native["commands"]):
            command.update(
                start_monotonic_ns=round((start + j * 0.01) * 1e9),
                end_monotonic_ns=round((start + (j + 1) * 0.01) * 1e9),
            )
        manifest.write_text(json.dumps(native))
        data = {
            "tables": tables,
            "wall": 1000 + start + 0.1,
            "monotonic": start + 0.1,
            "net_namespace": "net:[1]",
            "cpus": [10],
        }
        raw = json.dumps(data).encode()
        (path / "sockets.json").write_bytes(raw)
        (path / "queues.json").write_text(json.dumps(socket_queues(tables)))
        rounds.append(
            {
                "index": i,
                "start_monotonic_ns": round(start * 1e9),
                "end_monotonic_ns": round((start + 0.1) * 1e9),
                "native_idle": True,
                "queues_idle": True,
                "native_wall_ns": round(data["wall"] * 1e9),
                "native_monotonic_ns": round(data["monotonic"] * 1e9),
                "sockets_sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    observed = {
        "observer_container_id": "c",
        "resolver_container_id": "r",
        "observer_cpu": 10,
        "policy": POLICY,
        "rounds": rounds,
        "idle_round_indices": [0, 1, 2, 3],
        "quiet_start_wall_ns": rounds[0]["native_wall_ns"],
        "guard_completed_wall_ns": rounds[-1]["native_wall_ns"],
    }
    if change in ("rpc-before", "rpc-after", "rpc-overlap"):
        p = root / "sample-0000/native/manifest.json"
        native = json.loads(p.read_text())
        if change == "rpc-before":
            native["commands"][0]["start_monotonic_ns"] = -1
        elif change == "rpc-after":
            native["commands"][-1]["end_monotonic_ns"] = 200000000
        else:
            native["commands"][1]["start_monotonic_ns"] = 0
        p.write_text(json.dumps(native))
    elif change == "native-reply":
        p = root / "sample-0000/native/0.txt"
        p.write_text("2\n")
        m = root / "sample-0000/native/manifest.json"
        x = json.loads(m.read_text())
        x["commands"][0]["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
        m.write_text(json.dumps(x))
    elif change == "socket-hash":
        (root / "sample-0000/sockets.json").write_text("{}")
    elif change == "summary":
        rounds[0]["queues_idle"] = False
    elif change == "span":
        rounds[2]["start_monotonic_ns"] = rounds[1]["end_monotonic_ns"]
    elif change == "guard":
        rounds[3]["start_monotonic_ns"] = rounds[2]["end_monotonic_ns"]
    elif change == "worker":
        m = root / "sample-0000/native/manifest.json"
        x = json.loads(m.read_text())
        x["version"] = "wrong"
        m.write_text(json.dumps(x))
    (root / "manifest.json").write_text(json.dumps(observed))
    if change:
        with pytest.raises(ValueError):
            module.verify_samples(tmp_path, observed)
    else:
        module.verify_samples(tmp_path, observed)


@pytest.mark.parametrize(
    "mode", ["silent", "dns", "icmp", "fragment", "clock", "endpoint", "fin", "tcp-data", "syn"]
)
def test_capture_quiet_interval_keeps_all_three_points_and_rejects_clock_gaps(monkeypatch, tmp_path, mode):
    observed = {
        "status": "sampled-idle-awaiting-capture",
        "quiet_start_wall_ns": 1000000000000,
        "guard_completed_wall_ns": 1003000000000,
        "rounds": [{"native_wall_ns": 1000000000000, "native_monotonic_ns": 0}],
    }
    monkeypatch.setattr(module, "verify_samples", lambda *a: None)
    captures = {
        k: {"process": {"start_wall": 999, "start_monotonic": -1, "end_wall": 1004, "end_monotonic": 4}}
        for k in ("resolver", "sink", "benign")
    }
    if mode == "clock":
        captures["resolver"]["process"]["end_monotonic"] = 3
    if mode == "endpoint":
        captures["sink"]["process"].update(end_wall=1002, end_monotonic=2)
    payload = b"\x00\x35\x00\x35\x00\x08\x00\x00"
    tcp = mode in ("fin", "tcp-data", "syn")
    if tcp:
        payload = struct.pack("!HHIIBBHHH", 40000, 53, 1, 1, 0x50, 2 if mode == "syn" else 0x11, 65535, 0, 0)
        if mode == "tcp-data":
            payload += b"data"
    p = IPv4Packet(
        1001000000000,
        "172.30.56.4",
        "172.30.56.3",
        6 if tcp else 1 if mode == "icmp" else 17,
        mode == "fragment",
        28,
        payload,
    )
    monkeypatch.setattr(
        module, "read_pcap", lambda path: [] if mode in ("silent", "clock", "endpoint") else [p]
    )
    monkeypatch.setattr(module, "ipv4", lambda p: p)
    if mode in ("clock", "endpoint"):
        with pytest.raises(ValueError):
            verify_quiet_capture(tmp_path, observed, captures)
    else:
        checked = verify_quiet_capture(tmp_path, observed, captures)
        assert checked["status"] == ("passed" if mode in ("silent", "fin") else "invalid")
        if mode == "fin":
            assert checked["tcp_close_ack_records_after_candidate"]["resolver"] == 1
        assert not checked["campaign_valid"] and checked["outstanding_work_drain"] == "not-verified"


def control_context():
    class Adapter:
        control_plane_wait_seconds = 60

        @staticmethod
        def control_command(action):
            return ["rndc", action]

    return {"containers": {"resolver": {"Id": "abc"}}, "adapter": Adapter(), "env": {}}


def test_control_plane_wait_logs_every_attempt_and_stops_at_the_first_answer(monkeypatch):
    calls = []

    def checked(command, **kwargs):
        calls.append(command)
        if len(calls) < 3:
            raise module.LabError("timed out after 3 seconds")
        return "ok"

    monkeypatch.setattr(module, "_checked", checked)
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    result = module.wait_for_control_plane(control_context(), 60)
    assert result["status"] == "answered" and [a["status"] for a in result["attempts"]] == [
        "failed",
        "failed",
        "answered",
    ]
    assert all(a["end_monotonic_ns"] >= a["start_monotonic_ns"] for a in result["attempts"])


def test_control_plane_wait_that_never_answers_is_unresponsive_after_the_bound(monkeypatch):
    def checked(command, **kwargs):
        raise module.LabError("timed out")

    clock = iter(range(0, 10**12, 25 * 10**9))
    monkeypatch.setattr(module, "_checked", checked)
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    monkeypatch.setattr(module.time, "monotonic_ns", lambda: next(clock))
    result = module.wait_for_control_plane(control_context(), 60)
    assert result["status"] == "unresponsive" and len(result["attempts"]) >= 1
