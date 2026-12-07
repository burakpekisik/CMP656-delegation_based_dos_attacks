"""Bounded repeated native/kernel idle observations, followed by independent capture validation."""

from __future__ import annotations

import hashlib
import json
import math
import time
from pathlib import Path

from dns_mitigation_lab.lab.smoke import LabError, _checked
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import read_pcap
from dns_mitigation_lab.measurements.sockets import SOCKET_PROBE, socket_queues
from dns_mitigation_lab.measurements.tcp import segment
from dns_mitigation_lab.resolvers.activity import read_activity, snapshot_activity

POLICY = {
    "budget_seconds": 15,
    "minimum_samples": 3,
    "minimum_span_seconds": 2,
    "poll_gap_seconds": 0.25,
    "capture_guard_seconds": 0.5,
    "clock_tolerance_seconds": 0.005,
    "allow_empty_tcp_ack_fin": True,
}


def poll_idle(sample, *, policy: dict | None = None) -> dict:
    """The observed idle span is conservative: last RPC start minus first RPC end."""
    policy = dict(POLICY if policy is None else policy)
    start, deadline = time.monotonic_ns(), time.monotonic_ns() + round(policy["budget_seconds"] * 1e9)
    chain, rounds = [], []
    while time.monotonic_ns() < deadline:
        item = sample(len(rounds), deadline)
        rounds.append(item)
        if item["native_idle"] and item["queues_idle"]:
            chain.append(item)
        else:
            chain.clear()
        if (
            len(chain) >= policy["minimum_samples"]
            and chain[-1]["start_monotonic_ns"] - chain[0]["end_monotonic_ns"]
            >= policy["minimum_span_seconds"] * 1e9
        ):
            guard = policy["capture_guard_seconds"]
            if time.monotonic_ns() + guard * 1e9 >= deadline:
                break
            time.sleep(guard)
            terminal = sample(len(rounds), deadline)
            rounds.append(terminal)
            if not terminal["native_idle"] or not terminal["queues_idle"]:
                chain.clear()
                continue
            chain.append(terminal)
            return {
                "status": "sampled-idle-awaiting-capture",
                "policy": policy,
                "rounds": rounds,
                "idle_round_indices": [r["index"] for r in chain],
                "quiet_start_wall_ns": chain[0]["native_wall_ns"],
                "guard_completed_wall_ns": terminal["native_wall_ns"],
                "elapsed_seconds": (time.monotonic_ns() - start) / 1e9,
                "outstanding_work_drain": "not-verified; sampled bounded quiescence only",
            }
        time.sleep(min(policy["poll_gap_seconds"], max(0, (deadline - time.monotonic_ns()) / 1e9)))
    raise LabError("Native/kernel quiescence deadline exceeded; partial rounds retained")


def wait_for_control_plane(context: dict, seconds: float, *, gap_seconds: float = 1.0) -> dict:
    """Bounded, fully logged wait for a still-busy resolver's native control plane (historical arm only).

    Every attempt keeps its wall and monotonic brackets. This does not relax any quiescence rule: the
    normal sampled idle policy starts only after the control plane has answered.
    """
    attempts = []
    start = time.monotonic_ns()
    deadline = start + round(seconds * 1e9)
    adapter = context["adapter"]
    commands = [
        ["docker", "exec", context["containers"]["resolver"]["Id"], *adapter.control_command(action)]
        for action in getattr(adapter, "control_plane_probe", ("status",))
    ]
    while True:
        entry = {
            "attempt": len(attempts),
            "start_wall_ns": time.time_ns(),
            "start_monotonic_ns": time.monotonic_ns(),
        }
        remaining = (deadline - time.monotonic_ns()) / 1e9
        try:
            for command in commands:  # every native command the activity snapshot will issue
                _checked(command, env=context["env"], timeout=max(0.5, min(3, remaining)))
            entry["status"] = "answered"
        except (LabError, OSError) as exc:
            entry.update(status="failed", error=str(exc))
        entry.update(end_wall_ns=time.time_ns(), end_monotonic_ns=time.monotonic_ns())
        attempts.append(entry)
        if entry["status"] == "answered":
            break
        if time.monotonic_ns() >= deadline:
            break
        time.sleep(min(gap_seconds, max(0, (deadline - time.monotonic_ns()) / 1e9)))
    return {
        "status": "answered" if attempts[-1]["status"] == "answered" else "unresponsive",
        "maximum_wait_seconds": seconds,
        "waited_seconds": (time.monotonic_ns() - start) / 1e9,
        "attempts": attempts,
    }


def observe_quiescence(context: dict) -> dict:
    root = context["directory"] / "evidence/quiescence"
    root.mkdir()
    rounds, namespace = [], None
    state = {
        "status": "running",
        "policy": POLICY,
        "rounds": rounds,
        "resource_window": "closed before native polling; capture remains active",
        "outstanding_work_drain": "not-verified",
        "observer_container_id": context["containers"]["capture"]["Id"],
        "resolver_container_id": context["containers"]["resolver"]["Id"],
        "observer_cpu": context["placement"]["capture"]["cpu"],
    }

    def sample(index, deadline):
        nonlocal namespace
        directory = root / f"sample-{index:04d}"
        directory.mkdir()
        item = {"index": index, "start_wall_ns": time.time_ns(), "start_monotonic_ns": time.monotonic_ns()}

        def execute(role, command):
            remaining = (deadline - time.monotonic_ns()) / 1e9
            if remaining <= 0:
                raise LabError("Quiescence RPC deadline exhausted")
            return _checked(
                ["docker", "exec", context["containers"][role]["Id"], *command],
                env=context["env"],
                timeout=min(3, remaining),
            )

        native = snapshot_activity(
            context["adapter"],
            lambda c: execute("resolver", c),
            directory / "native",
            measurement_window="post-resource quiescence; packet capture active",
        )
        if native.get("worker_pid") != context["summary"]["native_activity_before"].get("worker_pid"):
            raise LabError("Native worker identity changed during quiescence")
        raw = execute("capture", ["python3", "-c", SOCKET_PROBE])
        (directory / "sockets.json").write_text(raw)
        data = json.loads(raw)
        if data["cpus"] != [context["placement"]["capture"]["cpu"]]:
            raise LabError("Socket inspector affinity differs from its observer core")
        for name in ("wall", "monotonic"):
            if type(data[name]) not in (int, float) or not math.isfinite(data[name]):
                raise LabError("Missing native socket clock")
        namespace = namespace or data["net_namespace"]
        if not namespace or data["net_namespace"] != namespace:
            raise LabError("Socket observation namespace changed")
        queues = socket_queues(data["tables"])
        (directory / "queues.json").write_text(json.dumps(queues, indent=2) + "\n")
        item.update(
            end_wall_ns=time.time_ns(),
            end_monotonic_ns=time.monotonic_ns(),
            native_idle=native["observed_all_gauges_zero"],
            queues_idle=queues["observed_queues_idle"],
            sockets_sha256=hashlib.sha256(raw.encode()).hexdigest(),
            native_wall_ns=round(data["wall"] * 1e9),
            native_monotonic_ns=round(data["monotonic"] * 1e9),
        )
        rounds.append(item)
        return item

    try:
        wait = getattr(context["adapter"], "control_plane_wait_seconds", 0)
        if wait:
            state["control_plane_wait"] = wait_for_control_plane(context, wait)
            if state["control_plane_wait"]["status"] != "answered":
                raise LabError("control-plane unresponsive after load")
        state.update(poll_idle(sample))
        return state
    except BaseException as exc:
        state.update(status="failed", error=str(exc) or "Interrupted")
        raise
    finally:
        (root / "manifest.json").write_text(json.dumps(state, indent=2) + "\n")


def dns_transport(packet) -> bool:
    if packet.fragmented or packet.protocol == 1:
        return True
    if packet.protocol == 17:
        source, destination, _ = udp(packet)
        return 53 in (source, destination)
    if packet.protocol == 6:
        s = segment(packet)
        return 53 in (s.source_port, s.destination_port)
    return False


def closing_ack_only(packet) -> bool:
    """Retain empty TCP close/ACK bookkeeping separately from DNS data/new connection activity."""
    if packet.protocol != 6 or packet.fragmented:
        return False
    s = segment(packet)
    return not s.data and s.flags in (1, 16, 17)


def verify_samples(directory: Path, observed: dict) -> None:
    root = directory / "evidence/quiescence"
    if observed != json.loads((root / "manifest.json").read_text()) or observed["policy"] != POLICY:
        raise ValueError("Quiescence manifest/policy mismatch")
    native_selection = json.loads((directory / "resolver-settings.json").read_text())
    containers = json.loads((directory / "containers.json").read_text())
    roles = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in containers}
    if (
        observed["observer_container_id"] != roles["capture"]["Id"]
        or observed["resolver_container_id"] != roles["resolver"]["Id"]
        or roles["capture"]["HostConfig"]["NetworkMode"] != "container:" + roles["resolver"]["Id"]
        or roles["capture"]["HostConfig"]["CpusetCpus"] != str(observed["observer_cpu"])
    ):
        raise ValueError("Quiescence observer namespace/container/CPU identity mismatch")
    previous_end, namespace, worker = None, None, None
    for index, item in enumerate(observed["rounds"]):
        if item["index"] != index or item["end_monotonic_ns"] < item["start_monotonic_ns"]:
            raise ValueError("Invalid quiescence sample ordering")
        if previous_end is not None and item["start_monotonic_ns"] < previous_end:
            raise ValueError("Overlapping/reordered quiescence samples")
        previous_end = item["end_monotonic_ns"]
        path = root / f"sample-{index:04d}"
        native = read_activity(path / "native")
        command_end = item["start_monotonic_ns"]
        for command in native["commands"]:
            start, end = command["start_monotonic_ns"], command["end_monotonic_ns"]
            if (
                type(start) is not int
                or type(end) is not int
                or not command_end <= start <= end <= item["end_monotonic_ns"]
            ):
                raise ValueError("Native RPC is outside its quiescence sample or overlaps another RPC")
            command_end = end
        if (
            any(native[k] != native_selection[k] for k in ("version", "family"))
            or native["resolver"] != native_selection["id"]
        ):
            raise ValueError("Quiescence native selection mismatch")
        if native.get("worker_pid") is not None:
            before = read_activity(directory / "activity-before")
            if native["worker_pid"] != before["worker_pid"]:
                raise ValueError("Quiescence worker differs from the prepared native worker")
            worker = worker or native["worker_pid"]
            if worker != native["worker_pid"]:
                raise ValueError("Quiescence native worker identity changed")
        raw = (path / "sockets.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != item["sockets_sha256"]:
            raise ValueError("Quiescence socket hash mismatch")
        data = json.loads(raw)
        if data["cpus"] != [observed["observer_cpu"]]:
            raise ValueError("Quiescence socket probe CPU mismatch")
        namespace = namespace or data["net_namespace"]
        if not namespace or data["net_namespace"] != namespace:
            raise ValueError("Quiescence socket namespace mismatch")
        queues = socket_queues(data["tables"])
        if queues != json.loads((path / "queues.json").read_text()):
            raise ValueError("Quiescence kernel queue summary mismatch")
        if (
            item["native_idle"] != native["observed_all_gauges_zero"]
            or item["queues_idle"] != queues["observed_queues_idle"]
        ):
            raise ValueError("Quiescence sample idle classification mismatch")
        if any(
            type(data[k]) not in (int, float) or not math.isfinite(data[k]) for k in ("wall", "monotonic")
        ):
            raise ValueError("Missing quiescence native clock")
        if item["native_wall_ns"] != round(data["wall"] * 1e9) or item["native_monotonic_ns"] != round(
            data["monotonic"] * 1e9
        ):
            raise ValueError("Quiescence native timestamp mismatch")
    chain = observed["idle_round_indices"]
    if (
        not chain
        or chain != list(range(chain[0], len(observed["rounds"])))
        or len(chain) < POLICY["minimum_samples"] + 1
    ):
        raise ValueError("Missing consecutive idle samples and final guard sample")
    first, last, terminal = (observed["rounds"][i] for i in (chain[0], chain[-2], chain[-1]))
    if any(
        not observed["rounds"][i]["native_idle"] or not observed["rounds"][i]["queues_idle"] for i in chain
    ):
        raise ValueError("Candidate quiescence chain contains busy samples")
    if last["start_monotonic_ns"] - first["end_monotonic_ns"] < POLICY["minimum_span_seconds"] * 1e9:
        raise ValueError("Insufficient conservative idle sample span")
    if terminal["start_monotonic_ns"] - last["end_monotonic_ns"] < POLICY["capture_guard_seconds"] * 1e9:
        raise ValueError("Missing captured guard interval")
    if (
        observed["quiet_start_wall_ns"] != first["native_wall_ns"]
        or observed["guard_completed_wall_ns"] != terminal["native_wall_ns"]
    ):
        raise ValueError("Quiescence endpoint differs from its native clocks")


def verify_quiet_capture(directory: Path, observed: dict, captures: dict) -> dict:
    if observed["status"] != "sampled-idle-awaiting-capture":
        raise ValueError("No completed native/kernel idle interval")
    verify_samples(directory, observed)
    start, guard = observed["quiet_start_wall_ns"], observed["guard_completed_wall_ns"]
    counts, closing = {}, {}
    if set(captures) not in ({"resolver", "sink", "benign"}, {"resolver", "benign"}):
        raise ValueError("Missing independent quiescence capture point")
    for label, capture in captures.items():
        process = capture["process"]
        offsets = [r["native_wall_ns"] - r["native_monotonic_ns"] for r in observed["rounds"]]
        offsets += [(process[k + "_wall"] - process[k + "_monotonic"]) * 1e9 for k in ("start", "end")]
        if max(offsets) - min(offsets) > POLICY["clock_tolerance_seconds"] * 1e9:
            raise ValueError("Capture/socket clocks do not establish a common native time base")
        if not process["start_wall"] * 1e9 <= start < guard <= process["end_wall"] * 1e9:
            raise ValueError("Capture lifetime does not cover the quiescence endpoint")
        count = close_count = 0
        for frame in read_pcap(directory / "evidence" / (label + ".pcap")):
            p = ipv4(frame)
            if (
                not process["start_wall"] * 1e9 - 5_000_000
                <= p.timestamp_ns
                <= process["end_wall"] * 1e9 + 5_000_000
            ):
                raise ValueError("Packet timestamp lies outside the native capture lifetime")
            if start <= p.timestamp_ns and dns_transport(p):
                if closing_ack_only(p):
                    close_count += 1
                else:
                    count += 1
        counts[label] = count
        closing[label] = close_count
    return {
        "status": "passed" if not any(counts.values()) else "invalid",
        "dns_work_records_after_candidate": counts,
        "tcp_close_ack_records_after_candidate": closing,
        "dns_transport_records_after_candidate": {k: counts[k] + closing[k] for k in counts},
        "quiet_start_wall_ns": start,
        "guard_completed_wall_ns": guard,
        "interpretation": (
            "bounded native/queue samples and DNS data/setup/error silence; "
            "TCP closing ACKs retained separately; no continuous internal-state proof"
        ),
        "outstanding_work_drain": "not-verified",
        "campaign_valid": False,
    }
