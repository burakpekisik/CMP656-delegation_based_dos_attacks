"""Observe actual owned sink ICMP parameters without changing sysctls or sending DNS traffic."""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from pathlib import Path

from dns_mitigation_lab.lab.smoke import LabError, _checked

ICMP_SETTINGS = ("icmp_ratelimit", "icmp_ratemask", "icmp_msgs_per_sec", "icmp_msgs_burst")
ICMP_UNITS = {
    "icmp_ratelimit": "milliseconds; 0 disables this per-target limit",
    "icmp_ratemask": "ICMP type bitmap",
    "icmp_msgs_per_sec": "configured aggregate packets per second; actual allowance is randomized",
    "icmp_msgs_burst": "configured token bucket size; actual allowance is randomized",
}
# Sink topology probes the sink container itself. The original-loopback topology has no sink, so
# the probe runs in the capture container that shares the resolver network namespace; its hostname
# is not the resolver's, so identity is bound to the inspected shared-namespace mode instead.
KERNELS = {
    "sink": {
        "kind": "sink-kernel-snapshot",
        "directory": "sink-kernel",
        "key": "sink_kernel",
        "observer": "sink",
        "capture": "sink-capture",
        "owner": "sink",
        "hostname": True,
    },
    "loopback": {
        "kind": "loopback-kernel-snapshot",
        "directory": "loopback-kernel",
        "key": "loopback_kernel",
        "observer": "capture",
        "capture": "capture",
        "owner": "resolver",
        "hostname": False,
    },
}
PROBE = r"""
import json, os, socket, sys, time
s = {'status': 'failed', 'start_wall': time.time(), 'start_monotonic': time.monotonic()}
try:
    s.update(cpus=sorted(os.sched_getaffinity(0)), hostname=socket.gethostname(),
             kernel=os.uname().release, python_version=sys.version, pid=os.getpid(),
             net_namespace=os.readlink('/proc/self/ns/net'),
             pid_namespace=os.readlink('/proc/self/ns/pid'))
    s['settings'] = {}
    for name in ['icmp_ratelimit', 'icmp_ratemask', 'icmp_msgs_per_sec', 'icmp_msgs_burst']:
        with open('/proc/sys/net/ipv4/'+name) as f: s['settings'][name] = f.read()
    s['status'] = 'completed'
except BaseException as e: s['error'] = str(e)
finally:
    s.update(end_wall=time.time(), end_monotonic=time.monotonic())
    print(json.dumps(s))
"""


def parse_probe(native: dict, cpu: int, hostname: str | None, rpc: dict) -> dict:
    if (
        native["status"] != "completed"
        or native["cpus"] != [cpu]
        or any(type(value) is not int for value in native["cpus"])
        or (hostname is not None and native["hostname"] != hostname)
        or type(native["pid"]) is not int
        or native["pid"] <= 1
        or not isinstance(native["kernel"], str)
        or not native["kernel"]
        or not isinstance(native["python_version"], str)
        or not native["python_version"].startswith("3.")
        or not re.fullmatch(r"net:\[[1-9][0-9]*\]", native["net_namespace"])
        or not re.fullmatch(r"pid:\[[1-9][0-9]*\]", native["pid_namespace"])
        or set(native["settings"]) != set(ICMP_SETTINGS)
    ):
        raise ValueError("Sink ICMP snapshot has incomplete/foreign native identity or settings")
    keys = ("start_wall", "end_wall", "start_monotonic", "end_monotonic")
    if any(
        type(item[key]) not in (int, float) or not math.isfinite(item[key])
        for item in (native, rpc)
        for key in keys
    ):
        raise ValueError("Sink ICMP snapshot has invalid native/coordinator clocks")
    offsets = []
    for clock in (native, rpc):
        if not clock["start_monotonic"] < clock["end_monotonic"]:
            raise ValueError("Sink ICMP snapshot has unordered clocks")
        offsets.extend(clock[prefix + "_wall"] - clock[prefix + "_monotonic"] for prefix in ("start", "end"))
    if max(offsets) - min(offsets) > 0.005 or any(
        not rpc["start_" + kind] - 0.005
        <= native["start_" + kind]
        <= native["end_" + kind]
        <= rpc["end_" + kind] + 0.005
        for kind in ("wall", "monotonic")
    ):
        raise ValueError("Sink ICMP native clocks are outside their coordinator RPC bracket")
    values = {}
    for name, text in native["settings"].items():
        if not isinstance(text, str) or not re.fullmatch(r"[0-9]+\n", text):
            raise ValueError("Sink ICMP evidence is not an exact native nonnegative integer read")
        values[name] = int(text)
    return {
        "status": "passed",
        "values": values,
        "units": dict(ICMP_UNITS),
        "kernel": native["kernel"],
        "python_version": native["python_version"],
        "net_namespace": native["net_namespace"],
        "pid_namespace": native["pid_namespace"],
        "cpu": cpu,
        "destination_unreachable_type_in_mask": bool(values["icmp_ratemask"] & (1 << 3)),
        "semantics": "native parameter observation; not achieved ICMP delivery or continuous state proof",
    }


def snapshot_sink(container: dict, cpu: int, directory: Path, topology: str = "sink") -> dict:
    spec = KERNELS[topology]
    directory.mkdir()
    command = ["docker", "exec", container["Id"], "python3", "-c", PROBE]
    record = {
        "schema_version": 1,
        "kind": spec["kind"],
        "status": "failed",
        "container_id": container["Id"],
        "image": container["Config"]["Image"],
        "command": command,
        "rpc": {"start_wall": time.time(), "start_monotonic": time.monotonic()},
    }
    try:
        text = _checked(command, timeout=15)
        record["rpc"].update(end_wall=time.time(), end_monotonic=time.monotonic())
        with (directory / "01.stdout").open("x") as stream:
            stream.write(text)
        record["stdout_sha256"] = hashlib.sha256(text.encode()).hexdigest()
        if container["HostConfig"]["CpusetCpus"] != str(cpu):
            raise ValueError("Sink inspected cpuset differs from its assigned physical core")
        record["observation"] = parse_probe(
            json.loads(text),
            cpu,
            container["Config"]["Hostname"] if spec["hostname"] else None,
            record["rpc"],
        )
        record["status"] = "completed"
        return record
    except (OSError, ValueError, KeyError, TypeError, LabError) as exc:
        record["error"] = str(exc)
        raise LabError(f"Cannot record sink kernel settings: {exc}") from exc
    finally:
        if "end_monotonic" not in record["rpc"]:
            record["rpc"].update(end_wall=time.time(), end_monotonic=time.monotonic())
        with (directory / "manifest.json").open("x") as stream:
            json.dump(record, stream, indent=2)
            stream.write("\n")


def verify_sink(
    directory: Path,
    phase: dict,
    containers: list,
    *,
    resources_requested: bool = True,
    upstream_image: str | None = None,
    topology: str = "sink",
) -> dict:
    spec = KERNELS[topology]
    base = spec["directory"]
    record = json.loads((directory / base / "manifest.json").read_text())
    roles = {}
    for container in containers:
        role = container["Config"]["Labels"]["com.docker.compose.service"]
        if role in roles:
            raise ValueError("Duplicate container roles in sink kernel evidence")
        roles[role] = container
    sink, capture, owner = roles[spec["observer"]], roles[spec["capture"]], roles[spec["owner"]]
    cpu = phase["placement"][spec["observer"]]["cpu"]
    if (
        type(record["schema_version"]) is not int
        or record["schema_version"] != 1
        or record["kind"] != spec["kind"]
        or record["status"] != "completed"
        or record != phase[spec["key"]]
        or record["container_id"] != sink["Id"]
        or record["image"] != sink["Config"]["Image"]
        or (upstream_image is not None and record["image"] != upstream_image)
        or record["command"] != ["docker", "exec", sink["Id"], "python3", "-c", PROBE]
        or sink["HostConfig"]["CpusetCpus"] != str(cpu)
        or (
            capture["HostConfig"]["NetworkMode"] != "container:" + owner["Id"]
            if capture is not owner
            else False
        )
    ):
        raise ValueError("Sink kernel native container/command/phase identity differs")
    text = (directory / base / "01.stdout").read_text()
    if hashlib.sha256(text.encode()).hexdigest() != record["stdout_sha256"]:
        raise ValueError("Sink kernel native output hash differs")
    observed = parse_probe(
        json.loads(text), cpu, sink["Config"]["Hostname"] if spec["hostname"] else None, record["rpc"]
    )
    if observed != record["observation"]:
        raise ValueError("Sink kernel parsed values differ from the retained native read")
    reset = phase["cache"]["final_reset_coordinator_monotonic_ns"]
    if (
        any(type(reset[k]) is not int for k in ("start", "end"))
        or not record["rpc"]["end_monotonic"] * 1e9
        <= reset["start"]
        <= reset["end"]
        <= phase["native_activity_before"]["commands"][0]["start_monotonic_ns"]
    ):
        raise ValueError("Sink kernel observing helper did not precede the final native reset")
    native = json.loads((directory / "events/benign/result.json").read_text())
    if record["rpc"]["end_monotonic"] > native["start_monotonic"]:
        raise ValueError("Sink kernel observing helper overlaps the native stream window")
    if resources_requested:
        engine = json.loads((directory / "evidence/resources.engine.json").read_text())
        if observed["kernel"] != engine["accounting_host"]["KernelVersion"]:
            raise ValueError("Sink native kernel differs from the actual Docker accounting host")
        lines = (directory / "evidence/resources.jsonl").read_text().splitlines()
        if not lines or record["rpc"]["end_monotonic"] > json.loads(lines[0])["request_start_monotonic"]:
            raise ValueError("Sink kernel helper overlaps or lacks the resource observation window")
    return {
        **observed,
        "before_final_reset": True,
        "engine_kernel_corroboration": "passed" if resources_requested else "not-requested",
    }


def paired_sink_settings(phases: list[dict], key: str = "sink_kernel") -> dict | None:
    present = [key in phase for phase in phases]
    if not any(present):
        return None
    if len(phases) != 2 or not all(present):
        raise ValueError("Paired sink kernel evidence is missing from one phase")
    observations = [phase[key] for phase in phases]
    first = observations[0]
    if any(
        observed["status"] != "passed"
        or observed["before_final_reset"] is not True
        or any(observed[key] != first[key] for key in ("values", "units", "kernel"))
        for observed in observations
    ):
        raise ValueError("Paired sink native kernel parameters differ or lack valid pre-stream proof")
    return {
        "status": "passed",
        "values": dict(first["values"]),
        "kernel": first["kernel"],
        "scope": "paired pre-stream parameter equality; not continuous kernel-state proof",
    }
