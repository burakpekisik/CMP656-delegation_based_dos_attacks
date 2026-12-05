"""Select distinct physical cores from the Docker host and verify live native task affinity."""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.lab.smoke import LabError, _checked, _run

# The original dnssim image supplies Python 3; keep these scripts compatible with its older runtime.
TOPOLOGY_SCRIPT = r"""
import json, os
allowed = sorted(os.sched_getaffinity(0))
rows = []
for cpu in allowed:
    base = '/sys/devices/system/cpu/cpu%d/topology/' % cpu
    with open(base + 'physical_package_id') as f: package = int(f.read())
    with open(base + 'core_id') as f: core = int(f.read())
    with open(base + 'thread_siblings_list') as f: siblings = f.read().strip()
    rows.append({'cpu': cpu, 'package': package, 'core': core, 'siblings': siblings})
print(json.dumps({'allowed': allowed, 'cpus': rows}))
"""

TASK_SCRIPT = r"""
import glob, json, os
rows = []
for path in sorted(glob.glob('/proc/[0-9]*/task/[0-9]*/status')):
    parts = path.split('/')
    if int(parts[2]) == os.getpid(): continue
    try:
        with open(path) as f: lines = f.read().splitlines()
    except OSError: continue
    fields = dict(line.split(':', 1) for line in lines if ':' in line)
    rows.append({'pid': int(parts[2]), 'tid': int(parts[4]),
                 'name': fields.get('Name', '').strip(),
                 'allowed': fields.get('Cpus_allowed_list', '').strip()})
print(json.dumps(rows))
"""


def cpu_list(value: str) -> set[int]:
    result = set()
    try:
        for part in value.strip().split(","):
            bounds = part.split("-")
            if len(bounds) not in (1, 2) or any(not x.isascii() or not x.isdecimal() for x in bounds):
                raise ValueError
            low, high = int(bounds[0]), int(bounds[-1])
            if high < low or high - low > 65535:
                raise ValueError
            result.update(range(low, high + 1))
    except (AttributeError, ValueError) as exc:
        raise ValueError("Malformed or empty kernel CPU list") from exc
    if not result:
        raise ValueError("Malformed or empty kernel CPU list")
    return result


def assign_cores(topology: dict, roles: list[str]) -> dict[str, dict]:
    if not roles or len(roles) != len(set(roles)):
        raise ValueError("CPU roles must be nonempty and distinct")
    if not isinstance(topology.get("allowed"), list) or not isinstance(topology.get("cpus"), list):
        raise ValueError("Missing Docker-host CPU topology")
    allowed = topology["allowed"]
    if (
        not allowed
        or any(type(cpu) is not int or cpu < 0 for cpu in allowed)
        or len(set(allowed)) != len(allowed)
    ):
        raise ValueError("Invalid Docker-host allowed CPU set")
    cores, seen = {}, set()
    for row in topology["cpus"]:
        if any(type(row.get(key)) is not int or row[key] < 0 for key in ("cpu", "package", "core")):
            raise ValueError("Incomplete physical core identity")
        cpu = row["cpu"]
        if cpu not in allowed or cpu in seen or cpu not in cpu_list(row["siblings"]):
            raise ValueError("Inconsistent Docker-host CPU topology")
        seen.add(cpu)
        key = (row["package"], row["core"])
        if key not in cores or cpu < cores[key]["cpu"]:
            cores[key] = row
    if seen != set(allowed) or len(cores) < len(roles):
        raise ValueError("Not enough verified distinct physical cores for all lab roles")
    selected = sorted(cores.values(), key=lambda row: row["cpu"])
    chosen = selected[: len(roles)]
    for index, row in enumerate(chosen):
        if any(cpu_list(row["siblings"]) & cpu_list(other["siblings"]) for other in chosen[:index]):
            raise ValueError("Physical core identities have overlapping SMT sibling sets")
    return {role: dict(row) for role, row in zip(roles, selected, strict=False)}


def verify_tasks(tasks: list[dict], cpu: int) -> None:
    if not tasks or not any(row.get("pid") == 1 for row in tasks):
        raise ValueError("Affinity snapshot lacks native PID 1/tasks")
    for row in tasks:
        if cpu_list(row["allowed"]) != {cpu}:
            raise ValueError(f"Native task {row.get('pid')}/{row.get('tid')} has unexpected CPU affinity")


def _inspect(image: str, script: str, *, container: str | None = None, cpu: int | None = None) -> str:
    name = "cmp656-affinity-" + uuid4().hex[:10]
    command = ["docker", "run", "--rm", "--pull=never", "--network", "none", "--name", name]
    if container:
        command += ["--pid", "container:" + container, "--cpuset-cpus", str(cpu)]
    try:
        return _checked(command + ["--entrypoint", "python3", image, "-c", script], timeout=30)
    finally:
        # Inspectors are transient preflight work, never a concurrent measurement workload.
        result = _run(["docker", "rm", "-f", name], timeout=15)
        if result.returncode and "no such container" not in result.stderr.lower():
            raise LabError("Cannot clean up affinity inspector")


def docker_topology(image: str) -> dict:
    return json.loads(_inspect(image, TOPOLOGY_SCRIPT))


def observe_affinity(image: str, container: dict, cpu: int, output: Path) -> list[dict]:
    if cpu_list(container["HostConfig"]["CpusetCpus"]) != {cpu}:
        raise ValueError("Observed Docker cpuset does not match the selected role")
    tasks = json.loads(_inspect(image, TASK_SCRIPT, container=container["Id"], cpu=cpu))
    output.write_text(json.dumps(tasks, indent=2) + "\n")
    verify_tasks(tasks, cpu)
    return tasks
