"""Sample raw Docker Engine cgroup statistics separately for each lab role."""

from __future__ import annotations

import http.client
import json
import os
import platform
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from dns_mitigation_lab.lab.smoke import LabError, _checked


def api_host_snapshot() -> dict:
    """The API host may differ from the daemon host; preserve the observation boundary explicitly."""
    try:
        memory = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                memory[key] = int(value.split()[0])
        return {
            "source": "API host /proc/meminfo and load average; not an exclusivity proof",
            "kernel": platform.release(),
            "sampled_wall": time.time(),
            "load_average": os.getloadavg(),
            "memory_kib": memory,
        }
    except OSError as exc:
        return {"source": "API host", "status": "unavailable", "error": str(exc)}


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, *, timeout=2):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Engine:
    def __init__(self, endpoint: str | None = None):
        endpoint = (
            endpoint
            or os.environ.get("DOCKER_HOST")
            or _checked(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]).strip()
        )
        if not endpoint.startswith("unix:///"):
            raise LabError("Resource collection currently requires a local Docker Unix socket")
        self.path = endpoint.removeprefix("unix://")

    def get(self, path: str, *, timeout=2) -> dict:
        connection = UnixConnection(self.path, timeout=timeout)
        try:
            connection.request("GET", "/v1.54" + path)
            response = connection.getresponse()
            data = json.loads(response.read())
            if response.status != 200 or not isinstance(data, dict):
                raise LabError(f"Docker Engine stats API returned HTTP {response.status}")
            return data
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise LabError(f"Cannot collect Docker Engine statistics: {exc}") from exc
        finally:
            connection.close()

    def sample(self, identifier: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{64}", identifier):
            raise LabError("Statistics require a complete inspected container ID")
        data = self.get(f"/containers/{identifier}/stats?stream=false&one-shot=true")
        if data.get("id") != identifier:
            raise LabError("Statistics container ID does not match its role")
        values(data)
        return data


def values(data: dict) -> tuple[float, int, int]:
    try:
        stamp = datetime.fromisoformat(data["read"].replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("Missing daemon timezone")
        cpu = data["cpu_stats"]["cpu_usage"]["total_usage"]
        memory = data["memory_stats"]["usage"]
        if type(cpu) is not int or type(memory) is not int or min(cpu, memory) < 0:
            raise ValueError("Invalid cumulative CPU or memory counter")
        return stamp.timestamp(), cpu, memory
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise LabError("Incomplete or invalid resource statistics") from exc


def summarize(path: Path, roles: set[str]) -> dict:
    samples = {role: [] for role in roles}
    for line in path.read_text().splitlines():
        row = json.loads(line)
        if row.get("kind") == "sample-error":
            raise LabError("Resource evidence contains failed samples")
        if row.get("role") not in samples:
            raise LabError("Resource evidence contains an unknown role")
        samples[row["role"]].append(values(row["raw"]))
    result = {}
    for role, rows in samples.items():
        if len(rows) < 2:
            raise LabError("Resource evidence lacks bracketing samples for " + role)
        for previous, current in zip(rows, rows[1:], strict=False):
            if current[0] < previous[0] or current[1] < previous[1]:
                raise LabError("Resource clock/cumulative CPU moved backwards")
            if current[0] == previous[0] and current[1] != previous[1]:
                raise LabError("CPU counter changed at an identical daemon timestamp")
        elapsed = rows[-1][0] - rows[0][0]
        if elapsed <= 0:
            raise LabError("Resource observation interval is empty")
        result[role] = {
            "samples": len(rows),
            "first_daemon_timestamp": rows[0][0],
            "last_daemon_timestamp": rows[-1][0],
            "observation_seconds": elapsed,
            "observation_cpu_seconds": (rows[-1][1] - rows[0][1]) / 1e9,
            "sampled_max_memory_usage_bytes": max(r[2] for r in rows),
            "max_daemon_sample_gap_seconds": max(b[0] - a[0] for a, b in zip(rows, rows[1:], strict=False)),
        }
    return result


class ResourceSampler:
    def __init__(self, containers: dict, output: Path, *, engine=None, interval=0.5):
        self.containers, self.output = containers, output
        self.engine = engine or Engine()
        self.interval = interval
        self.cancel = threading.Event()
        self.thread = None
        self.error = None
        self.file = None
        self.initialized = False
        self.prepared = False

    def _sample(self):
        errors = []

        def fetch(role, container):
            start = time.monotonic()
            start_wall = time.time()
            raw = self.engine.sample(container["Id"])
            return {
                "role": role,
                "request_start_wall": start_wall,
                "request_end_wall": time.time(),
                "request_start_monotonic": start,
                "request_end_monotonic": time.monotonic(),
                "raw": raw,
            }

        with ThreadPoolExecutor(max_workers=len(self.containers)) as executor:
            pending = {executor.submit(fetch, role, c): role for role, c in self.containers.items()}
            for future in as_completed(pending):
                try:
                    row = future.result()
                except Exception as exc:
                    errors.append(str(exc))
                    row = {"kind": "sample-error", "role": pending[future], "error": str(exc)}
                self.file.write(json.dumps(row) + "\n")
                self.file.flush()
        if errors:
            raise LabError("Resource sampler failed: " + "; ".join(errors))

    def prepare(self):
        if self.prepared:
            return
        info = self.engine.get("/info", timeout=15)
        metadata = {
            "api_version": "1.54",
            "server": self.engine.get("/version", timeout=15),
            "api_host_snapshot": api_host_snapshot(),
            "accounting_host": {
                k: info.get(k) for k in ("CgroupVersion", "CgroupDriver", "NCPU", "MemTotal", "KernelVersion")
            },
            "containers": {role: c["Id"] for role, c in self.containers.items()},
        }
        with self.output.with_suffix(".engine.json").open("x") as output:
            output.write(json.dumps(metadata, indent=2) + "\n")
        self.prepared = True

    def start(self):
        self.prepare()
        self.file = self.output.open("x")
        self._sample()
        self.initialized = True

        def collect():
            try:
                while not self.cancel.wait(self.interval):
                    self._sample()
            except Exception as exc:
                self.error = exc

        self.thread = threading.Thread(target=collect, name="cmp656-resource-sampler", daemon=True)
        self.thread.start()

    def stop(self) -> dict:
        self.cancel.set()
        try:
            if self.thread:
                self.thread.join(timeout=8)
                if self.thread.is_alive():
                    raise LabError("Resource sampler did not terminate")
            if self.error:
                raise LabError(f"Resource sampler failed: {self.error}") from self.error
            if not self.initialized:
                raise LabError("Resource sampler never completed its initial snapshot")
            if self.file:
                self._sample()
                return {
                    "source": "Docker Engine API v1.54 cumulative cgroup statistics",
                    "requested_interval_seconds": self.interval,
                    "roles": summarize(self.output, set(self.containers)),
                    "window": ("observation includes gate lead, client waits and post-load interval"),
                    "memory_semantics": (
                        "raw cgroup usage, including file/kernel accounting; sampled maximum is not true peak"
                    ),
                }
            raise LabError("Resource sampler was not started")
        finally:
            if self.file and not (self.thread and self.thread.is_alive()):
                self.file.close()
