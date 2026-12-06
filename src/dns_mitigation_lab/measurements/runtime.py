"""Sample native task masks during instrumented streams; diagnostic overhead is explicit."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from dns_mitigation_lab.experiments.affinity import cpu_list, verify_tasks
from dns_mitigation_lab.experiments.probes import digest, static_x86_64
from dns_mitigation_lab.lab.smoke import LabError, _run

PROBE = "/opt/cmp656/task-affinity"


def census(text: str, cpu: int) -> dict:
    data = json.loads(text)
    if data.get("schema_version") != 1 or type(data.get("helper_pid")) is not int or data["helper_pid"] <= 1:
        raise ValueError("Task census lacks a distinct native helper PID")
    if cpu_list(data["helper_cpus"]) != {cpu}:
        raise ValueError("Task observer ran outside its assigned role core")
    for key in (
        "start_wall_ns",
        "end_wall_ns",
        "start_monotonic_ns",
        "end_monotonic_ns",
        "helper_cpu_ns",
        "vanished_tasks",
        "read_errors",
    ):
        if type(data.get(key)) is not int or data[key] < 0:
            raise ValueError("Task census lacks valid native clocks/coverage")
    if data["read_errors"] or data["end_monotonic_ns"] <= data["start_monotonic_ns"]:
        raise ValueError("Task census has read errors or reversed clocks")
    if (
        abs(
            (data["end_wall_ns"] - data["start_wall_ns"])
            - (data["end_monotonic_ns"] - data["start_monotonic_ns"])
        )
        > 5_000_000
    ):
        raise ValueError("Task census clocks disagree")
    seen = set()
    for task in data["tasks"]:
        if any(type(task.get(k)) is not int or task[k] <= 0 for k in ("pid", "tid")):
            raise ValueError("Invalid native task identity")
        key = task["pid"], task["tid"]
        if key in seen or task["pid"] == data["helper_pid"] or not isinstance(task.get("name"), str):
            raise ValueError("Ambiguous native task census")
        seen.add(key)
    verify_tasks(data["tasks"], cpu)
    return data


class RuntimeAffinity:
    def __init__(self, context: dict):
        self.context = context
        self.root = context["directory"] / "evidence/runtime-affinity"
        self.cancel = threading.Event()
        self.thread = None
        self.error = None
        self.round = 0
        self.records = []

    def _sample(self, role, stage, number):
        container = self.context["containers"][role]
        stem = f"{number:04d}-{role}"
        entry = {
            "role": role,
            "container_id": container["Id"],
            "stage": stage,
            "start_monotonic_ns": time.monotonic_ns(),
            "stdout": stem + ".stdout",
            "stderr": stem + ".stderr",
        }
        try:
            result = _run(["docker", "exec", container["Id"], PROBE], env=self.context["env"], timeout=3)
            for name, text in (("stdout", result.stdout), ("stderr", result.stderr)):
                (self.root / entry[name]).write_text(text)
                entry[name + "_sha256"] = hashlib.sha256(text.encode()).hexdigest()
            if result.returncode:
                raise LabError("Native task observer failed")
            census(result.stdout, self.context["placement"][role]["cpu"])
            entry.update(status="completed", returncode=result.returncode)
        except (LabError, OSError, ValueError, KeyError, TypeError) as exc:
            entry.update(status="failed", error=str(exc))
        entry["end_monotonic_ns"] = time.monotonic_ns()
        return entry

    def _round(self, stage):
        number = self.round
        self.round += 1
        with ThreadPoolExecutor(max_workers=len(self.context["containers"])) as executor:
            pending = [
                executor.submit(self._sample, role, stage, number)
                for role in sorted(self.context["containers"])
            ]
            for future in as_completed(pending):
                record = future.result()
                self.records.append(record)
                with (self.root / "samples.jsonl").open("a") as file:
                    file.write(json.dumps(record, sort_keys=True) + "\n")
        if any(r["status"] != "completed" for r in self.records):
            raise LabError("Runtime task census failed; raw attempts retained")

    def prepare(self):
        self.root.mkdir()
        metadata = {
            "containers": {r: c["Id"] for r, c in self.context["containers"].items()},
            "cpus": {r: p["cpu"] for r, p in self.context["placement"].items()},
            "requested_gap_seconds": 0.5,
            "probe": PROBE,
            "mount_source": str(self.context["directory"] / "evidence/task-affinity"),
            "overhead": "probe runs in each role cgroup; resource totals include instrumentation",
        }
        (self.root / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
        self._round("prepare")

    def start(self):
        def collect():
            try:
                while not self.cancel.is_set():
                    self._round("active")
                    self.cancel.wait(0.5)
            except Exception as exc:
                self.error = exc

        self.thread = threading.Thread(target=collect, name="cmp656-runtime-affinity", daemon=True)
        self.thread.start()

    def stop(self):
        self.cancel.set()
        if not self.root.exists():
            return {"status": "not-started", "coverage": "none"}
        state = {"status": "failed", "rounds": self.round, "records": len(self.records)}
        try:
            if self.thread:
                self.thread.join(timeout=5)
                if self.thread.is_alive():
                    raise LabError("Runtime task observer did not terminate")
            if self.error:
                raise LabError(f"Runtime task observer failed: {self.error}") from self.error
            result = validate_runtime(self.context["directory"])
            state["status"] = "completed"
            return result
        except BaseException as exc:
            state["error"] = str(exc) or "Interrupted"
            raise
        finally:
            state.update(rounds=self.round, records=len(self.records))
            (self.root / "manifest.json").write_text(json.dumps(state, indent=2) + "\n")


def validate_runtime_completion(directory: Path) -> None:
    """Require a successful collector shutdown and every role in every archived round."""
    root = directory / "evidence/runtime-affinity"
    terminal = json.loads((root / "manifest.json").read_text())
    roles = json.loads((root / "metadata.json").read_text())["containers"]
    samples = [json.loads(line) for line in (root / "samples.jsonl").read_text().splitlines()]
    if (
        terminal.get("status") != "completed"
        or "error" in terminal
        or type(terminal.get("rounds")) is not int
        or terminal["rounds"] < 1
        or type(terminal.get("records")) is not int
        or terminal["records"] != len(samples)
        or not roles
        or terminal["rounds"] * len(roles) != len(samples)
    ):
        raise ValueError("Runtime collector terminal status/counts are incomplete")
    expected = {f"{number:04d}-{role}.stdout" for number in range(terminal["rounds"]) for role in roles}
    if {sample["stdout"] for sample in samples} != expected:
        raise ValueError("Runtime collector has missing or duplicated round/role evidence")


def validate_runtime(directory: Path) -> dict:
    root = directory / "evidence/runtime-affinity"
    metadata = json.loads((root / "metadata.json").read_text())
    containers = json.loads((directory / "containers.json").read_text())
    roles = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in containers}
    if metadata["containers"] != {r: c["Id"] for r, c in roles.items()} or set(metadata["cpus"]) != set(
        roles
    ):
        raise ValueError("Runtime observer role identities differ from the phase")
    for role, container in roles.items():
        if cpu_list(container["HostConfig"]["CpusetCpus"]) != {metadata["cpus"][role]}:
            raise ValueError("Runtime observer CPU assignment differs from inspected containers")
        mounts = [m for m in container["Mounts"] if m["Destination"] == PROBE]
        if (
            len(mounts) != 1
            or mounts[0]["RW"] is not False
            or mounts[0]["Source"] != metadata["mount_source"]
        ):
            raise ValueError("Task observer is not the recorded read-only native mount")
    build = json.loads((directory / "evidence/task-affinity-build.json").read_text())
    binary = directory / "evidence/task-affinity"
    if (
        digest(binary) != build["binary_sha256"]
        or digest(directory / "evidence/task-affinity.c") != build["source_sha256"]
    ):
        raise ValueError("Runtime observer binary/source hash mismatch")
    static_x86_64(binary)
    if digest(directory / "evidence/task-affinity-compiler.log") != build["compiler_log_sha256"]:
        raise ValueError("Task observer compiler provenance changed")
    image_file = directory / "evidence/task-affinity-toolchain-image.json"
    if digest(image_file) != build["toolchain_image_sha256"]:
        raise ValueError("Task observer toolchain image evidence changed")
    image = json.loads(image_file.read_text())
    if (
        len(image) != 1
        or image[0]["Architecture"] != "amd64"
        or image[0]["Os"] != "linux"
        or build["image"] not in image[0]["RepoDigests"]
    ):
        raise ValueError("Task observer toolchain differs from its pinned image")
    results = {
        s: json.loads((directory / "events" / s / "result.json").read_text())
        for s in ("benign", "attack")
        if (directory / "events" / s / "result.json").exists()
    }
    specs = {s: json.loads((directory / "events" / s / "command.json").read_text()) for s in results}
    if not results or any(r["status"] != "completed" or r["returncode"] != 0 for r in results.values()):
        raise ValueError("Runtime coverage requires completed native streams")
    start = round(max(r["start_wall"] for r in results.values()) * 1e9)
    end = round(
        min(
            r["start_wall"] + int(specs[s]["command"][specs[s]["command"].index("-l") + 1])
            for s, r in results.items()
        )
        * 1e9
    )
    counts = {r: 0 for r in roles}
    process_counts = {s: 0 for s in results}
    helper_cpu = {r: 0 for r in roles}
    previous = {}
    seen = set()
    offsets = [
        (r[k + "_wall"] - r[k + "_monotonic"]) * 1e9 for r in results.values() for k in ("start", "end")
    ]
    for line in (root / "samples.jsonl").read_text().splitlines():
        record = json.loads(line)
        role = record["role"]
        if record["stdout"] in seen or Path(record["stdout"]).name != record["stdout"]:
            raise ValueError("Duplicated/escaping runtime task census")
        seen.add(record["stdout"])
        if record["status"] != "completed" or record["container_id"] != metadata["containers"][role]:
            raise ValueError("Failed/foreign runtime task census")
        payload = (root / record["stdout"]).read_bytes()
        if hashlib.sha256(payload).hexdigest() != record["stdout_sha256"]:
            raise ValueError("Runtime task census hash mismatch")
        data = census(payload.decode(), metadata["cpus"][role])
        if digest(root / record["stderr"]) != record["stderr_sha256"]:
            raise ValueError("Task census stderr provenance changed")
        offsets.extend(data[k + "_wall_ns"] - data[k + "_monotonic_ns"] for k in ("start", "end"))
        if max(offsets) - min(offsets) > 5_000_000:
            raise ValueError("Runtime task and native generator clocks disagree")
        if data["start_monotonic_ns"] < previous.get(role, 0):
            raise ValueError("Runtime censuses are reordered")
        previous[role] = data["end_monotonic_ns"]
        if record["stage"] != "active":
            continue
        helper_cpu[role] += data["helper_cpu_ns"]
        if data["vanished_tasks"] or not start <= data["start_wall_ns"] <= data["end_wall_ns"] <= end:
            continue
        counts[role] += 1
        for stream, result in results.items():
            if role != ("client" if stream == "benign" else "attack-client"):
                continue
            if any(t["pid"] == result["child_pid"] and t["name"] == "dnsperf" for t in data["tasks"]):
                process_counts[stream] += 1
    if any(v < 2 for v in counts.values()) or any(v < 2 for v in process_counts.values()):
        raise ValueError("Insufficient complete in-send-window runtime task evidence")
    return {
        "status": "passed",
        "in_common_send_window_samples": counts,
        "native_dnsperf_samples": process_counts,
        "observer_self_cpu_ns": helper_cpu,
        "common_send_start_ns": start,
        "common_send_end_ns": end,
        "coverage": "all observed task masks; at least two complete native censuses per role in send window",
        "overhead": "included in role CPU; self CPU omits exec, supervisory and final output costs",
        "continuous_affinity": "not-established",
        "capacity_calibration": "not-established",
        "campaign_valid": False,
    }
