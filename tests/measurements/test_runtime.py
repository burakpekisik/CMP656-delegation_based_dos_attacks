"""Task census coverage, observer overhead and send-window associations use explicit native evidence."""

import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dns_mitigation_lab.measurements import runtime as module
from dns_mitigation_lab.measurements.runtime import census, validate_runtime, validate_runtime_completion


def frame(cpu=0, stamp=1001):
    return {
        "schema_version": 1,
        "helper_pid": 99,
        "helper_cpus": str(cpu),
        "start_wall_ns": int(stamp * 1e9),
        "end_wall_ns": int(stamp * 1e9) + 1000000,
        "start_monotonic_ns": int((stamp - 900) * 1e9),
        "end_monotonic_ns": int((stamp - 900) * 1e9) + 1000000,
        "helper_cpu_ns": 1000,
        "vanished_tasks": 0,
        "read_errors": 0,
        "tasks": [
            {"pid": 1, "tid": 1, "name": "init", "allowed": str(cpu)},
            {"pid": 20, "tid": 20, "name": "dnsperf", "allowed": str(cpu)},
        ],
    }


@pytest.mark.parametrize(
    "change", [None, "mask", "helper", "missing-init", "duplicate", "error", "clock", "zero-clock"]
)
def test_native_census_requires_all_observed_tasks_and_clock_coverage(change):
    data = frame()
    if change == "mask":
        data["tasks"][1]["allowed"] = "0-1"
    elif change == "helper":
        data["helper_cpus"] = "1"
    elif change == "missing-init":
        data["tasks"].pop(0)
    elif change == "duplicate":
        data["tasks"].append(copy.copy(data["tasks"][0]))
    elif change == "error":
        data["read_errors"] = 1
    elif change == "clock":
        data["end_wall_ns"] += 10000000
    elif change == "zero-clock":
        data["end_monotonic_ns"] = data["start_monotonic_ns"]
    if change:
        with pytest.raises(ValueError):
            census(json.dumps(data), 0)
    else:
        assert census(json.dumps(data), 0)["helper_cpu_ns"] == 1000


@pytest.mark.parametrize(
    "change", [None, "outside-window", "missing-process", "duplicate", "changed-mask", "binary"]
)
def test_archived_runtime_coverage_requires_actual_processes_in_common_send_window(
    tmp_path, monkeypatch, change
):
    # Binary execution/ELF checking is tested independently; these bytes are never executed.
    monkeypatch.setattr(module, "static_x86_64", lambda _: None)
    evidence = tmp_path / "evidence"
    root = evidence / "runtime-affinity"
    root.mkdir(parents=True)
    roles = ["resolver", "client", "attack-client", "root", "authority", "capture", "sink", "sink-capture"]
    cpus = {r: i * 2 for i, r in enumerate(roles)}
    ids = {r: r + "-container" for r in roles}
    metadata = {"cpus": cpus, "containers": ids, "mount_source": "/original/evidence/task-affinity"}
    (root / "metadata.json").write_text(json.dumps(metadata))
    (tmp_path / "containers.json").write_text(
        json.dumps(
            [
                {
                    "Id": ids[r],
                    "Config": {"Labels": {"com.docker.compose.service": r}},
                    "HostConfig": {"CpusetCpus": str(cpus[r])},
                    "Mounts": [
                        {"Destination": module.PROBE, "Source": metadata["mount_source"], "RW": False}
                    ],
                }
                for r in roles
            ]
        )
    )
    for name, data in [
        ("task-affinity", b"fixture not executed"),
        ("task-affinity.c", b"fixture source"),
        ("task-affinity-compiler.log", b"fixture compiler"),
    ]:
        (evidence / name).write_bytes(data)
    (evidence / "task-affinity-toolchain-image.json").write_text(
        json.dumps([{"Architecture": "amd64", "Os": "linux", "RepoDigests": ["fixture@sha256:source-image"]}])
    )
    build = {
        "image": "fixture@sha256:source-image",
        "toolchain_image_sha256": module.digest(evidence / "task-affinity-toolchain-image.json"),
        "binary_sha256": module.digest(evidence / "task-affinity"),
        "source_sha256": module.digest(evidence / "task-affinity.c"),
        "compiler_log_sha256": module.digest(evidence / "task-affinity-compiler.log"),
    }
    (evidence / "task-affinity-build.json").write_text(json.dumps(build))
    for stream in ["benign", "attack"]:
        folder = tmp_path / "events" / stream
        folder.mkdir(parents=True)
        (folder / "command.json").write_text(json.dumps({"command": ["dnsperf", "-l", "6"]}))
        (folder / "result.json").write_text(
            json.dumps(
                {
                    "status": "completed",
                    "returncode": 0,
                    "child_pid": 20,
                    "start_wall": 1000,
                    "end_wall": 1006,
                    "start_monotonic": 100,
                    "end_monotonic": 106,
                }
            )
        )
    records = []
    for index, stamp in enumerate([1001, 1003]):
        for role in roles:
            data = frame(cpus[role], stamp)
            if change == "outside-window" and role == "resolver":
                data = frame(cpus[role], stamp + 20)
            if change == "missing-process" and role == "client":
                data["tasks"][1]["pid"] = 21
            if change == "changed-mask" and role == "authority":
                data["tasks"][1]["allowed"] = "0-15"
            name = f"{index:04d}-{role}"
            stdout = json.dumps(data)
            (root / (name + ".stdout")).write_text(stdout)
            (root / (name + ".stderr")).write_text("")
            records.append(
                {
                    "status": "completed",
                    "role": role,
                    "stage": "active",
                    "container_id": ids[role],
                    "stdout": name + ".stdout",
                    "stderr": name + ".stderr",
                    "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
                    "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                }
            )
    if change == "duplicate":
        records.append(records[-1])
    if change == "binary":
        (evidence / "task-affinity").write_bytes(b"changed")
    (root / "samples.jsonl").write_text("".join(json.dumps(x) + "\n" for x in records))
    if change:
        with pytest.raises(ValueError):
            validate_runtime(tmp_path)
    else:
        result = validate_runtime(tmp_path)
        assert set(result["in_common_send_window_samples"].values()) == {2}
        assert result["native_dnsperf_samples"] == {"benign": 2, "attack": 2}
        assert not result["campaign_valid"]


@pytest.mark.parametrize(
    "change", [None, "missing", "failed", "error", "records", "rounds", "duplicate", "missing-round"]
)
def test_runtime_terminal_proof_requires_successful_shutdown_and_complete_rounds(tmp_path, change):
    root = tmp_path / "evidence/runtime-affinity"
    root.mkdir(parents=True)
    roles = {"resolver": "r", "client": "c"}
    (root / "metadata.json").write_text(json.dumps({"containers": roles}))
    samples = [{"stdout": f"{i:04d}-{role}.stdout"} for i in range(2) for role in roles]
    terminal = {"status": "completed", "rounds": 2, "records": 4}
    if change == "failed":
        terminal["status"] = "failed"
    elif change == "error":
        terminal["error"] = "collector did not terminate"
    elif change == "records":
        terminal["records"] = 3
    elif change == "rounds":
        terminal["rounds"] = True
    elif change == "duplicate":
        samples[-1] = samples[0]
    elif change == "missing-round":
        samples[-1]["stdout"] = "0002-client.stdout"
    if change != "missing":
        (root / "manifest.json").write_text(json.dumps(terminal))
    (root / "samples.jsonl").write_text("".join(json.dumps(s) + "\n" for s in samples))
    if change:
        with pytest.raises((ValueError, FileNotFoundError)):
            validate_runtime_completion(tmp_path)
    else:
        assert validate_runtime_completion(tmp_path) is None


@pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("gcc"), reason="Optional Linux/GCC native observer smoke"
)
def test_c_observer_reads_real_tasks_and_excludes_its_own_process(tmp_path):
    source = Path(__file__).resolve().parents[2] / "lab/task-affinity.c"
    binary = tmp_path / "probe"
    subprocess.run(
        ["gcc", "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary), "-lrt"],
        check=True,
        capture_output=True,
    )
    result = subprocess.run([str(binary)], check=True, capture_output=True, text=True)
    data = json.loads(result.stdout)
    assert any(t["pid"] == 1 for t in data["tasks"])
    assert all(t["pid"] != data["helper_pid"] for t in data["tasks"])
    assert data["helper_cpu_ns"] > 0 and data["end_monotonic_ns"] > data["start_monotonic_ns"]
    assert data["read_errors"] == 0
