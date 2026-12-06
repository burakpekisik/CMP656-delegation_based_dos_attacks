"""Build the read-only static task observer with the pinned original dnssim toolchain."""

import hashlib
import json
import os
import struct
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import ProjectConfig, load_upstream_config
from dns_mitigation_lab.lab.smoke import LabError, _checked, _run

FLAGS = [
    "-v",
    "-std=c99",
    "-O2",
    "-static",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-o",
    "/build/task-affinity",
    "/build/task-affinity.c",
    "-lrt",
]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def static_x86_64(path: Path) -> None:
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != 62:
        raise LabError("Task observer must be a Linux x86-64 ELF executable")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    if size != 56 or not 1 <= count <= 128 or offset + size * count > len(data):
        raise LabError("Task observer has an invalid ELF program header table")
    if any(struct.unpack_from("<I", data, offset + i * size)[0] == 3 for i in range(count)):
        raise LabError("Task observer unexpectedly needs a dynamic interpreter")


def build_task_probe(project: ProjectConfig) -> dict:
    source = project.root / "lab/task-affinity.c"
    image = load_upstream_config(project)["image"]
    key = hashlib.sha256(
        json.dumps({"source": digest(source), "image": image, "flags": FLAGS}, sort_keys=True).encode()
    ).hexdigest()
    cache = project.root / ".tmp/runtime-probes"
    cache.mkdir(parents=True, exist_ok=True)
    for manifest in sorted(cache.glob("*/manifest.json")):
        data = json.loads(manifest.read_text())
        if data.get("key") == key and data.get("status") == "completed" and data.get("schema_version") == 1:
            binary = manifest.parent / "task-affinity"
            if digest(binary) != data["binary_sha256"] or digest(
                manifest.parent / "task-affinity.c"
            ) != digest(source):
                raise LabError("Cached task observer bytes changed")
            if (
                digest(manifest.parent / "compiler.log") != data["compiler_log_sha256"]
                or digest(manifest.parent / "toolchain-image.json") != data["toolchain_image_sha256"]
            ):
                raise LabError("Cached task observer compiler provenance changed")
            static_x86_64(binary)
            return {**data, "binary": str(binary), "build_directory": str(manifest.parent)}
    directory = cache / (key[:12] + "-" + uuid4().hex[:8])
    directory.mkdir()
    (directory / "task-affinity.c").write_bytes(source.read_bytes())
    name = "cmp656-probe-build-" + uuid4().hex[:10]
    data = {
        "schema_version": 1,
        "key": key,
        "source_sha256": digest(source),
        "image": image,
        "compiler": "gcc",
        "flags": FLAGS,
        "status": "failed",
    }
    try:
        (directory / "toolchain-image.json").write_text(_checked(["docker", "image", "inspect", image]))
        result = _run(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "--name",
                name,
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--mount",
                f"type=bind,src={directory},dst=/build",
                "--entrypoint",
                "gcc",
                image,
                *FLAGS,
            ],
            timeout=60,
        )
        (directory / "compiler.log").write_text(result.stdout + result.stderr)
        if result.returncode:
            raise LabError("Pinned static observer compilation failed; compiler evidence retained")
        binary = directory / "task-affinity"
        static_x86_64(binary)
        if digest(source) != digest(directory / "task-affinity.c"):
            raise LabError("Task observer source changed during compilation")
        data.update(
            status="completed",
            binary_sha256=digest(binary),
            compiler_log_sha256=digest(directory / "compiler.log"),
            toolchain_image_sha256=digest(directory / "toolchain-image.json"),
        )
        return {**data, "binary": str(binary), "build_directory": str(directory)}
    finally:
        (directory / "manifest.json").write_text(json.dumps(data, indent=2) + "\n")
        cleanup = _run(["docker", "rm", "-f", name], timeout=10)
        if cleanup.returncode and "no such container" not in cleanup.stderr.lower():
            raise LabError("Cannot clean up task observer build container")
