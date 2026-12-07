"""Bounded native dnsperf streams with a shared Docker-host monotonic start gate."""

from __future__ import annotations

import json
import time
from pathlib import Path

from dns_mitigation_lab.lab.smoke import LabError, _checked, _run
from dns_mitigation_lab.workloads.pacing import QUERY_TIMEOUT_SECONDS, stream_limit

# Runs inside the older Python supplied by the pinned dnssim image, not the project interpreter.
RUNNER = r"""
import json, os, signal, subprocess, sys, time
base, stream = sys.argv[1:]
folder = base + '/' + stream
child = None
result = {'status': 'failed', 'stream': stream}
def save(name, data):
    path = folder + '/' + name + '.json'
    with open(path + '.tmp', 'w') as f: json.dump(data, f, indent=2)
    os.rename(path + '.tmp', path)
def interrupt(sig, frame): raise KeyboardInterrupt()
signal.signal(signal.SIGTERM, interrupt)
signal.signal(signal.SIGINT, interrupt)
try:
    with open(folder + '/command.json') as f: spec = json.load(f)
    allowed = sorted(os.sched_getaffinity(0))
    if allowed != [spec['cpu']]: raise RuntimeError('Runner has unexpected CPU affinity')
    save('ready', {'pid': os.getpid(), 'cpu': allowed, 'monotonic': time.monotonic(), 'wall': time.time()})
    deadline = time.monotonic() + 20
    while not os.path.exists(base + '/gate.json'):
        if os.path.exists(base + '/cancel'): raise KeyboardInterrupt()
        if time.monotonic() >= deadline: raise RuntimeError('Start gate timed out')
        time.sleep(.01)
    with open(base + '/gate.json') as f: gate = json.load(f)
    seen = time.monotonic()
    target = seen + gate['lead_seconds']
    result.update(gate_seen_monotonic=seen, scheduled_start_monotonic=target)
    while time.monotonic() < target:
        if os.path.exists(base + '/cancel'): raise KeyboardInterrupt()
        time.sleep(.001)
    result.update(command=spec['command'], start_monotonic=time.monotonic(), start_wall=time.time())
    with open(folder + '/stdout.txt', 'w') as out, open(folder + '/stderr.txt', 'w') as err:
        child = subprocess.Popen(spec['command'], stdout=out, stderr=err)
        result['child_pid'] = child.pid
        result['child_cpus'] = sorted(os.sched_getaffinity(child.pid))
        deadline = time.monotonic() + spec['deadline_seconds']
        while child.poll() is None:
            if os.path.exists(base + '/cancel'): raise KeyboardInterrupt()
            if time.monotonic() >= deadline: raise RuntimeError('Native dnsperf exceeded its deadline')
            time.sleep(.01)
        result.update(returncode=child.returncode, status='completed' if child.returncode == 0 else 'failed')
except BaseException as exc:
    result.update(status='cancelled' if isinstance(exc, KeyboardInterrupt) else 'failed',
                  error=str(exc) or 'Interrupted')
finally:
    if child is not None and child.poll() is None:
        child.terminate()
        try: child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)
    result.update(end_monotonic=time.monotonic(), end_wall=time.time())
    save('result', result)
"""


def command(
    resolver_ip: str, stream: str, qps: int, duration: int, *, calibration: bool = False, passes: int = 1
) -> list[str]:
    outstanding = stream_limit(stream, qps, duration, calibration=calibration, passes=passes)
    return [
        "dnsperf",
        "-f",
        "inet",
        "-m",
        "udp",
        "-s",
        resolver_ip,
        "-d",
        "/workload/" + stream + ".txt",
        "-c",
        "1",
        "-T",
        "1",
        "-q",
        str(outstanding),
        "-Q",
        str(qps),
        "-l",
        str(duration),
        "-t",
        str(QUERY_TIMEOUT_SECONDS),
        "-v",
        "-S",
        "1",
    ] + (["-n", "1"] if calibration else [])


def overlap(results: dict[str, dict], duration: int, *, start_at: float | None = None) -> dict:
    for data in results.values():
        if data.get("status") != "completed" or data.get("returncode") != 0:
            raise LabError("Native dnsperf failed; retain stream logs/results")
        if data.get("child_cpus") != data.get("expected_cpus"):
            raise LabError("Native dnsperf affinity does not match the reserved generator core")
        target = data.get("scheduled_start_monotonic", start_at)
        if target is not None and not -0.001 <= data["start_monotonic"] - target <= 0.1:
            raise LabError("Native dnsperf did not honor the shared start gate")
    if len(results) == 1:
        return {"start_skew_seconds": None, "process_overlap_seconds": None}
    skew = max(r["start_monotonic"] for r in results.values()) - min(
        r["start_monotonic"] for r in results.values()
    )
    shared = min(r["end_monotonic"] for r in results.values()) - max(
        r["start_monotonic"] for r in results.values()
    )
    if skew > 0.1 or shared < duration * 0.8:
        raise LabError("Concurrent dnsperf processes did not meet start/overlap bounds")
    return {"start_skew_seconds": skew, "process_overlap_seconds": shared}


def _wait(paths: list[Path], seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while not all(p.exists() for p in paths):
        if time.monotonic() >= deadline:
            raise LabError(
                "Stream lifecycle timed out waiting for " + ", ".join(p.name for p in paths if not p.exists())
            )
        time.sleep(0.02)


def run_streams(context: dict) -> dict:
    """Run one benign baseline or a synchronized pair; caller owns enclosing Compose cleanup."""
    phase, summary = context["phase"], context["summary"]
    directory = context["directory"] / "events"
    directory.mkdir(exist_ok=True)
    streams = {"benign": ("client", phase["benign_qps"])}
    if phase["phase"] == "loaded":
        streams["attack"] = ("attack-client", phase["attack_qps"])
    duration = phase["duration_seconds"]
    env = context["env"]
    results = {}
    issued = set()
    try:
        version = _run(
            ["docker", "exec", context["containers"]["client"]["Id"], "dnsperf", "-h"],
            env=env,
            timeout=15,
        )
        help_text = version.stdout + version.stderr
        (directory / "dnsperf-help.txt").write_text(help_text)
        if version.returncode or "Version 2.11.2" not in help_text:
            raise LabError("Native dnsperf version differs from the audited 2.11.2 binary")
        for stream, (role, qps) in streams.items():
            folder = directory / stream
            folder.mkdir()
            spec = {
                "cpu": context["placement"][role]["cpu"],
                "command": command(
                    context["addresses"]["resolver"],
                    stream,
                    qps,
                    duration,
                    calibration=context.get("calibration", False),
                    passes=phase.get("passes", 1),
                ),
                "deadline_seconds": duration + 7,
            }
            (folder / "command.json").write_text(json.dumps(spec, indent=2) + "\n")
            issued.add(stream)
            _checked(
                [
                    "docker",
                    "exec",
                    "-d",
                    context["containers"][role]["Id"],
                    "python3",
                    "-c",
                    RUNNER,
                    "/events",
                    stream,
                ],
                env=env,
                timeout=15,
            )
        _wait([directory / s / "ready.json" for s in streams], 15)
        if context.get("before_release"):
            context["before_release"]()
        gate = {"lead_seconds": 0.05, "protocol": "atomic-release-with-local-lead"}
        (directory / "gate.tmp").write_text(json.dumps(gate) + "\n")
        (directory / "gate.tmp").rename(directory / "gate.json")
        summary.update(workload_executed=True, generator_state="bounded native dnsperf execution requested")
        _wait([directory / s / "result.json" for s in streams], duration + 12)
        for stream, (role, _) in streams.items():
            results[stream] = json.loads((directory / stream / "result.json").read_text())
            results[stream]["expected_cpus"] = [context["placement"][role]["cpu"]]
        timing = overlap(results, duration)
        timing["scheduled_starts_monotonic"] = {s: r["scheduled_start_monotonic"] for s, r in results.items()}
        timing["gate_protocol"] = gate["protocol"]
        return {
            "status": "completed",
            "streams": results,
            "timing": timing,
            "rate_calibration": "not-established",
            "overlap_evidence": "native process lifetimes; wire timing not yet verified",
            "outstanding_work_drain": "not-verified",
            "benign_valid_answers": "not-verified",
        }
    finally:
        (directory / "cancel").touch()
        # Workers observe cancellation without requiring a shell in resolver images. Compose teardown
        # remains the enclosing lifecycle's fallback if a detached worker never reports its terminal state.
        try:
            _wait([directory / s / "result.json" for s in issued], 5)
        except LabError:
            summary["generator_cleanup"] = "worker confirmation missing; enclosing Compose teardown required"
