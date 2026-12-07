"""Manage native tcpdump in the lab's reserved observation roles and preserve shutdown proof."""

from __future__ import annotations

import hashlib
import json

from dns_mitigation_lab.experiments.streams import _wait
from dns_mitigation_lab.lab.loopback import capture_stats
from dns_mitigation_lab.lab.smoke import LabError, _checked
from dns_mitigation_lab.measurements.pcap import read_pcap

CAPTURE_RUNNER = r"""
import json, os, signal, subprocess, sys, time
base, label, cpu = sys.argv[1:4]
buffer_kib = sys.argv[4] if len(sys.argv) > 4 else '65536'
watchdog = float(sys.argv[5]) if len(sys.argv) > 5 else 90.0
child = None
result = {'status': 'failed'}
def save(name, data):
    path = base + '/' + label + '-' + name + '.json'
    with open(path + '.tmp', 'w') as f: json.dump(data, f, indent=2)
    os.rename(path + '.tmp', path)
def interrupt(sig, frame): raise KeyboardInterrupt()
signal.signal(signal.SIGTERM, interrupt)
signal.signal(signal.SIGINT, interrupt)
try:
    if sorted(os.sched_getaffinity(0)) != [int(cpu)]: raise RuntimeError('Observer CPU affinity mismatch')
    command = ['tcpdump', '-i', 'any', '--immediate-mode', '-U', '-s', '0', '-B', buffer_kib,
               '-w', base + '/' + label + '.pcap', 'ip']
    result.update(command=command, start_monotonic=time.monotonic(), start_wall=time.time())
    with open(base + '/' + label + '.log', 'w') as log:
        child = subprocess.Popen(command, stdout=log, stderr=log)
        result['child_pid'] = child.pid
        result['child_cpus'] = sorted(os.sched_getaffinity(child.pid))
        deadline = time.monotonic() + 8
        while True:
            if child.poll() is not None: raise RuntimeError('tcpdump exited before ready')
            with open(base + '/' + label + '.log') as f: text = f.read()
            if 'listening on any' in text: break
            if time.monotonic() >= deadline: raise RuntimeError('tcpdump readiness timed out')
            time.sleep(.02)
        save('ready', {'pid': child.pid, 'cpus': result['child_cpus'], 'wall': time.time()})
        deadline = time.monotonic() + watchdog
        while not os.path.exists(base + '/capture.stop'):
            if child.poll() is not None: raise RuntimeError('tcpdump exited before requested stop')
            if time.monotonic() >= deadline: raise RuntimeError('tcpdump watchdog exceeded')
            time.sleep(.02)
        child.send_signal(signal.SIGINT)
        child.wait(timeout=5)
        result.update(returncode=child.returncode, status='completed' if child.returncode == 0 else 'failed')
except BaseException as exc:
    result.update(error=str(exc) or 'Interrupted')
finally:
    if child is not None and child.poll() is None:
        child.send_signal(signal.SIGINT)
        try: child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)
    result.update(end_monotonic=time.monotonic(), end_wall=time.time())
    save('result', result)
"""


class Captures:
    def __init__(self, context: dict):
        self.context = context
        self.output = context["directory"] / "evidence"
        self.roles = {
            "capture": ("resolver", "resolver"),
            "sink-capture": ("sink", "sink"),
            "client": ("client", "benign"),
        }
        # The original-loopback topology has no sink; the resolver capture ('-i any') observes
        # both the lab interface and the resolver namespace's loopback in one pcap.
        if "sink-capture" not in context["containers"]:
            del self.roles["sink-capture"]
        self.started = []

    def start(self):
        containers = self.context["containers"]
        for role, (target, label) in self.roles.items():
            observer = containers[role]
            if (
                role != target
                and observer["HostConfig"]["NetworkMode"] != "container:" + containers[target]["Id"]
            ):
                raise LabError("Capture role does not share the declared observation namespace")
            cpu = self.context["placement"][role]["cpu"]
            _checked(
                [
                    "docker",
                    "exec",
                    "-d",
                    observer["Id"],
                    "python3",
                    "-c",
                    CAPTURE_RUNNER,
                    "/evidence",
                    label,
                    str(cpu),
                    "8192" if label == "benign" else "65536",
                    # Longer sensitivity windows outlast the historical 90 s guard.
                    str(max(90, (self.context.get("phase") or {}).get("duration_seconds", 10) + 60)),
                ],
                env=self.context["env"],
                timeout=15,
            )
            self.started.append(role)
        _wait([self.output / (label + "-ready.json") for _, label in self.roles.values()], 12)
        for role, (_, label) in self.roles.items():
            ready = json.loads((self.output / (label + "-ready.json")).read_text())
            if ready["cpus"] != [self.context["placement"][role]["cpu"]]:
                raise LabError("Native tcpdump task affinity mismatch")

    def stop(self) -> dict:
        (self.output / "capture.stop").touch()
        _wait([self.output / (self.roles[r][1] + "-result.json") for r in self.started], 10)
        result = {}
        for role in self.started:
            _, label = self.roles[role]
            data = json.loads((self.output / (label + "-result.json")).read_text())
            if data.get("status") != "completed" or data.get("returncode") != 0:
                raise LabError("Native tcpdump failed; raw evidence retained")
            counters = capture_stats(
                (self.output / (label + ".log")).read_text(), allow_empty=label == "sink"
            )
            pcap = self.output / (label + ".pcap")
            records = sum(1 for _ in read_pcap(pcap))
            if records != counters["captured"]:
                raise LabError("PCAP records differ from native tcpdump shutdown counters")
            with pcap.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            result[label] = {
                "counters": counters,
                "sha256": digest,
                "bytes": pcap.stat().st_size,
                "process": data,
            }
        return result
