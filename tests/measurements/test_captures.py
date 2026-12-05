"""Native capture worker supervision uses harmless stand-ins without network capture in unit CI."""

import json
import os
import subprocess
import sys
import time

import pytest

from dns_mitigation_lab.measurements.captures import CAPTURE_RUNNER


def wait(path):
    deadline = time.monotonic() + 5
    while not path.exists():
        assert time.monotonic() < deadline, path
        time.sleep(0.01)
    return json.loads(path.read_text())


@pytest.mark.parametrize("premature", [False, True])
@pytest.mark.skipif(not hasattr(os, "sched_getaffinity"), reason="Native affinity uses Linux")
def test_capture_supervisor_preserves_graceful_or_premature_exit(tmp_path, premature):
    binary = tmp_path / "tcpdump"
    binary.write_text(
        f"#!{sys.executable}\n"
        + (
            "raise SystemExit(4)\n"
            if premature
            else """import signal,sys,time
with open(sys.argv[sys.argv.index('-w')+1],'wb') as f:f.write(b'fixture capture')
def stop(*_):
 for line in ['3 packets captured','3 packets received by filter','0 packets dropped by kernel']:
  print(line,file=sys.stderr,flush=True)
 raise SystemExit(0)
signal.signal(signal.SIGINT,stop)
print('tcpdump: listening on any',file=sys.stderr,flush=True)
while True:time.sleep(.01)
"""
        )
    )
    binary.chmod(0o755)
    cpu = min(os.sched_getaffinity(0))

    def pin():
        os.sched_setaffinity(0, {cpu})

    process = subprocess.Popen(
        [sys.executable, "-c", CAPTURE_RUNNER, str(tmp_path), "resolver", str(cpu)],
        env={**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]},
        preexec_fn=pin,
    )
    try:
        if not premature:
            ready = wait(tmp_path / "resolver-ready.json")
            assert ready["cpus"] == [cpu]
            (tmp_path / "capture.stop").touch()
        data = wait(tmp_path / "resolver-result.json")
        process.wait(timeout=2)
        assert data["status"] == ("failed" if premature else "completed")
        assert data["command"][-1] == "ip"
        if not premature:
            assert data["returncode"] == 0
            assert "0 packets dropped by kernel" in (tmp_path / "resolver.log").read_text()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=2)
