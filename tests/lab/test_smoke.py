"""Benign answer semantics, exact address remapping and failure cleanup."""

import json
import re
import subprocess
from pathlib import Path

import pytest

from dns_mitigation_lab.config import ConfigError, load_config, load_upstream_config
from dns_mitigation_lab.lab.smoke import LabError, remap_zone, smoke, valid_answer


def test_zone_remapping_preserves_benign_answers():
    text = "root A 127.0.0.2\nns A 127.0.0.200\nfirewall A 127.0.0.207\nwild A 127.0.0.212\n"
    assert remap_zone(text, "172.30.56.2", "172.30.56.3") == (
        "root A 172.30.56.2\nns A 172.30.56.3\nfirewall A 127.0.0.207\nwild A 127.0.0.212\n"
    )


@pytest.mark.parametrize(
    "status,ip,flags,expected",
    [
        ("NOERROR", "127.0.0.207", "qr rd ra", True),
        ("SERVFAIL", "127.0.0.207", "qr rd ra", False),
        ("NOERROR", "127.0.0.212", "qr rd ra", False),
        ("NOERROR", "127.0.0.207", "qr aa", False),
    ],
)
def test_benign_success_requires_expected_recursive_answer(status, ip, flags, expected):
    output = f";; status: {status}, id: 1\n;; flags: {flags};\nfirewall.home.lan. 86400 IN A {ip}\n"
    assert valid_answer(output) is expected


def test_mutable_image_tag_is_rejected(project: Path):
    path = project / "configs/upstream.toml"
    text = path.read_text()
    path.write_text(re.sub(r'image = ".*"', 'image = "shanist/dnssim:latest"', text))
    with pytest.raises(ConfigError, match="digest-pinned"):
        load_upstream_config(load_config(project))


@pytest.mark.parametrize("logs_timeout", [False, True])
def test_failed_start_preserves_evidence_and_attempts_cleanup(project: Path, monkeypatch, logs_timeout):
    (project / "lab").mkdir()
    (project / "lab/compose.yaml").write_text("services: {}\n")
    source = project / "source"
    for path in (source / "nsd_root/net.forward", source / "nsd_attack/home.lan.forward"):
        path.parent.mkdir(parents=True)
        path.write_text("ns IN A 127.0.0.200\n")
    monkeypatch.setattr("dns_mitigation_lab.lab.smoke._source", lambda *_: source)
    commands = []

    def run(args, **kwargs):
        commands.append(args)
        if args[-1] == "json":
            return subprocess.CompletedProcess(args, 0, "{}", "")
        if args[-2:] == ["up", "-d"]:
            return subprocess.CompletedProcess(args, 1, "", "Simulated startup failure")
        if logs_timeout and args[-2:] == ["logs", "--no-color"]:
            raise subprocess.TimeoutExpired(args, 60)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(LabError, match="Simulated startup failure"):
        smoke(load_config(project))
    assert any("down" in command for command in commands)
    (manifest,) = (project / "data/smoke/raw").glob("*/summary.json")
    summary = json.loads(manifest.read_text())
    assert summary["status"] == "failed"
    assert summary["cleanup"] == "completed"
    assert "Simulated startup failure" in summary["error"]
