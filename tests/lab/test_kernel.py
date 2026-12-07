"""Native sink parameters keep exact units, identity and outside-window evidence."""

import copy
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from dns_mitigation_lab.lab import kernel as module
from dns_mitigation_lab.lab.smoke import LabError


def native():
    return {
        "status": "completed",
        "cpus": [12],
        "hostname": "owned-sink",
        "kernel": "synthetic-kernel",
        "python_version": "3.6 synthetic",
        "pid": 42,
        "net_namespace": "net:[1234]",
        "pid_namespace": "pid:[5678]",
        "start_wall": 1000.05,
        "end_wall": 1000.051,
        "start_monotonic": 50.05,
        "end_monotonic": 50.051,
        "settings": {
            "icmp_ratelimit": "1000\n",
            "icmp_ratemask": "6168\n",
            "icmp_msgs_per_sec": "1000\n",
            "icmp_msgs_burst": "50\n",
        },
    }


def rpc():
    return {"start_wall": 1000.0, "end_wall": 1000.2, "start_monotonic": 50.0, "end_monotonic": 50.2}


@pytest.mark.parametrize(
    "change",
    [
        None,
        "zero",
        "cpu",
        "bool-cpu",
        "hostname",
        "namespace",
        "missing",
        "negative",
        "numeric",
        "nan",
        "clock",
        "outside",
        "failed",
        "python",
    ],
)
def test_probe_retains_native_parameters_and_rejects_incomplete_or_foreign_evidence(change):
    data = native()
    if change == "zero":
        data["settings"]["icmp_ratelimit"] = "0\n"
    elif change == "cpu":
        data["cpus"] = [12, 14]
    elif change == "bool-cpu":
        data["cpus"] = [True]
    elif change == "hostname":
        data["hostname"] = "foreign"
    elif change == "namespace":
        data["net_namespace"] = "net:[unknown]"
    elif change == "missing":
        data["settings"].pop("icmp_ratemask")
    elif change == "negative":
        data["settings"]["icmp_msgs_burst"] = "-1\n"
    elif change == "numeric":
        data["settings"]["icmp_msgs_burst"] = 50
    elif change == "nan":
        data["start_wall"] = float("nan")
    elif change == "clock":
        data["end_wall"] += 1
    elif change == "outside":
        data.update(start_wall=1001, end_wall=1001.001, start_monotonic=51, end_monotonic=51.001)
    elif change == "failed":
        data["status"] = "failed"
    elif change == "python":
        data["python_version"] = None
    if change in (None, "zero"):
        result = module.parse_probe(data, 12, "owned-sink", rpc())
        assert result["values"]["icmp_ratelimit"] == (0 if change else 1000)
        assert result["destination_unreachable_type_in_mask"]
        result["units"]["icmp_ratemask"] = "caller mutation"
        assert module.ICMP_UNITS["icmp_ratemask"] == "ICMP type bitmap"
    else:
        with pytest.raises(ValueError):
            module.parse_probe(data, 12, "owned-sink", rpc())


@pytest.fixture
def phase_archive(tmp_path, monkeypatch):
    container = {
        "Id": "owned-sink-id",
        "Config": {
            "Hostname": "owned-sink",
            "Image": "fixture@sha256:original",
            "Labels": {"com.docker.compose.service": "sink"},
        },
        "HostConfig": {"CpusetCpus": "12"},
    }
    capture = {
        "Id": "owned-capture-id",
        "Config": {"Labels": {"com.docker.compose.service": "sink-capture"}},
        "HostConfig": {"NetworkMode": "container:owned-sink-id"},
    }

    def checked(command, **kwargs):
        assert command == ["docker", "exec", container["Id"], "python3", "-c", module.PROBE]
        data = native()
        data.update(start_wall=time.time(), start_monotonic=time.monotonic())
        time.sleep(0.001)
        data.update(end_wall=time.time(), end_monotonic=time.monotonic())
        return json.dumps(data) + "\n"

    monkeypatch.setattr(module, "_checked", checked)
    record = module.snapshot_sink(container, 12, tmp_path / "sink-kernel")
    end = record["rpc"]["end_monotonic"]
    phase = {
        "sink_kernel": record,
        "placement": {"sink": {"cpu": 12}},
        "cache": {
            "final_reset_coordinator_monotonic_ns": {
                "start": round((end + 0.1) * 1e9),
                "end": round((end + 0.2) * 1e9),
            }
        },
        "native_activity_before": {"commands": [{"start_monotonic_ns": round((end + 0.3) * 1e9)}]},
    }
    (tmp_path / "events/benign").mkdir(parents=True)
    (tmp_path / "events/benign/result.json").write_text(json.dumps({"start_monotonic": end + 1}))
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence/resources.engine.json").write_text(
        json.dumps({"accounting_host": {"KernelVersion": "synthetic-kernel"}})
    )
    (tmp_path / "evidence/resources.jsonl").write_text(
        json.dumps({"request_start_monotonic": end + 0.5}) + "\n"
    )
    return tmp_path, phase, [container, capture]


@pytest.mark.parametrize(
    "change",
    [None, "hash", "container", "capture", "reset", "stream", "resources", "engine", "summary", "image"],
)
def test_offline_sink_proof_joins_native_role_image_clocks_and_measurement_cutoff(phase_archive, change):
    directory, phase, containers = phase_archive
    if change == "hash":
        (directory / "sink-kernel/01.stdout").write_text("{}")
    elif change == "container":
        containers[0]["Id"] = "foreign-id"
    elif change == "capture":
        containers[1]["HostConfig"]["NetworkMode"] = "bridge"
    elif change == "reset":
        phase["cache"]["final_reset_coordinator_monotonic_ns"]["start"] = 0
    elif change == "stream":
        (directory / "events/benign/result.json").write_text(json.dumps({"start_monotonic": 0}))
    elif change == "resources":
        (directory / "evidence/resources.jsonl").write_text("")
    elif change == "engine":
        (directory / "evidence/resources.engine.json").write_text(
            json.dumps({"accounting_host": {"KernelVersion": "foreign"}})
        )
    elif change == "summary":
        phase["sink_kernel"] = copy.deepcopy(phase["sink_kernel"])
        phase["sink_kernel"]["observation"]["values"]["icmp_msgs_burst"] = 99
    if change is None:
        proof = module.verify_sink(directory, phase, containers, upstream_image="fixture@sha256:original")
        assert proof["before_final_reset"] and proof["engine_kernel_corroboration"] == "passed"
    else:
        with pytest.raises(ValueError):
            module.verify_sink(
                directory,
                phase,
                containers,
                upstream_image="foreign" if change == "image" else "fixture@sha256:original",
            )


def test_client_only_kernel_check_does_not_require_or_invent_resource_evidence(phase_archive):
    directory, phase, containers = phase_archive
    for path in (directory / "evidence").iterdir():
        path.unlink()
    proof = module.verify_sink(directory, phase, containers, resources_requested=False)
    assert proof["engine_kernel_corroboration"] == "not-requested"


def test_native_read_failure_keeps_failed_terminal_evidence(tmp_path, monkeypatch):
    container = {"Id": "owned", "Config": {"Image": "fixture"}}

    def failed(*a, **k):
        raise LabError("native read timeout")

    monkeypatch.setattr(module, "_checked", failed)
    with pytest.raises(LabError, match="timeout"):
        module.snapshot_sink(container, 12, tmp_path / "failed")
    result = json.loads((tmp_path / "failed/manifest.json").read_text())
    assert result["status"] == "failed" and "timeout" in result["error"]


@pytest.mark.skipif(
    not Path("/proc/sys/net/ipv4/icmp_ratelimit").is_file() or not hasattr(os, "sched_getaffinity"),
    reason="Linux read-only /proc probe",
)
def test_native_read_only_probe_runs_without_docker_or_dns():
    cpu = min(os.sched_getaffinity(0))
    bracket = {"start_wall": time.time(), "start_monotonic": time.monotonic()}
    result = subprocess.run(
        [sys.executable, "-c", module.PROBE],
        capture_output=True,
        text=True,
        check=True,
        preexec_fn=lambda: os.sched_setaffinity(0, {cpu}),
    )
    bracket.update(end_wall=time.time(), end_monotonic=time.monotonic())
    data = json.loads(result.stdout)
    observed = module.parse_probe(data, cpu, os.uname().nodename, bracket)
    assert set(observed["values"]) == set(module.ICMP_SETTINGS)


@pytest.mark.parametrize("change", [None, "legacy", "missing", "kernel", "value", "reset"])
def test_paired_settings_keep_fresh_namespaces_separate_but_require_equal_observed_conditions(change):
    if change == "legacy":
        assert module.paired_sink_settings([{}, {}]) is None
        return
    first = {**module.parse_probe(native(), 12, "owned-sink", rpc()), "before_final_reset": True}
    second = copy.deepcopy(first)
    second["net_namespace"] = "net:[9999]"
    if change == "kernel":
        second["kernel"] = "different"
    elif change == "value":
        second["values"]["icmp_msgs_per_sec"] = 2000
    elif change == "reset":
        second["before_final_reset"] = False
    phases = [{"sink_kernel": first}, {} if change == "missing" else {"sink_kernel": second}]
    if change is None:
        assert module.paired_sink_settings(phases)["status"] == "passed"
    else:
        with pytest.raises(ValueError):
            module.paired_sink_settings(phases)


def test_loopback_topology_probe_reads_the_shared_resolver_namespace_without_a_hostname_bind():
    data = native()
    data["hostname"] = "capture-shares-resolver-network"
    observed = module.parse_probe(data, 12, None, rpc())
    assert observed["status"] == "passed" and observed["net_namespace"] == "net:[1234]"
    assert module.KERNELS["loopback"]["observer"] == "capture"
    assert module.KERNELS["loopback"]["owner"] == "resolver"
    with pytest.raises(ValueError):
        module.parse_probe(data, 12, "owned-sink", rpc())
