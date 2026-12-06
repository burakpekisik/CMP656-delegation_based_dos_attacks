"""Signed phase joins preserve observing-query/reset ordering and archived signature validity."""

import json

import pytest

from dns_mitigation_lab.measurements import signed as module


@pytest.mark.parametrize(
    "change",
    [None, "anchor", "summary", "probe-order", "reset-order", "activity-order", "expiry", "cpu", "worker"],
)
def test_signed_phase_reconstructs_native_observation_before_reset_not_measured_latency(
    tmp_path, monkeypatch, change
):
    derivation = {"root_ds": "owned-root-ds", "inception": 1000, "expiration": 2000}
    snapshot = {"commands": [{"end_monotonic_ns": 20}], "native": {"worker_pid": 89}}
    proof = {"authenticated": True}
    monkeypatch.setattr(module, "verify_signed_zones", lambda *a: derivation)
    monkeypatch.setattr(module, "verify_snapshot", lambda *a: snapshot)
    monkeypatch.setattr(module, "validate_positive", lambda *a: proof)
    record = {"start_wall": 1100, "end_wall": 1100.01}
    (tmp_path / "dnssec-positive.json").write_text(json.dumps(record))
    phase = {
        "native_dnssec": snapshot,
        "placement": {"client": {"cpu": 2}},
        "dnssec_positive": proof,
        "dnssec_positive_rpc_monotonic_ns": {"start": 21, "end": 22},
        "cache": {"final_reset_coordinator_monotonic_ns": {"start": 40, "end": 50}},
        "native_activity_before": {"commands": [{"start_monotonic_ns": 60}]},
    }
    native = {"dnssec": True, "family": "bind", "lab_root_ds": "owned-root-ds"}
    containers = [
        {"Config": {"Labels": {"com.docker.compose.service": "client"}}, "HostConfig": {"CpusetCpus": "2"}}
    ]
    if change == "anchor":
        native["lab_root_ds"] = "foreign-root-ds"
    elif change == "summary":
        phase["native_dnssec"] = {"commands": []}
    elif change == "probe-order":
        phase["dnssec_positive_rpc_monotonic_ns"]["start"] = 19
    elif change == "reset-order":
        phase["cache"]["final_reset_coordinator_monotonic_ns"]["start"] = 21
    elif change == "activity-order":
        phase["native_activity_before"]["commands"][0]["start_monotonic_ns"] = 49
    elif change == "expiry":
        derivation["expiration"] = 1099
    elif change == "cpu":
        containers[0]["HostConfig"]["CpusetCpus"] = "2-3"
    elif change == "worker":
        native["family"] = "knot"
        (tmp_path / "affinity").mkdir()
        (tmp_path / "affinity/resolver.json").write_text(json.dumps([{"pid": 90, "name": "kresd"}]))
    if change is None:
        result = module.analyze_signed(
            tmp_path, {}, phase, native, {"resolver": "172.30.56.4", "client": "172.30.56.5"}, containers
        )
        assert result["observing_probe_before_final_reset"]
        assert not result["campaign_valid"]
    else:
        with pytest.raises(ValueError):
            module.analyze_signed(
                tmp_path, {}, phase, native, {"resolver": "172.30.56.4", "client": "172.30.56.5"}, containers
            )
