"""Each collector is stopped independently, including after native workload failure."""

import json

import pytest

from dns_mitigation_lab.experiments.observations import observe_streams
from dns_mitigation_lab.lab.smoke import LabError


@pytest.mark.parametrize("failure", ["stream", "resource", "capture"])
def test_observation_failures_preserve_partial_evidence_and_stop_both_collectors(
    tmp_path, monkeypatch, failure
):
    (tmp_path / "evidence").mkdir()
    operations = []

    class Captures:
        def __init__(self, context):
            pass

        def start(self):
            operations.append("capture-start")

        def stop(self):
            operations.append("capture-stop")
            if failure == "capture":
                raise LabError("Capture shutdown failure")
            return {"fixture": "zero drops"}

    class Resources:
        def __init__(self, *args):
            pass

        def prepare(self):
            operations.append("metadata-prepare")

        def start(self):
            operations.append("resource-start")

        def stop(self):
            operations.append("resource-stop")
            if failure == "resource":
                raise LabError("Resource sample failure")
            return {"fixture": "raw samples"}

    def stream(context):
        operations.append("stream")
        if failure == "stream":
            raise LabError("Native stream failed")
        return {"status": "completed"}

    prefix = "dns_mitigation_lab.experiments.observations."
    monkeypatch.setattr(prefix + "Captures", Captures)
    monkeypatch.setattr(prefix + "ResourceSampler", Resources)
    monkeypatch.setattr(prefix + "run_streams", stream)
    monkeypatch.setattr(prefix + "time.sleep", lambda _: None)
    context = {"summary": {}, "directory": tmp_path, "containers": {}}
    with pytest.raises(LabError):
        observe_streams(context)
    assert operations[-2:] == ["resource-stop", "capture-stop"]
    assert operations[:3] == ["metadata-prepare", "capture-start", "resource-start"]
    data = json.loads((tmp_path / "evidence/observations.json").read_text())
    assert data["status"] == "failed"
    assert data["outstanding_work_drain"] == "not-verified"
    if failure != "stream":
        assert context["summary"]["execution"]["status"] == "completed"


def test_client_validation_failure_retains_successful_collectors_and_invalid_validation(
    tmp_path, monkeypatch
):
    from dns_mitigation_lab.measurements.dnsperf import MeasurementError

    (tmp_path / "evidence").mkdir()

    class Collector:
        def __init__(self, *args):
            pass

        def prepare(self):
            pass

        def start(self):
            pass

        def stop(self):
            return {"status": "completed"}

    def invalid(*args):
        raise MeasurementError("Native/wire counts disagree")

    prefix = "dns_mitigation_lab.experiments.observations."
    monkeypatch.setattr(prefix + "Captures", Collector)
    monkeypatch.setattr(prefix + "ResourceSampler", Collector)
    monkeypatch.setattr(prefix + "run_streams", lambda _: {"status": "completed"})
    monkeypatch.setattr(prefix + "time.sleep", lambda _: None)
    monkeypatch.setattr(prefix + "analyze_client", invalid)
    context = {
        "summary": {},
        "directory": tmp_path,
        "containers": {},
        "addresses": {"client": "172.30.56.5", "resolver": "172.30.56.4"},
    }
    with pytest.raises(LabError, match="Client measurement validation failed"):
        observe_streams(context)
    assert json.loads((tmp_path / "evidence/observations.json").read_text())["status"] == "completed"
    data = json.loads((tmp_path / "evidence/client-validation.json").read_text())
    assert data["status"] == "invalid" and not data["campaign_valid"]
    assert "sent" not in data


def test_client_only_check_records_resource_omission_without_constructing_a_sampler(tmp_path, monkeypatch):
    from dns_mitigation_lab.experiments.observations import observe_client_streams

    (tmp_path / "evidence").mkdir()

    class Captures:
        def __init__(self, *args):
            pass

        def start(self):
            pass

        def stop(self):
            return {"resolver": {"status": "completed"}}

    def forbidden(*args):
        raise AssertionError("Client check must not create a resource sampler")

    prefix = "dns_mitigation_lab.experiments.observations."
    monkeypatch.setattr(prefix + "Captures", Captures)
    monkeypatch.setattr(prefix + "ResourceSampler", forbidden)
    monkeypatch.setattr(prefix + "run_streams", lambda _: {"status": "completed"})
    monkeypatch.setattr(prefix + "time.sleep", lambda _: None)
    monkeypatch.setattr(
        prefix + "analyze_client",
        lambda *a: {"status": "validated-bounded-client-observations", "campaign_valid": False},
    )
    context = {
        "summary": {},
        "directory": tmp_path,
        "containers": {},
        "addresses": {"client": "172.30.56.5", "resolver": "172.30.56.4"},
    }
    assert observe_client_streams(context)["status"] == "completed"
    result = json.loads((tmp_path / "evidence/observations.json").read_text())
    assert result["resources"]["status"] == "not-requested"
    assert "roles" not in result["resources"]
    assert not context["summary"]["client_validation"]["campaign_valid"]
