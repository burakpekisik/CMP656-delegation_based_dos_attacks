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
    data = json.loads((tmp_path / "evidence/observations.json").read_text())
    assert data["status"] == "failed"
    assert data["outstanding_work_drain"] == "not-verified"
    if failure != "stream":
        assert context["summary"]["execution"]["status"] == "completed"
