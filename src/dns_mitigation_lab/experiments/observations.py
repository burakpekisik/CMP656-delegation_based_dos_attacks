"""Bracket bounded native streams with separate raw packet and resource observations."""

import json
import time

from dns_mitigation_lab.experiments.streams import run_streams
from dns_mitigation_lab.lab.smoke import LabError
from dns_mitigation_lab.measurements.captures import Captures
from dns_mitigation_lab.measurements.client import analyze_client
from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.resources import ResourceSampler


def observe_streams(context: dict, *, collect_resources: bool = True) -> dict:
    summary = context["summary"]
    evidence = context["directory"] / "evidence"
    captures = Captures(context)
    resources = (
        ResourceSampler(context["containers"], evidence / "resources.jsonl") if collect_resources else None
    )
    observation = {
        "status": "running",
        "outstanding_work_drain": "not-verified",
        "post_generator_observation_seconds": 2,
        "measurement_validity": "not-established; raw observations only",
    }
    summary["observations"] = observation
    if not collect_resources:
        observation["resources"] = {"status": "not-requested", "purpose": "client-only functional validation"}
    error = None
    execution = None
    try:
        if resources:
            resources.prepare()
            observation["resource_metadata_stage"] = "prepared-before-capture"
        captures.start()
        summary["capture_state"] = "native tcpdump active in resolver and sink namespaces"
        if resources:
            resources.start()
        execution = run_streams(context)
        summary["execution"] = execution
        # A fixed observation interval is not proof that resolver work or retries have drained.
        time.sleep(2)
    except (LabError, OSError, ValueError, KeyboardInterrupt) as exc:
        error = exc
        observation.update(status="failed", error=str(exc) or "Interrupted")
    finally:
        for name, collector in (("resources", resources), ("captures", captures)):
            if collector is None:
                continue
            try:
                observation[name] = collector.stop()
            except (LabError, OSError, ValueError) as exc:
                error = error or exc
                observation.update(status="failed", **{name + "_error": str(exc)})
        if not error:
            observation["status"] = "completed"
        (evidence / "observations.json").write_text(json.dumps(observation, indent=2) + "\n")
    if error:
        raise LabError(f"{str(error) or 'Interrupted'}; observation evidence retained") from error
    try:
        validation = analyze_client(
            context["directory"], context["addresses"]["resolver"], context["addresses"]["client"]
        )
    except (MeasurementError, OSError, ValueError) as exc:
        validation = {"status": "invalid", "campaign_valid": False, "error": str(exc)}
        summary["client_validation"] = validation
        (evidence / "client-validation.json").write_text(json.dumps(validation, indent=2) + "\n")
        raise LabError(f"Client measurement validation failed: {exc}") from exc
    summary["client_validation"] = validation
    (evidence / "client-validation.json").write_text(json.dumps(validation, indent=2) + "\n")
    return execution


def observe_client_streams(context: dict) -> dict:
    return observe_streams(context, collect_resources=False)
