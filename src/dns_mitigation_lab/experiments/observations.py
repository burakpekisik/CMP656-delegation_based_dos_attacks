"""Bracket bounded native streams with separate raw packet and resource observations."""

import json
import time

from dns_mitigation_lab.experiments.quiescence import observe_quiescence, verify_quiet_capture
from dns_mitigation_lab.experiments.streams import run_streams
from dns_mitigation_lab.lab.smoke import LabError
from dns_mitigation_lab.measurements.captures import Captures
from dns_mitigation_lab.measurements.client import analyze_client
from dns_mitigation_lab.measurements.dnsperf import MeasurementError
from dns_mitigation_lab.measurements.resources import ResourceSampler
from dns_mitigation_lab.measurements.runtime import RuntimeAffinity


def observe_streams(
    context: dict,
    *,
    collect_resources: bool = True,
    check_quiescence: bool = False,
    audit_runtime: bool = False,
) -> dict:
    summary = context["summary"]
    evidence = context["directory"] / "evidence"
    captures = Captures(context)
    resources = (
        ResourceSampler(context["containers"], evidence / "resources.jsonl") if collect_resources else None
    )
    runtime = RuntimeAffinity(context) if audit_runtime else None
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
    resource_stop_attempted = False
    runtime_stop_attempted = False
    try:
        if (context.get("phase") or {}).get("cacheflush"):
            # ADR 0044 decision 14: warm-up follows the final reset and precedes every window collector.
            from dns_mitigation_lab.experiments.cacheflush import run_warmup

            observation["cacheflush_warmup"] = run_warmup(context)
        if resources:
            resources.prepare()
            observation["resource_metadata_stage"] = "prepared-before-capture"
        if runtime:
            runtime.prepare()
        captures.start()
        summary["capture_state"] = "native tcpdump active in resolver and sink namespaces"
        if resources:
            resources.start()
        execution = run_streams({**context, "before_release": runtime.start} if runtime else context)
        summary["execution"] = execution
        if runtime:
            runtime_stop_attempted = True
            observation["runtime_affinity"] = runtime.stop()
        # A fixed observation interval is not proof that resolver work or retries have drained.
        time.sleep(2)
        if check_quiescence:
            if resources:
                resource_stop_attempted = True
                observation["resources"] = resources.stop()
            observation["resource_window_closed_wall_ns"] = time.time_ns()
            observation["resource_window_closed_monotonic_ns"] = time.monotonic_ns()
            observation["quiescence"] = observe_quiescence(context)
    except (LabError, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt) as exc:
        error = exc
        observation.update(status="failed", error=str(exc) or "Interrupted")
    finally:
        for name, collector in (
            ("runtime_affinity", runtime),
            ("resources", resources),
            ("captures", captures),
        ):
            if collector is None:
                continue
            if name == "resources" and resource_stop_attempted:
                continue
            if name == "runtime_affinity" and runtime_stop_attempted:
                continue
            try:
                observation[name] = collector.stop()
            except (LabError, OSError, ValueError, KeyError, TypeError) as exc:
                error = error or exc
                observation.update(status="failed", **{name + "_error": str(exc)})
        if not error and check_quiescence:
            try:
                checked = verify_quiet_capture(
                    context["directory"], observation["quiescence"], observation["captures"]
                )
                observation["quiescence_validation"] = checked
                (evidence / "quiescence-validation.json").write_text(json.dumps(checked, indent=2) + "\n")
                if checked["status"] != "passed":
                    raise LabError("DNS traffic occurred during the candidate quiescence interval")
            except (LabError, OSError, ValueError) as exc:
                error = exc
                observation.update(status="failed", quiescence_error=str(exc))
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


def observe_quiescent_streams(context: dict) -> dict:
    return observe_streams(context, check_quiescence=True)


def observe_runtime_streams(context: dict) -> dict:
    return observe_streams(context, check_quiescence=True, audit_runtime=True)
