"""Check archived study contracts independently of today's experimental configuration."""

import hashlib
import json
from pathlib import Path

from dns_mitigation_lab.config import ORIGINAL_SCENARIO
from dns_mitigation_lab.experiments.protocol import encoded, read_protocol_snapshot


def validate_study(root: Path, original: dict, plan: dict, unit: dict, phases: list[dict]) -> dict:
    protocol = read_protocol_snapshot(root / "protocol")
    campaign = original["campaign"]
    if (
        plan["campaign"] != campaign
        or campaign["protocol_id"] != protocol["protocol_id"]
        or campaign["attempt_id"] != plan["plan_id"]
        or campaign["planned_pair_id"] != original["parent_pair_id"]
        or plan["stage"] != "study"
        or plan["seed"] != protocol["seed"]
        or plan["repetitions"] != protocol["repetitions"]
    ):
        raise ValueError("Study attempt differs from its archived campaign/protocol contract")
    for name, value in protocol["source_sha256"].items():
        if plan["input_sha256"].get("src/dns_mitigation_lab/" + name) != value:
            raise ValueError("Study producer source identity differs from its frozen experimental code")
    for name, value in plan["input_sha256"].items():
        if name in protocol["input_sha256"] and protocol["input_sha256"][name] != value:
            raise ValueError("Study archived runtime/config input differs from its frozen protocol")
    recipe = protocol["recipe"]["experiments"][plan["experiment"]]
    if (
        plan["target_policy"] != protocol["target_policy"]
        or plan["upstream"] != protocol["upstream"]
        or plan["dnssec_policy"] != {"mode": recipe["dnssec_mode"]}
        or unit["attack_qps_condition"] != protocol["parameters"]["attack_qps"]
    ):
        raise ValueError("Study target, upstream, DNSSEC or rate differs from its archived recipe")
    environment = protocol["environment"]
    if (
        json.loads((root / "docker-host-topology.json").read_text()) != environment["topology"]
        or original["placement"] != environment["placement"]
    ):
        raise ValueError("Study topology/physical-core assignment differs from its capacity environment")
    cell = {"mode": recipe["dnssec_mode"], "resolver": unit["resolver"], "profile": unit["profile"]}
    if unit.get("scenario", ORIGINAL_SCENARIO) != ORIGINAL_SCENARIO:
        cell["scenario"] = unit["scenario"]
    capacity = [e for e in protocol["capacity_evidence"] if e["eligible"] and e["cell"] == cell]
    if not capacity:
        raise ValueError("Study native cell lacks archived matching positive capacity evidence")
    identity = capacity[0]["native_identity"]
    reference, binding = None, None
    violations = []
    for phase in phases:
        raw = json.loads((root / phase["phase"] / "summary.json").read_text())
        preparation = raw["study_preparation"]
        event = preparation["binding_event"]
        content = {k: v for k, v in event.items() if k != "sha256"}
        if (
            event["sha256"] != hashlib.sha256(encoded(content)).hexdigest()
            or event["type"] != "kernel-bound"
            or event["campaign_id"] != campaign["campaign_id"]
            or preparation["campaign_id"] != campaign["campaign_id"]
            or preparation["protocol_id"] != protocol["protocol_id"]
            or preparation["kernel_reference"] != event["reference"]
        ):
            raise ValueError("Study kernel binding differs from its immutable pre-stream event")
        if reference is not None and (reference != event["reference"] or binding != event["sha256"]):
            raise ValueError("Study phases disagree about campaign-wide kernel conditions")
        reference, binding = event["reference"], event["sha256"]
        observed = phase.get("sink_kernel") or phase["loopback_kernel"]
        if (
            observed["status"] != "passed"
            or observed["engine_kernel_corroboration"] != "passed"
            or observed["values"] != reference["values"]
            or observed["kernel"] != reference["kernel"]
        ):
            raise ValueError("Study phase lacks the actual campaign-bound native kernel evidence")
        engine = json.loads((root / phase["phase"] / "evidence/resources.engine.json").read_text())
        host = {
            "accounting_host": engine["accounting_host"],
            "server": {k: engine["server"][k] for k in environment["host"]["server"]},
        }
        if host != environment["host"] or {k: phase["native"].get(k) for k in identity} != identity:
            raise ValueError("Study native/Engine identity differs from its frozen capacity evidence")
        if (
            reference["origin_attempt_id"] == campaign["attempt_id"]
            and reference["origin_phase_run_id"] == phase["run_id"]
        ):
            if (raw.get("sink_kernel") or raw["loopback_kernel"])["stdout_sha256"] != reference[
                "native_stdout_sha256"
            ]:
                raise ValueError("Campaign origin differs from its bound native kernel stdout")
            first = json.loads(
                (root / phase["phase"] / "evidence/resources.jsonl").read_text().splitlines()[0]
            )
            if reference["bound_monotonic_ns"] > first["request_start_monotonic"] * 1e9:
                raise ValueError("Campaign kernel binding was published inside its measured resource window")
        for key in ("delivery", "calibration", "quiescence", "dnssec"):
            if phase[key]["status"] != "passed":
                violations.append(phase["phase"] + ":" + key)
        if "cacheflush" in phase and phase["cacheflush"]["status"] != "passed":
            violations.append(phase["phase"] + ":cacheflush")
        for role, stream in phase["delivery"]["streams"].items():
            if (
                stream["requested_qps"] != protocol["parameters"][role + "_qps"]
                or stream["nominal_duration_seconds"] != protocol["parameters"]["duration_seconds"]
            ):
                raise ValueError("Study observed stream differs from its frozen workload recipe")
    return {
        "status": "passed" if not violations else "invalid",
        "violations": violations,
        "protocol_id": protocol["protocol_id"],
        "campaign_id": campaign["campaign_id"],
        "kernel_reference": reference,
        "kernel_binding_event_sha256": binding,
        "scope": "valid only under archived short-window, sampled operational protocol boundaries",
        "external_capacity_archives": "archived frozen references; not relabeled as current experiments",
    }
