"""Publish new campaign summaries from verified immutable study archives without DNS traffic."""

import csv
import io
import json
import os
import platform
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import dns

from dns_mitigation_lab.config import ORIGINAL_SCENARIO, ProjectConfig
from dns_mitigation_lab.experiments.campaign import (
    CampaignError,
    _campaign_errors,
    _save,
    campaign_state,
    load_campaign,
    read_events,
)
from dns_mitigation_lab.experiments.protocol import BOUNDARIES, SOURCE_VERIFICATION, digest, inventory
from dns_mitigation_lab.measurements.aggregation import aggregate_cells, paired_metrics
from dns_mitigation_lab.provenance import checked_source_inventory


def kernel_origin(state: dict) -> dict | None:
    """Retain the first actual native stdout even when its originating attempt later failed."""
    reference = state["kernel_reference"]
    if reference is None:
        return None
    attempts = [
        a
        for row in state["units"]
        for a in row["attempts"]
        if a["attempt_id"] == reference["origin_attempt_id"]
    ]
    run = reference["origin_phase_run_id"]
    if (
        len(attempts) != 1
        or not run.startswith(reference["origin_attempt_id"] + "-u")
        or not run.endswith(("-b", "-l"))
    ):
        raise CampaignError("Campaign kernel origin lacks a registered native phase")
    phase = "idle-baseline" if run.endswith("-b") else "loaded"
    base = Path(attempts[0]["raw"]) / phase
    stdout = base / ("sink-kernel" if (base / "sink-kernel").exists() else "loopback-kernel") / "01.stdout"
    if digest(stdout) != reference["native_stdout_sha256"]:
        raise CampaignError("Campaign origin native kernel stdout changed")
    return {"path": str(stdout), "sha256": reference["native_stdout_sha256"]}


def verified_pair(
    spec: dict, entry: dict, protocol: dict, state: dict, code: dict, override: Path | None
) -> tuple[dict, dict]:
    credited = Path(spec["analysis"])
    original_manifest = json.loads((credited / "manifest.json").read_text())
    if (
        digest(credited / "manifest.json") != spec["analysis_manifest_sha256"]
        or original_manifest["analysis_sha256"] != digest(credited / "analysis.json")
        or original_manifest["analysis_source_sha256"] != protocol["source_sha256"]
    ):
        raise CampaignError("Credited analysis differs from its original immutable journal publication")
    analysis = override or credited
    manifest = json.loads((analysis / "manifest.json").read_text())
    report = json.loads((analysis / "analysis.json").read_text())
    raw = Path(spec["raw"])
    if (
        manifest["status"] != "completed"
        or manifest["analysis_sha256"] != digest(analysis / "analysis.json")
        or manifest["raw_evidence"] != str(raw)
        or manifest["raw_input_sha256"] != inventory(raw)
        or original_manifest["raw_input_sha256"] != manifest["raw_input_sha256"]
        or manifest["analysis_source_sha256"] != code
        or manifest["source_verification"] != SOURCE_VERIFICATION
        or report["status"] != "completed"
        or report["kind"] != "study-pair-analysis"
        or report["campaign_valid"] is not True
        or report["raw_run_id"] != spec["run_id"]
        or report["campaign_id"] != state["campaign_id"]
        or report["protocol_id"] != protocol["protocol_id"]
        or report["dnssec_policy"] != {"mode": entry["mode"]}
        or any(report["selection"][k] != entry[k] for k in ("resolver", "profile", "repetition", "scenario"))
    ):
        raise CampaignError(
            "Study aggregate needs matching current-parser, completed, unchanged raw evidence"
        )
    contract = report["study_validity"]
    if (
        contract["status"] != "passed"
        or contract["kernel_reference"] != state["kernel_reference"]
        or contract["kernel_binding_event_sha256"] != state["kernel_binding_event"]["sha256"]
    ):
        raise CampaignError("Study archive differs from its journal's campaign-wide native kernel binding")
    for phase in report["phases"]:
        summary = json.loads((raw / phase["phase"] / "summary.json").read_text())
        if summary["study_preparation"]["binding_event"] != state["kernel_binding_event"]:
            raise CampaignError("Raw phase carries a foreign campaign kernel binding event")
    return report, {
        "raw": str(raw),
        "analysis": str(analysis),
        "credited_analysis": str(credited),
        "credited_manifest_sha256": spec["analysis_manifest_sha256"],
        "credited_analysis_sha256": original_manifest["analysis_sha256"],
        "analysis_manifest_sha256": digest(analysis / "manifest.json"),
        "analysis_sha256": manifest["analysis_sha256"],
        "raw_input_sha256": manifest["raw_input_sha256"],
        "analysis_runtime": manifest["runtime"],
        "producer_source_sha256": protocol["source_sha256"],
        "parser_source_sha256": code,
    }


def csv_pairs(pairs: list[dict]) -> str:
    rows = []
    for pair in pairs:
        common = {
            k: pair[k]
            for k in ("sequence", "mode", "resolver", "profile", "repetition", "pair_id", "raw_run_id")
        }
        if "scenario" in pair:
            common["scenario"] = pair["scenario"]
        common["native_limits"] = json.dumps(pair["native_limits"], sort_keys=True)
        for phase in ("baseline", "loaded", "loaded_minus_baseline"):
            rows.append(
                {
                    **common,
                    "phase": phase,
                    **{
                        k: json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v
                        for k, v in pair[phase].items()
                    },
                }
            )
    fields = ["sequence", "mode", "resolver", "profile", "repetition", "pair_id", "raw_run_id", "phase"]
    if any("scenario" in row for row in rows):
        fields.insert(4, "scenario")
    fields += sorted({k for row in rows for k in row} - set(fields))
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


@_campaign_errors
def aggregate_campaign(
    project: ProjectConfig, directory: Path, *, analyses: list[Path] | None = None, output: Path | None = None
) -> Path:
    """Partial campaigns publish explicit incomplete coverage, never a completed study claim."""
    code = checked_source_inventory()
    registration, schedule, protocol = load_campaign(project, directory, archived=True)
    registration_digest = digest(directory / "manifest.json")
    state = campaign_state(project, directory, archived=True)
    origin = kernel_origin(state)
    events = read_events(directory)
    overrides = {}
    for path in analyses or []:
        manifest = json.loads((path / "manifest.json").read_text())
        raw = manifest["raw_evidence"]
        if raw in overrides:
            raise CampaignError("Provide at most one explicit fresh analysis per raw attempt")
        overrides[raw] = path
    pairs, inputs, attempts = [], [], []
    for row, entry in zip(state["units"], schedule["units"], strict=True):
        attempts.extend(
            {
                "sequence": entry["sequence"],
                "mode": entry["mode"],
                "resolver": entry["resolver"],
                "profile": entry["profile"],
                **(
                    {"scenario": entry["scenario"]}
                    if entry.get("scenario", ORIGINAL_SCENARIO) != ORIGINAL_SCENARIO
                    else {}
                ),
                **a,
            }
            for a in row["attempts"]
        )
        if row["status"] != "valid":
            continue
        spec = row["attempts"][-1]
        if spec["cleanup_verified"] is not True:
            raise CampaignError("Valid repetition has unverified native cleanup")
        report, provenance = verified_pair(
            spec, entry, protocol, state, code, overrides.pop(spec["raw"], None)
        )
        pairs.append(paired_metrics(report, entry))
        inputs.append(provenance)
    if overrides:
        raise CampaignError("Explicit analysis does not belong to a credited study attempt")
    cells = aggregate_cells(pairs, protocol["required_cells"], protocol["repetitions"])
    complete = (
        all(cell["status"] == "complete" for cell in cells)
        and len(pairs) == protocol["required_campaign_pairs"]
    )
    report = {
        "schema_version": 1,
        "kind": "mitigation-cost-campaign-aggregate",
        "status": "completed" if complete else "incomplete",
        "campaign_complete": complete,
        "campaign_id": state["campaign_id"],
        "protocol_id": state["protocol_id"],
        "valid_pairs": len(pairs),
        "required_pairs": protocol["required_campaign_pairs"],
        "replication_unit": "paired baseline/load run; query samples are not independent repetitions",
        "latency": {
            "definition": "conditional on validated expected answers; failures and counts retained",
            "quantile": "nearest-rank p50; p95 requires at least 20 successful samples per phase",
            "p99": "not-estimated",
            "aggregation": "median of per-run metrics and paired differences; no query pooling",
        },
        "resource_scope": (
            "main resource window ends before later quiescence controls; sampled memory is not RSS/true peak"
        ),
        "boundaries": protocol.get("boundaries", BOUNDARIES),
        "cells": cells,
        "pairs": pairs,
        "attempts": attempts,
        "unavailable": schedule["unavailable"],
        "kernel_reference": state["kernel_reference"],
        "kernel_origin": origin,
        "active_attempt": state["active_attempt"],
        "unpublished_journal_parts": state["unpublished_journal_parts"],
        "inputs": inputs,
    }
    base = project.paths_for("study").processed.resolve()
    destination = (output or base / (state["campaign_id"] + "-aggregate-" + uuid4().hex[:10])).resolve()
    if destination == base or not destination.is_relative_to(base):
        raise CampaignError("Aggregate needs a new directory under study processed storage")
    for item in inputs:
        if (
            inventory(Path(item["raw"])) != item["raw_input_sha256"]
            or digest(Path(item["analysis"]) / "manifest.json") != item["analysis_manifest_sha256"]
            or digest(Path(item["analysis"]) / "analysis.json") != item["analysis_sha256"]
            or digest(Path(item["credited_analysis"]) / "manifest.json") != item["credited_manifest_sha256"]
            or digest(Path(item["credited_analysis"]) / "analysis.json") != item["credited_analysis_sha256"]
        ):
            raise CampaignError("Measurement inputs changed during aggregation")
    if (
        read_events(directory) != events
        or digest(directory / "manifest.json") != registration_digest
        or load_campaign(project, directory, archived=True) != (registration, schedule, protocol)
    ):
        raise CampaignError("Campaign journal changed during aggregation; publish a fresh stable checkpoint")
    if checked_source_inventory() != code:
        raise CampaignError("Aggregate implementation changed during publication")
    if origin is not None and digest(Path(origin["path"])) != origin["sha256"]:
        raise CampaignError("Campaign origin native kernel stdout changed during aggregation")
    destination.mkdir(parents=True, exist_ok=False)
    _save(destination / "aggregate.json", report)
    with (destination / "pairs.csv").open("x", newline="") as stream:
        stream.write(csv_pairs(pairs))
        stream.flush()
        os.fsync(stream.fileno())
    manifest = {
        "schema_version": 1,
        "kind": "study-aggregate-publication",
        "status": "completed",
        "campaign_complete": complete,
        "created_at": datetime.now(UTC).isoformat(),
        "campaign_control": str(directory),
        "registration_sha256": registration_digest,
        "journal": events,
        "source_sha256": code,
        "runtime": {"python": platform.python_version(), "dnspython": dns.__version__},
        "producer_registration": registration,
        "files_sha256": {name: digest(destination / name) for name in ("aggregate.json", "pairs.csv")},
        "note": "new derived outputs only; unavailable/rejected/incomplete observations remain explicit",
    }
    checked_source_inventory()
    _save(destination / "manifest.json", manifest)
    descriptor = os.open(destination, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return destination
