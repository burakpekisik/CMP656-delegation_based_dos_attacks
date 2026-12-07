"""Finite continuation of the historical BIND 9.16 controls with one declared-unmeasurable cell.

Same mechanism as continue_study.py (ADR0032 pattern, ADR0036 amendment). 9.16.2 owned-signed is not
measurable under the validity rules (a pair exhausted three attempts on resolver control-plane/listener
loss); its evidence stays retained and is reported descriptively, not counted as required coverage.

Original docstring: Explicit finite continuation batches using the unchanged frozen native measurement engine.

The first registration remains incomplete. Independent continuation registrations never inherit
native journal credit; final study coverage joins unique scientific repetitions across batches.
"""

import argparse
import json
import platform
from datetime import UTC, datetime
from pathlib import Path
from shutil import copy2
from uuid import uuid4

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments.aggregation import aggregate_campaign, csv_pairs
from dns_mitigation_lab.experiments.campaign import (
    CampaignError,
    CampaignSession,
    _save,
    campaign_state,
    load_campaign,
    register_campaign,
)
from dns_mitigation_lab.experiments.protocol import digest, read_protocol_snapshot
from dns_mitigation_lab.experiments.reporting import render_campaign
from dns_mitigation_lab.experiments.study import execute_attempt
from dns_mitigation_lab.measurements.aggregation import aggregate_cells
from dns_mitigation_lab.provenance import checked_source_inventory

MAX_BATCHES = 3  # Original registration plus at most two prospective supplemental registrations.
EXCLUDED = {("owned-signed", "bind-9.16.2", "default")}
IDENTITY = ("mode", "resolver", "profile", "repetition", "scenario", "attack_qps_condition")


def key(unit):
    return tuple(unit[name] for name in IDENTITY)


def excluded(unit):
    return (unit["mode"], unit["resolver"], unit["profile"]) in EXCLUDED


def required_keys(schedule):
    return [key(unit) for unit in schedule["units"] if not excluded(unit)]


def next_sequence(schedule, complete):
    for index, unit in enumerate(schedule["units"]):
        if not excluded(unit) and key(unit) not in complete:
            return index
    return None


def join_progress(schedules, states):
    """Keep one valid scientific repetition; retain failures and never manufacture native credit."""
    reference = [key(unit) for unit in schedules[0]["units"]]
    if any([key(unit) for unit in schedule["units"]] != reference for schedule in schedules):
        raise CampaignError("Continuation condition order differs from the original seeded schedule")
    complete = set()
    for schedule, state in zip(schedules, states, strict=True):
        if state["active_attempt"]:
            raise CampaignError("Recover the interrupted native attempt before continuing")
        for unit, row in zip(schedule["units"], state["units"], strict=True):
            if any(a.get("cleanup_verified") is not True for a in row["attempts"]):
                raise CampaignError("Continuation cannot advance with unverified native cleanup")
            if row["status"] == "valid" and not excluded(unit):
                identity = key(unit)
                if identity in complete:
                    raise CampaignError("Duplicate valid scientific repetition across native batches")
                complete.add(identity)
    # A continuation completes the original prefix; it does not cherry-pick later conditions.
    required = required_keys(schedules[0])
    if complete != set(required[: len(complete)]):
        raise CampaignError("Completed study evidence is not a contiguous seeded prefix")
    return complete


def kernel_values(state):
    reference = state["kernel_reference"]
    return {k: reference[k] for k in ("values", "kernel")} if reference else None


def frozen_implementation(plan):
    # Publication-only script: the measuring controller hash stays frozen in the plan; the measurement
    # source must still be identical. This publisher records its own hash in the manifests.
    if plan["source_sha256"] != checked_source_inventory():
        raise CampaignError("Measurement source changed since the continuation plan was frozen")


def selected_attempt(session, state, sequence):
    """Allocate the next missing study condition inside this separate registered batch.

    The native engine validates the active event, plan, protocol, namespace, outcome and cleanup.
    The public begin_next selects the first missing *batch* row; this controller instead selects
    the first missing *study* row after a separately preserved earlier valid prefix.
    """
    row = state["units"][sequence]
    if state["active_attempt"] or row["status"] == "valid" or len(row["attempts"]) >= 3:
        raise CampaignError("Selected native pair is active, complete or has exhausted its three attempts")
    entry = session.schedule["units"][sequence]
    token = "p" + uuid4().hex
    purpose = "signed-campaign" if entry["mode"] == "owned-signed" else "campaign"
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + purpose + "-" + token[1:11]
    spec = {
        "sequence": sequence,
        "pair_id": entry["pair_id"],
        "attempt_id": token,
        "run_id": run_id,
        "purpose": purpose,
        "raw": str(session.project.paths_for("study").raw / run_id),
        "plan": str(session.directory / entry["plan"]),
        "attempt_number": len(row["attempts"]) + 1,
    }
    if Path(spec["raw"]).exists():
        raise CampaignError("Continuation needs a fresh raw namespace")
    session._event("attempt-started", attempt=spec)
    return spec


def publish(project, master, plan, controls):
    frozen_implementation(plan)
    outputs = [aggregate_campaign(project, control) for control in controls]
    reports = [json.loads((out / "aggregate.json").read_text()) for out in outputs]
    protocol = read_protocol_snapshot(Path(plan["protocol"]))
    cell_of = lambda pair: (pair["mode"], pair["resolver"], pair["profile"])  # noqa: E731
    all_pairs = [pair for report in reports for pair in report["pairs"]]
    pairs = sorted((p for p in all_pairs if cell_of(p) not in EXCLUDED), key=lambda pair: pair["sequence"])
    unmeasurable = sorted((p for p in all_pairs if cell_of(p) in EXCLUDED), key=lambda pair: pair["sequence"])
    if len({pair["sequence"] for pair in pairs}) != len(pairs):
        raise CampaignError("Study export contains duplicate scientific conditions")
    required_cells = [
        c for c in protocol["required_cells"] if (c["mode"], c["resolver"], c["profile"]) not in EXCLUDED
    ]
    cells = aggregate_cells(pairs, required_cells, protocol["repetitions"])
    if len(pairs) != len(required_cells) * protocol["repetitions"] or any(
        c["status"] != "complete" for c in cells
    ):
        raise CampaignError("Combined study still lacks five valid repetitions per measurable cell")
    report = {
        **reports[0],
        "campaign_id": plan["study_id"],
        "campaign_complete": True,
        "status": "completed",
        "valid_pairs": len(pairs),
        "required_pairs": len(required_cells) * protocol["repetitions"],
        "pairs": pairs,
        "cells": cells,
        "declared_unmeasurable": [
            {
                "mode": m,
                "resolver": rs,
                "profile": pf,
                "valid_pairs_retained": len(unmeasurable),
                "interpretation": "not measurable under the validity rules; descriptive only (ADR0036)",
            }
            for m, rs, pf in sorted(EXCLUDED)
        ],
        "unmeasurable_cell_pairs": unmeasurable,
        "attempts": [{"origin_campaign_id": r["campaign_id"], **a} for r in reports for a in r["attempts"]],
        "inputs": [i for r in reports for i in r["inputs"]],
        "active_attempt": None,
        "unpublished_journal_parts": [],
        "aggregation_scope": "scientific study across independent, individually incomplete native batches",
        "continuation_amendment": plan,
        "native_batches": [
            {
                "campaign": str(c),
                "aggregate": str(o),
                "valid_pairs": r["valid_pairs"],
                "native_registration_complete": r["campaign_complete"],
            }
            for c, o, r in zip(controls, outputs, reports, strict=True)
        ],
        "kernel_references": [r["kernel_reference"] for r in reports],
    }
    destination = project.paths_for("study").processed / (plan["study_id"] + "-aggregate-" + uuid4().hex[:10])
    destination.mkdir(parents=True, exist_ok=False)
    _save(destination / "aggregate.json", report)
    (destination / "pairs.csv").write_text(csv_pairs(pairs))
    _save(
        destination / "manifest.json",
        {
            "schema_version": 1,
            "kind": "study-aggregate-publication",
            "status": "completed",
            "campaign_complete": True,
            "source_sha256": checked_source_inventory(),
            "orchestrator_sha256": digest(Path(__file__)),
            "continuation_plan_sha256": digest(master / "plan.json"),
            "runtime": {"python": platform.python_version()},
            "aggregation_scope": report["aggregation_scope"],
            "native_aggregate_manifests": {str(o): digest(o / "manifest.json") for o in outputs},
            "files_sha256": {name: digest(destination / name) for name in ("aggregate.json", "pairs.csv")},
        },
    )
    original_render = render_campaign(project, destination)
    rendered = project.paths_for("study").reports / (plan["study_id"] + "-final-" + uuid4().hex[:10])
    rendered.mkdir(parents=True, exist_ok=False)
    for file in original_render.iterdir():
        if file.name not in {"manifest.json", "report.md"}:
            copy2(file, rendered / file.name)
    frozen_implementation(plan)
    note = (
        "# Explicit study continuation\n\n"
        "This study joins distinct scientific repetitions across independent native registrations. "
        "The individual registrations remain incomplete; their native journals are not relabelled. "
        "A prospective operational amendment permits at most three registered batches, each with "
        "three attempts per native planned pair (at most nine cumulatively per scientific repetition). "
        "All earlier valid observations and rejected attempts remain preserved. Measurement code, "
        "workloads, seeded condition order, physical-core assignments and admission thresholds "
        "are unchanged. Both DNSSEC arms and five repetitions per supported cell are required.\n\n"
    )
    (rendered / "report.md").write_text(note + (original_render / "report.md").read_text())
    _save(
        rendered / "manifest.json",
        {
            "schema_version": 1,
            "kind": "scientific-campaign-report",
            "status": "completed",
            "campaign_complete": True,
            "aggregation_scope": report["aggregation_scope"],
            "original_render": str(original_render),
            "original_render_manifest_sha256": digest(original_render / "manifest.json"),
            "aggregate_manifest_sha256": digest(destination / "manifest.json"),
            "continuation_plan_sha256": digest(master / "plan.json"),
            "orchestrator_sha256": digest(Path(__file__)),
            "files_sha256": {p.name: digest(p) for p in rendered.iterdir() if p.is_file()},
        },
    )
    _save(
        master / "result.json",
        {
            "status": "completed",
            "valid_pairs": len(pairs),
            "aggregate": str(destination),
            "report": str(rendered),
            "native_batches": [str(c) for c in controls],
            "operational_amendment": "finite supplemental registrations; no measurement threshold changed",
        },
    )
    return rendered


def run(project, master):
    plan = json.loads((master / "plan.json").read_text())
    controls = [
        Path(json.loads(f.read_text())["campaign"]) for f in sorted(master.glob("batch-*.json"))
    ]
    schedules = [load_campaign(project, c)[1] for c in controls]
    states = [campaign_state(project, c) for c in controls]
    if len(join_progress(schedules, states)) != plan["required_pairs"]:
        raise CampaignError("Continuation is not complete")
    return publish(project, master, plan, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Publish a completed bind-916 continuation.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--master", type=Path, required=True)
    args = parser.parse_args()
    print(run(load_config(args.root), args.master), flush=True)
