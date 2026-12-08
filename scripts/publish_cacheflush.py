"""Publish the annotated combined CacheFlush study (ADR 0044, Amendment 11).

Joins the 38 valid pairs of the original registration with the two post-crash continuation pairs under the
re-frozen protocol and labels each pair with its origin. A sensitivity aggregation computed from the 38
original pairs alone is stored beside it.
"""

import argparse
import json
import platform
from pathlib import Path
from shutil import copy2
from uuid import uuid4

from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments.aggregation import aggregate_campaign, csv_pairs
from dns_mitigation_lab.experiments.campaign import CampaignError, _save
from dns_mitigation_lab.experiments.protocol import digest, read_protocol_snapshot
from dns_mitigation_lab.experiments.reporting import render_campaign
from dns_mitigation_lab.measurements.aggregation import aggregate_cells
from dns_mitigation_lab.provenance import checked_source_inventory

NOTE = (
    "# Annotated combined CacheFlush study\n\n"
    "This study joins 38 valid pairs of the original registration with 2 valid pairs of a fresh "
    "registration made after a host crash "
    "(ADR 0044, Amendments 10 and 11). The continuation protocol is identical to the original "
    "except the host MemTotal "
    "(16376287232 to 16376291328 bytes); every pair carries its origin label. The individual "
    "registrations remain incomplete "
    "(38/40 and 2/40 valid pairs). The sensitivity file computed from the 38 original pairs alone "
    "is stored in the aggregate "
    "directory.\n\n"
)


def sensitivity(cells_all, cells_orig):
    out = []
    for a, b in zip(cells_all, cells_orig, strict=True):
        row = {k: a[k] for k in ("mode", "profile", "resolver", "scenario")}
        row["valid_pairs_combined"], row["valid_pairs_original_only"] = a["valid_pairs"], b["valid_pairs"]
        for name in ("cacheflush_miss_fraction_of_answered", "cacheflush_miss_fraction_of_warm_set"):
            row[name] = {
                "combined": a["summaries"]["loaded"].get(name),
                "original_only": b["summaries"]["loaded"].get(name),
            }
        out.append(row)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--continuation", type=Path, required=True)
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--study-id", default="cacheflush-extension-20261207")
    args = parser.parse_args()
    project = load_config(args.root)
    outputs = [aggregate_campaign(project, c) for c in (args.original, args.continuation)]
    reports = [json.loads((o / "aggregate.json").read_text()) for o in outputs]
    protocol = read_protocol_snapshot(args.protocol)
    labels = ("original-registration", "post-crash-continuation")
    pairs = []
    for report, label in zip(reports, labels, strict=True):
        for pair in report["pairs"]:
            pairs.append({**pair, "origin": label, "origin_campaign_id": report["campaign_id"]})
    pairs.sort(key=lambda p: p["sequence"])
    if len({p["sequence"] for p in pairs}) != len(pairs) or [p["sequence"] for p in pairs] != list(
        range(len(pairs))
    ):
        raise CampaignError("Combined pairs are not one contiguous seeded sequence")
    cells_all = aggregate_cells(pairs, protocol["required_cells"], protocol["repetitions"])
    cells_orig = aggregate_cells(
        [p for p in pairs if p["origin"] == labels[0]], protocol["required_cells"], protocol["repetitions"]
    )
    if len(pairs) != len(protocol["required_cells"]) * protocol["repetitions"] or any(
        c["status"] != "complete" for c in cells_all
    ):
        raise CampaignError("Combined study lacks five valid repetitions per cell")
    report = {
        **reports[0],
        "campaign_id": args.study_id,
        "campaign_complete": True,
        "status": "completed",
        "valid_pairs": len(pairs),
        "pairs": pairs,
        "cells": cells_all,
        "attempts": [{"origin_campaign_id": r["campaign_id"], **a} for r in reports for a in r["attempts"]],
        "inputs": [i for r in reports for i in r["inputs"]],
        "active_attempt": None,
        "unpublished_journal_parts": [],
        "aggregation_scope": (
            "annotated combination of an original registration and one post-crash continuation registration"
        ),
        "native_batches": [
            {
                "campaign": r["campaign_id"],
                "aggregate": str(o),
                "valid_pairs": r["valid_pairs"],
                "origin": lab,
            }
            for r, o, lab in zip(reports, outputs, labels, strict=True)
        ],
        "kernel_references": [r["kernel_reference"] for r in reports],
        "protocol_ids": [r["protocol_id"] for r in reports],
        "sensitivity_original_only": sensitivity(cells_all, cells_orig),
    }
    destination = project.paths_for("study").processed / (args.study_id + "-aggregate-" + uuid4().hex[:10])
    destination.mkdir(parents=True, exist_ok=False)
    _save(destination / "aggregate.json", report)
    (destination / "pairs.csv").write_text(csv_pairs(pairs))
    _save(destination / "sensitivity-original-only.json", report["sensitivity_original_only"])
    _save(
        destination / "manifest.json",
        {
            "schema_version": 1,
            "kind": "study-aggregate-publication",
            "status": "completed",
            "campaign_complete": True,
            "source_sha256": checked_source_inventory(),
            "orchestrator_sha256": digest(Path(__file__)),
            "runtime": {"python": platform.python_version()},
            "aggregation_scope": report["aggregation_scope"],
            "native_aggregate_manifests": {str(o): digest(o / "manifest.json") for o in outputs},
            "files_sha256": {
                n: digest(destination / n)
                for n in ("aggregate.json", "pairs.csv", "sensitivity-original-only.json")
            },
        },
    )
    original_render = render_campaign(project, destination)
    rendered = project.paths_for("study").reports / (args.study_id + "-final-" + uuid4().hex[:10])
    rendered.mkdir(parents=True, exist_ok=False)
    for file in original_render.iterdir():
        if file.name not in {"manifest.json", "report.md"}:
            copy2(file, rendered / file.name)
    (rendered / "report.md").write_text(NOTE + (original_render / "report.md").read_text())
    _save(
        rendered / "manifest.json",
        {
            "schema_version": 1,
            "kind": "scientific-campaign-report",
            "status": "completed",
            "campaign_complete": True,
            "aggregation_scope": report["aggregation_scope"],
            "original_render": str(original_render),
            "aggregate_manifest_sha256": digest(destination / "manifest.json"),
            "orchestrator_sha256": digest(Path(__file__)),
            "files_sha256": {p.name: digest(p) for p in rendered.iterdir() if p.is_file()},
        },
    )
    print(json.dumps({"aggregate": str(destination), "report": str(rendered)}))


if __name__ == "__main__":
    main()
