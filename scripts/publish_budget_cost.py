"""Recheck frozen paired budget-cost evidence and export explicit setting contrasts (ADR 0046)."""

import argparse
import csv
import json
import statistics
from pathlib import Path

from dns_mitigation_lab.experiments.budget_cost import (
    CONDITIONS,
    digest,
    inventory,
    phase_metrics,
    read_events,
    save,
)
from dns_mitigation_lab.experiments.quiescence import verify_quiet_capture
from dns_mitigation_lab.measurements.aggregation import paired_metrics


def describe(values):
    observed = [v for v in values if v is not None]
    return {
        "values": values,
        "observed": len(observed),
        "missing": len(values) - len(observed),
        "median": statistics.median(observed) if observed else None,
        "minimum": min(observed) if observed else None,
        "maximum": max(observed) if observed else None,
    }


def markdown(report):
    def number(v, scale=1):
        return "missing" if v is None else f"{v * scale:.4g}"

    lines = [
        "# Exploratory native query-budget mitigation cost",
        "",
        (
            "Thirty valid paired runs, five per setting; unsigned, 10 s at 1,000 attack "
            "QPS and 5 legitimate QPS."
        ),
        (
            "Original dnssim attack sequence and 50 x 1,500 referrals; distinct positive "
            "legitimate chains of 0/4/8 links."
        ),
        (
            "Low settings are diagnostic interventions, not deployment defaults. See ADR "
            "0046 for the predeclared design."
        ),
        "",
        (
            "| Resolver | Knob | Setting | n | Idle success (%) | Loaded success (%) | "
            "Tagged upstream DNS/input | Reduction vs default (%) | Paired CPU delta "
            "(pp) | Paired p50 delta (ms) | Loaded p95 (ms) |"
        ),
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for c in report["cells"]:
        b, loaded, d = (c["summaries"][k] for k in ("baseline", "loaded", "loaded_minus_baseline"))
        lines.append(
            "| "
            + " | ".join(
                [
                    c["resolver"],
                    c["knob"],
                    str(c["value"] if c["value"] is not None else "default (unset)"),
                    "5",
                    number(b["benign_success_rate"]["median"], 100),
                    number(loaded["benign_success_rate"]["median"], 100),
                    number(loaded["tagged_upstream_dns_queries_per_attack_input"]["median"]),
                    number(c["contrast_with_default"]["tagged_query_factor_reduction_fraction"], 100),
                    number(d["resolver_common_send_cpu_fraction"]["median"], 100),
                    number(d["valid_latency_p50_seconds"]["median"], 1000),
                    number(loaded["valid_latency_p95_seconds"]["median"], 1000),
                ]
            )
            + " |"
        )
    lines += [
        "",
        (
            "Medians of per-run values; CPU/latency deltas are formed within each "
            "idle/load pair before aggregation."
        ),
        (
            "Setting contrasts and the reduction fraction compare cell medians, not "
            "extra paired samples or significance tests."
        ),
        "The aggregate JSON retains every value and min/max; the CSV retains every paired observation.",
        "",
        "## Legitimate query classes",
        "",
        "| Resolver | Profile | Phase | 0 links success (%) | 4 links success (%) | 8 links success (%) |",
        "| --- | --- | --- | ---: | ---: | ---: |",
    ]
    for c in report["cells"]:
        for phase in ("idle-baseline", "loaded"):
            lines.append(
                "| "
                + " | ".join(
                    [c["resolver"], c["profile"], phase]
                    + [number(c["classes"][phase][str(d)]["success"]["median"], 100) for d in (0, 4, 8)]
                )
                + " |"
            )
    lines += [
        "",
        (
            "There are 17/17/16 questions per class per phase. Class p95 is missing "
            "under the unchanged >=20-success rule."
        ),
        "Whole-phase p95 is conditional on successful answers and also stays missing below twenty successes.",
        "",
        "## Interpretation boundaries",
        "",
        "This is a native-setting intervention within pinned resolver builds, "
        "not an isolated security-patch comparison.",
        "Report restriction cost already present at idle separately from additional harm during attack.",
        "An equally low success rate at idle and load is not zero user cost of the low budget.",
        (
            "Small or negative conditional latency deltas do not establish an "
            "improvement: failed queries leave the latency sample,"
        ),
        (
            "phase order is fixed and the shared VM is not exclusive hardware. These "
            "settings and positive-chain classes follow"
        ),
        (
            "prior diagnostics; the study is exploratory and not a claim about default "
            "deployments or real-world prevalence."
        ),
        "",
        (
            "Tagged query/IPv4-record/byte factors have different definitions. Inputs "
            "repeat fifty attack owners; these factors"
        ),
        (
            "are observation-window subsets, not one-trigger physical-wire "
            "amplification. Captures are not summed."
        ),
        (
            "Resources use clock-aligned send samples; sampled cgroup memory is not "
            "RSS/true peak and later control polling is excluded."
        ),
        (
            "Quiescence is sampled and bounded, not proof of all future drain. "
            "Invalid/failed attempts and capacity pilots are never pooled."
        ),
        "",
        f"Study attempt counts: {report['attempts']}. "
        "Raw manifests and the frozen registration are linked from aggregate.json.",
    ]
    return "\n".join(lines) + "\n"


def verify_raw(directory, expected_hash):
    manifest = directory / "manifest.json"
    if digest(manifest) != expected_hash:
        raise ValueError("Raw manifest changed")
    for name, expected in json.loads(manifest.read_text())["files_sha256"].items():
        if digest(directory / name) != expected:
            raise ValueError("Immutable raw file changed: " + str(directory / name))


def aggregate(directory: Path) -> dict:
    root = Path.cwd()
    registration = json.loads((directory / "registration.json").read_text())
    if inventory(root) != registration["bound"]["source"]:
        raise ValueError("Use the frozen parser/source tree for this prospective publication")
    if (
        digest(directory / "registration.json")
        != json.loads((directory / "registration-manifest.json").read_text())["registration_sha256"]
    ):
        raise ValueError("Registration changed")
    events = read_events(directory)
    admitted = [e for e in events if e["kind"] == "study" and e["status"] == "valid"]
    if len(admitted) != 30 or len({e["sequence"] for e in admitted}) != 30:
        raise ValueError("Complete publication requires thirty distinct registered valid pairs")
    pairs, evidence = [], []
    for outcome in admitted:
        raw = Path(outcome["raw"])
        verify_raw(raw, outcome["manifest_sha256"])
        original = json.loads((raw / "summary.json").read_text())
        unit = registration["schedule"][outcome["sequence"]]
        if (
            original["unit"] != unit
            or original["status"] != "valid"
            or original["bound"] != registration["bound"]
        ):
            raise ValueError("Pair identity/source/status differs from registration")
        phases = []
        for name in ("idle-baseline", "loaded"):
            phase = raw / name
            summary = json.loads((phase / "summary.json").read_text())
            containers = json.loads((phase / "containers.json").read_text())
            addresses = {}
            for container in containers:
                role = container["Config"]["Labels"]["com.docker.compose.service"]
                nets = container["NetworkSettings"]["Networks"]
                if role not in ("capture", "sink-capture"):
                    addresses[role] = next(iter(nets.values()))["IPAddress"]
            observed = summary["observations"]
            quiet = verify_quiet_capture(phase, observed["quiescence"], observed["captures"])
            if quiet != observed["quiescence_validation"] or quiet["status"] != "passed":
                raise ValueError("Quiescence reconstruction disagrees")
            manifest = json.loads((phase / "workload/manifest.json").read_text())
            for filename, expected in manifest["files_sha256"].items():
                if digest(phase / "workload" / filename) != expected:
                    raise ValueError("Workload hash changed")
            rebuilt = phase_metrics(phase, summary["parameters"], addresses, manifest)
            if rebuilt != json.loads((phase / "metrics.json").read_text()):
                raise ValueError("Offline phase metrics differ from stored evidence")
            phases.append(rebuilt)
        rebuilt = paired_metrics(
            {**original, "phases": phases},
            {
                **unit,
                "mode": "unsigned",
                "pair_id": json.loads((raw / "paired.json").read_text())["pair_id"],
                "scenario": "native-budget-mitigation-cost",
            },
        )
        rebuilt["client_classes"] = {p["phase"]: p["client_classes"] for p in phases}
        if rebuilt != json.loads((raw / "paired.json").read_text()):
            raise ValueError("Paired reconstruction disagrees")
        pairs.append(rebuilt)
        evidence.append({"raw": str(raw), "manifest_sha256": outcome["manifest_sha256"]})
    cells = []
    for condition in CONDITIONS:
        selected = [
            p
            for p in pairs
            if p["resolver"] == condition["resolver"] and p["profile"] == condition["profile"]
        ]
        if {p["repetition"] for p in selected} != set(range(1, 6)):
            raise ValueError("Missing or duplicate repetitions")
        summaries = {
            phase: {
                key: describe([p[phase][key] for p in selected])
                for key, value in selected[0][phase].items()
                if isinstance(value, (int, float)) or value is None
            }
            for phase in ("baseline", "loaded", "loaded_minus_baseline")
        }
        classes = {
            phase: {
                depth: {
                    key: describe([p["client_classes"][phase][depth][key] for p in selected])
                    for key in ("sent", "valid", "failed", "success", "p50_seconds", "p95_seconds")
                }
                for depth in ("0", "4", "8")
            }
            for phase in ("idle-baseline", "loaded")
        }
        cells.append({**condition, "pairs": 5, "summaries": summaries, "classes": classes})
    for cell in cells:
        default = next(c for c in cells if c["resolver"] == cell["resolver"] and c["profile"] == "default")
        metric = "tagged_upstream_dns_queries_per_attack_input"
        factor, reference = (c["summaries"]["loaded"][metric]["median"] for c in (cell, default))
        cell["contrast_with_default"] = {
            "tagged_query_factor_reduction_fraction": 1 - factor / reference if reference else None,
            **{
                phase + "_success_difference": cell["summaries"][phase]["benign_success_rate"]["median"]
                - default["summaries"][phase]["benign_success_rate"]["median"]
                for phase in ("baseline", "loaded")
            },
            "interpretation": "descriptive contrasts of cell medians, not additional paired observations",
        }
    return {
        "kind": "exploratory-native-budget-mitigation-cost",
        "valid_pairs": 30,
        "cells": cells,
        "pairs": pairs,
        "evidence": evidence,
        "registration_sha256": digest(directory / "registration.json"),
        "parser_source": inventory(root),
        "publisher_sha256": digest(Path(__file__)),
        "attempts": {
            status: sum(e["kind"] == "study" and e["status"] == status for e in events)
            for status in ("valid", "failed")
        },
        "limits": [
            "exploratory settings/workload selected after diagnostics",
            "unsigned internal VM lab",
            "10 s fixed-rate windows; n=5; no significance or deployment ranking",
            "baseline-first; sampled affinity/quiescence/memory",
            "conditional successful-answer latency",
            "windowed namespace-tagged factors, not physical-wire amplification",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registration", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = aggregate(args.registration.resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    save(args.output / "aggregate.json", report, exclusive=True)
    csv_rows = []
    for pair in report["pairs"]:
        row = {k: pair[k] for k in ("resolver", "profile", "repetition", "raw_run_id")}
        for phase in ("baseline", "loaded", "loaded_minus_baseline"):
            for key, value in pair[phase].items():
                if isinstance(value, (int, float)) or value is None:
                    row[phase + "." + key] = value
        csv_rows.append(row)
    with (args.output / "pairs.csv").open("x") as stream:
        writer = csv.DictWriter(stream, fieldnames=sorted({k for row in csv_rows for k in row}))
        writer.writeheader()
        writer.writerows(csv_rows)
    (args.output / "report.md").write_text(markdown(report))
    save(
        args.output / "manifest.json",
        {"files_sha256": {p.name: digest(p) for p in args.output.iterdir() if p.is_file()}},
        exclusive=True,
    )
    print(args.output)


if __name__ == "__main__":
    main()
