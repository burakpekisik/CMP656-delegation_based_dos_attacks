# ruff: noqa: E501
"""Audit which capacity pilot was selected for every cell of every frozen protocol (offline, read-only).

For each frozen protocol the referenced capacity analyses are the selected evidence. Every other pilot
attempt in data/pilot/raw for the same cell, attack rate, window, target treatment and DNSSEC arm is listed
with its outcome (valid, invalid with reasons, failed with the recorded error). Nothing is reclassified: the
outcome of an analyzed attempt is read from its stored analysis, a failed attempt from its summary.

Flags (descriptive, never hidden):
- passing-rerun-after-nonpassing: the selected attempt passed, an earlier attempt for the cell did not;
- selected-not-first-valid: another valid attempt for the cell exists that is earlier than the selected one;
- another-valid-attempt-later: further valid attempts exist after the selected one and were not selected.
Selection is outcome-independent only if the gate is infrastructure admission (delivery, headroom,
quiescence); the audit reports what was selected, not whether it was justified. Pilot directories of the
isolated profile-calibration worktree are read through the raw paths recorded in the protocols.

Usage: pilot_selection_audit.py [--root DIR] [--json FILE] [--markdown FILE]
"""

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

GATES = ("calibration", "quiescence", "dnssec")


def classify_analysis(report: dict) -> tuple[str, list[str]]:
    reasons = []
    if report.get("bounded_delivery_valid") is not True:
        reasons.append("delivery")
    for phase in report["phases"]:
        for gate in ("delivery", *GATES):
            status = phase.get(gate, {}).get("status")
            if status not in (None, "passed"):
                reasons.append(f"{phase['phase']}:{gate}")
    return ("valid", []) if not reasons else ("invalid", sorted(set(reasons)))


def key_of(plan: dict, pair_id: str) -> tuple:
    unit = next(u for u in plan["schedule"] if u["pair_id"] == pair_id)
    loaded = next(p for p in unit["phases"] if p["phase"] == "loaded")
    return (
        plan.get("dnssec_policy", {}).get("mode", "unsigned"),
        unit["resolver"],
        unit["profile"],
        plan["target_policy"]["mode"],
        loaded["attack_qps"],
        loaded["duration_seconds"],
        loaded.get("passes", 1),
    )


def load_pilots(roots: list[Path]) -> dict[str, dict]:
    analyses = defaultdict(list)
    for base in roots:
        for manifest in sorted((base / "processed").glob("*/manifest.json")):
            data = json.loads(manifest.read_text())
            if data.get("kind") == "derived-analysis-manifest":
                core = {
                    k: v
                    for k, v in data["analysis_source_sha256"].items()
                    if k not in ("cli.py", "experiments/protocol.py")
                }
                digest = hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()[:8]
                analyses[Path(data["raw_evidence"]).name].append((manifest.parent, digest))
    pilots = {}
    raws = sorted((r for base in roots for r in (base / "raw").iterdir() if r.is_dir()), key=lambda r: r.name)
    for raw in raws:
        try:
            summary = json.loads((raw / "summary.json").read_text())
            plan = json.loads((raw / "attempt-plan.json").read_text())
        except (OSError, ValueError):
            continue
        if summary.get("kind") not in ("paired-rate-calibration", "paired-signed-rate-calibration"):
            continue
        try:
            key = key_of(plan, summary["attempt_pair_id"])
        except (KeyError, StopIteration, IndexError):
            continue
        outcome = {"status": summary["status"], "reasons": []}
        if summary["status"] == "failed":
            error = str(summary.get("error", "")).split("; phase evidence")[0]
            outcome = {"status": "failed", "reasons": [error[:200]]}
        elif raw.name in analyses:
            directory, digest = analyses[raw.name][-1]
            status, reasons = classify_analysis(json.loads((directory / "analysis.json").read_text()))
            outcome = {
                "status": status,
                "reasons": reasons,
                "analysis": str(directory.name),
                "analyzer": digest,
            }
        else:
            outcome = {"status": "completed-not-analyzed", "reasons": []}
        pilots[raw.name] = {"raw": raw.name, "key": key, "outcome": outcome}
    return pilots


def audit(root: Path) -> list[dict]:
    protocols = []
    for directory in sorted((root / "data/study/processed").glob("protocol-*")):
        protocol = json.loads((directory / "protocol.json").read_text())
        if protocol["status"] == "frozen":
            protocols.append(protocol)
    roots = {root / "data/pilot"}
    for protocol in protocols:
        roots |= {Path(e["raw"]).parents[1] for e in protocol["capacity_evidence"]}
    pilots = load_pilots(sorted(roots))
    by_key = defaultdict(list)
    for item in pilots.values():
        by_key[item["key"]].append(item)
    campaigns = defaultdict(list)
    for manifest in (root / "data/study/campaigns").glob("campaign-*/manifest.json"):
        campaigns[json.loads(manifest.read_text()).get("protocol_id")].append(manifest.parent.name)
    rows = []
    for protocol in protocols:
        for cell in protocol["required_cells"]:
            entries = [e for e in protocol["capacity_evidence"] if e["cell"] == cell]
            chosen = [e for e in entries if e["eligible"]]
            chosen_raw = [Path(e["raw"]).name for e in chosen]
            supplied_ineligible = {Path(e["raw"]).name: e["reasons"] for e in entries if not e["eligible"]}
            selected = [pilots[r] for r in chosen_raw if r in pilots]
            key = selected[0]["key"] if selected else None
            others = [dict(p) for p in by_key.get(key, []) if p["raw"] not in chosen_raw] if key else []
            for other in others:
                if other["raw"] in supplied_ineligible:
                    other["supplied_to_protocol_but_ineligible"] = supplied_ineligible[other["raw"]]
            flags = []
            if selected and all(x["outcome"]["status"] == "valid" for x in selected):
                first = min(x["raw"] for x in selected)
                earlier = [p for p in others if p["raw"] < first]
                if any(p["outcome"]["status"] != "valid" for p in earlier):
                    flags.append("passing-rerun-after-nonpassing")
                if any(p["outcome"]["status"] == "valid" for p in earlier):
                    flags.append("selected-not-first-valid")
                if any(p["outcome"]["status"] == "valid" for p in others if p["raw"] > first):
                    flags.append("another-valid-attempt-later")
            rows.append(
                {
                    "protocol_id": protocol["protocol_id"],
                    "kind": protocol["kind"],
                    "campaigns": sorted(campaigns.get(protocol["protocol_id"], [])),
                    "cell": cell,
                    "selected": sorted(selected, key=lambda p: p["raw"]),
                    "selected_not_found": [r for r in chosen_raw if r not in pilots],
                    "other_attempts": sorted(others, key=lambda p: p["raw"]),
                    "flags": flags,
                }
            )
    return rows


def describe(item: dict) -> str:
    outcome = item["outcome"]
    reasons = "; ".join(r.split("; phase evidence")[0][:110] for r in outcome["reasons"])
    note = item.get("supplied_to_protocol_but_ineligible")
    return (
        f"`{item['raw']}` {outcome['status']}"
        + (f" [analyzer {outcome['analyzer']}]" if outcome.get("analyzer") else "")
        + (f" ({reasons})" if reasons else "")
        + (f" [supplied to the protocol, ineligible: {', '.join(note)}]" if note else "")
    )


def describe_all(items: list[dict]) -> str:
    return "; ".join(describe(i) for i in items) or "none"


def markdown(rows: list[dict]) -> str:
    lines = [
        "# Pilot selection audit",
        "",
        "Generated by `scripts/pilot_selection_audit.py` from the frozen protocols' referenced capacity analyses and",
        "every pilot attempt with the same cell, attack rate, window length, target treatment and DNSSEC arm (the",
        "`data/pilot/raw` directories, plus the isolated profile-calibration worktree that holds the main study's",
        "pilots). Outcomes come from the stored analyses or failed summaries; nothing is reclassified. The audit",
        "reports what was selected and what else was run; it does not by itself justify a selection.",
        "",
    ]
    protocols = defaultdict(list)
    for row in rows:
        protocols[(row["protocol_id"], row["kind"], tuple(row["campaigns"]))].append(row)
    lines += [
        "## Summary per frozen protocol",
        "",
        "| Protocol | Kind | Campaigns | Cells | Cells with a selected pilot | With an earlier non-passing attempt "
        "| With another valid attempt | With a later valid attempt not selected |",
        "|---|---|---|---|---|---|---|---|",
    ]

    def valid(items):
        return any(o["outcome"]["status"] == "valid" for o in items)

    for (pid, kind, camps), items in protocols.items():
        lines.append(
            f"| `{pid}` | {kind} | {len(camps) or 'none (unused)'} | {len(items)} | "
            f"{sum(1 for r in items if r['selected'])} | "
            f"{sum(1 for r in items if 'passing-rerun-after-nonpassing' in r['flags'])} | "
            f"{sum(1 for r in items if valid(r['other_attempts']))} | "
            f"{sum(1 for r in items if 'another-valid-attempt-later' in r['flags'])} |"
        )
    lines += ["", "## Flagged selections", ""]
    flagged = [r for r in rows if r["flags"] or r["selected_not_found"]]
    if not flagged:
        lines.append("None.")
    for r in flagged:
        c = r["cell"]
        lines.append(
            f"- `{r['protocol_id']}` {c['mode']} {c['resolver']} {c['profile']}: flags {r['flags'] or 'none'}"
        )
        lines.append(
            f"  - selected: {describe_all(r['selected'])}"
            + (f"; not found: {r['selected_not_found']}" if r["selected_not_found"] else "")
        )
        for o in r["other_attempts"]:
            lines.append(f"  - other: {describe(o)}")
    lines += ["", "## Every cell", ""]
    for (pid, kind, _), items in protocols.items():
        lines += [
            f"### `{pid}` ({kind})",
            "",
            "| Mode | Resolver | Profile | Selected | Other attempts (same cell, rate, window, arm) | Flags |",
            "|---|---|---|---|---|---|",
        ]
        for r in items:
            c = r["cell"]
            lines.append(
                f"| {c['mode']} | {c['resolver']} | {c['profile']} | {describe_all(r['selected'])} | "
                f"{'<br>'.join(describe(o) for o in r['other_attempts']) or 'none'} | {', '.join(r['flags']) or '-'} |"
            )
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--json", type=Path)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--preface", type=Path, help="hand-written findings placed after the title")
    args = parser.parse_args()
    rows = audit(args.root)
    if args.json:
        args.json.write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
    text = markdown(rows)
    if args.preface:
        head, _, rest = text.partition("\n\n")
        text = head + "\n\n" + args.preface.read_text().rstrip("\n") + "\n\n" + rest
    if args.markdown:
        args.markdown.write_text(text + "\n")
    else:
        print(text)
