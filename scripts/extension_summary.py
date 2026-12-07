"""Print a descriptive per-cell markdown table from valid campaign analyses (offline, read-only)."""

import argparse
import glob
import json
import statistics
from collections import defaultdict
from pathlib import Path


def valid_analyses(campaign: Path):
    for file in sorted(glob.glob(str(campaign / "journal/*.json"))):
        event = json.loads(Path(file).read_text())
        if event["type"] == "attempt-finished" and event["outcome"]["status"] == "valid":
            yield json.loads((Path(event["outcome"]["analysis"]) / "analysis.json").read_text())


def fmt(values):
    values = [v for v in values if v is not None]
    return f"{statistics.median(values):.3g}" if values else "n/a"


def table(campaigns, exclude=()):
    rows = defaultdict(list)
    for campaign in campaigns:
        for report in valid_analyses(campaign):
            sel, mode = report["selection"], report.get("dnssec_policy", {}).get("mode", "unsigned")
            if (mode, sel["resolver"], sel["profile"]) in exclude:
                continue
            rows[(mode, sel["resolver"], sel["profile"])].append(report)
    lines = [
        "| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | "
        "Benign success | Loaded p50 latency (s) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for key, reports in sorted(rows.items()):
        loaded = [r["phases"][1] for r in reports]
        exp = [p["amplification"]["expansion"] for p in loaded]
        lines.append(
            "| "
            + " | ".join(
                [
                    *key,
                    str(len(reports)),
                    fmt([e["tagged_upstream_dns_queries_per_attack_input"] for e in exp]),
                    fmt([e["tagged_target_dns_queries_per_attack_input"] for e in exp]),
                    fmt([p["client"]["valid_answer_success_rate"] for p in loaded]),
                    fmt([p["client"]["median_valid_client_latency_seconds"] for p in loaded]),
                ]
            )
            + " |"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", type=Path, nargs="+")
    parser.add_argument("--exclude", action="append", default=[], help="mode:resolver:profile")
    args = parser.parse_args()
    print(table(args.campaign, {tuple(item.split(":")) for item in args.exclude}))
