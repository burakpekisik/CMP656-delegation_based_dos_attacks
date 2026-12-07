"""Per-cell p95 benign latency from verified published aggregates (offline, read-only, no raw data).

ADR0025 rule: a descriptive nearest-rank p95 exists only with at least 20 successful answers in the phase;
otherwise the value stays missing. p95 is conditional on successful answers: timeouts are excluded and appear
only in the success rate. Values are the aggregates' stored per-phase values; nothing is recomputed from
raw data.

Usage: tail_latency.py [--root DIR] [--figure OUTDIR] [--json FILE]  (markdown table on stdout)
"""

import argparse
import hashlib
import json
import statistics
from collections import defaultdict
from pathlib import Path

MINIMUM_SUCCESSES = 20
ARMS = {
    "study (main 130 pairs)": "study-continuation-20261206T152357Z-aggregate-afd264c253",
    "knot source variants": "campaign-20261207T010046Z-700249ffd8e1-aggregate-7d0ef97951",
    "bind 9.16 controls": "study-continuation-bind916-20261207T042219Z-aggregate-7bc2a99f04",
    "original loopback": "campaign-20261207T051808Z-0ed3b0e8cb00-aggregate-14344d0aed",
    "60 s sensitivity": "campaign-20261207T084955Z-b5f4edcbc3d0-aggregate-bc69c940f5",
    "hickory": "hickory-continuation-20261207-aggregate-e9aaed990d",
}


def p95(phase: dict) -> float | None:
    """Stored nearest-rank p95 in ms, only when the ADR0025 minimum of successes is met."""
    value = phase.get("valid_latency_p95_seconds")
    if (
        value is None
        or phase.get("valid_latency_p95_status") != "descriptive-nearest-rank"
        or phase["valid_latency_samples"] < MINIMUM_SUCCESSES
    ):
        return None
    return value * 1000


def summary(values: list[float]) -> dict | None:
    return (
        {"median": statistics.median(values), "min": min(values), "max": max(values), "n": len(values)}
        if values
        else None
    )


def cells(report: dict) -> list[dict]:
    rows = defaultdict(list)
    for pair in report["pairs"]:
        rows[(pair["mode"], pair["resolver"], pair["profile"])].append(pair)
    out = []
    for key, pairs in sorted(rows.items()):
        base = [(p["raw_run_id"], p95(p["baseline"]), p95(p["loaded"])) for p in pairs]
        out.append(
            {
                "mode": key[0],
                "resolver": key[1],
                "profile": key[2],
                "runs": len(pairs),
                "baseline_p95_ms": summary([b for _, b, _ in base if b is not None]),
                "loaded_p95_ms": summary([x for _, _, x in base if x is not None]),
                "delta_p95_ms": summary([x - b for _, b, x in base if b is not None and x is not None]),
                "loaded_success_rate": summary([p["loaded"]["benign_success_rate"] for p in pairs]),
                "minimum_successes": min(
                    min(p["baseline"]["valid_latency_samples"], p["loaded"]["valid_latency_samples"])
                    for p in pairs
                ),
                "runs_without_loaded_p95": [
                    {"raw_run_id": r, "reason": f"fewer than {MINIMUM_SUCCESSES} successful answers"}
                    for (r, _, x), p in zip(base, pairs, strict=True)
                    if x is None and p["loaded"]["valid_latency_samples"] < MINIMUM_SUCCESSES
                ],
                "max_loaded_p95_run": max(
                    ((x, r) for r, _, x in base if x is not None), default=(None, None)
                ),
            }
        )
    return out


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(root: Path, name: str) -> tuple[dict, Path]:
    directory = root / name
    manifest = json.loads((directory / "manifest.json").read_text())
    for file, expected in manifest["files_sha256"].items():
        if sha256(directory / file) != expected:
            raise ValueError(f"Aggregate bytes changed: {directory / file}")
    report = json.loads((directory / "aggregate.json").read_text())
    if report.get("status") != "completed" or len(report["pairs"]) != report["valid_pairs"]:
        raise ValueError(f"Aggregate is not a completed publication: {directory}")
    return report, directory


def fmt(item: dict | None) -> str:
    if item is None:
        return "missing"
    text = lambda v: f"{v:.0f}" if v >= 1000 else f"{v:.3g}"  # noqa: E731
    if item["min"] == item["max"]:
        return text(item["median"])
    return f"{text(item['median'])} ({text(item['min'])} to {text(item['max'])})"


def markdown(result: dict) -> str:
    lines = []
    for arm, rows in result.items():
        lines += [
            f"### {arm}",
            "",
            "| Mode | Resolver | Profile | Runs | Baseline p95 (ms) | Loaded p95 (ms) | Δ p95 (ms) | "
            "Loaded success | Min successes/phase |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for c in rows:
            lines.append(
                f"| {c['mode']} | {c['resolver']} | {c['profile']} | {c['runs']} | "
                f"{fmt(c['baseline_p95_ms'])} | {fmt(c['loaded_p95_ms'])} | {fmt(c['delta_p95_ms'])} | "
                f"{fmt(c['loaded_success_rate'])} | {c['minimum_successes']} |"
            )
        lines.append("")
    return "\n".join(lines)


def figure(result: dict, inputs: dict, output: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows = [(arm, c) for arm, cs in result.items() for c in cs if c["loaded_p95_ms"] and c["baseline_p95_ms"]]
    fig, ax = plt.subplots(figsize=(8, max(4, 0.22 * len(rows) + 1)))
    for y, (_, c) in enumerate(rows):
        b, ld = c["baseline_p95_ms"], c["loaded_p95_ms"]
        ax.plot([b["min"], b["max"]], [y - 0.12] * 2, color="#7f7f7f", lw=1)
        ax.plot([ld["min"], ld["max"]], [y + 0.12] * 2, color="#d62728", lw=1)
        ax.scatter(b["median"], y - 0.12, color="#7f7f7f", s=14, label="idle baseline" if y == 0 else None)
        ax.scatter(ld["median"], y + 0.12, color="#d62728", s=14, label="loaded" if y == 0 else None)
    ax.set_yticks(range(len(rows)))
    labels = [f"{a.split(' (')[0]}: {c['resolver']} {c['profile']} {c['mode'][:3]}" for a, c in rows]
    ax.set_yticklabels(labels, fontsize=5)
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.set_xlabel("Benign p95 latency of successful answers (ms, log scale; median and min to max over runs)")
    ax.grid(alpha=0.3, which="both", axis="x")
    ax.legend(loc="lower right", fontsize=7)
    ax.set_title("p95 latency, loaded against idle baseline (conditional on success; cells with p95 only)")
    output.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "svg", "png"):
        fig.savefig(output / f"tail-latency-p95.{ext}", dpi=150, bbox_inches="tight")
    plt.close(fig)
    files = {f"tail-latency-p95.{e}": sha256(output / f"tail-latency-p95.{e}") for e in ("pdf", "svg", "png")}
    (output / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "kind": "tail-latency-figure",
                "generator": "scripts/tail_latency.py",
                "rule": f"p95 only with at least {MINIMUM_SUCCESSES} successes; stored aggregate values only",
                "input_aggregates": inputs,
                "files_sha256": files,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("data/study/processed"))
    parser.add_argument("--figure", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    result, inputs = {}, {}
    for arm, name in ARMS.items():
        report, directory = load(args.root, name)
        result[arm] = cells(report)
        inputs[name] = sha256(directory / "aggregate.json")
    if args.json:
        args.json.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if args.figure:
        figure(result, inputs, args.figure)
    print(markdown(result))
