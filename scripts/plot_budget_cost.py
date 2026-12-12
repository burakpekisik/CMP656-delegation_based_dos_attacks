"""Render verified budget-cost aggregate observations without inventing uncertainty (ADR 0046)."""

import argparse
import hashlib
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aggregate", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    def digest(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()

    source = json.loads(args.aggregate.read_text())
    if source["valid_pairs"] != 30 or len(source["cells"]) != 6:
        raise ValueError("Expected the complete six-cell follow-up")
    manifest = json.loads((args.aggregate.parent / "manifest.json").read_text())
    if digest(args.aggregate) != manifest["files_sha256"][args.aggregate.name]:
        raise ValueError("Aggregate hash mismatch")
    args.output.mkdir(parents=True, exist_ok=False)
    cells = sorted(
        source["cells"],
        key=lambda c: (c["resolver"], ("tightened", "default", "relaxed").index(c["profile"])),
    )
    labels = [
        c["resolver"] + "\n" + c["profile"] + "\n" + str(c["value"] if c["value"] is not None else "unset")
        for c in cells
    ]

    def export(fig, name):
        fig.tight_layout()
        for suffix in ("pdf", "svg", "png"):
            fig.savefig(args.output / f"{name}.{suffix}", dpi=180)
        plt.close(fig)

    fig, ax = plt.subplots(figsize=(8.5, 4.7))
    for c in cells:
        phase = c["summaries"]["loaded"]
        x = phase["tagged_upstream_dns_queries_per_attack_input"]
        y = phase["benign_success_rate"]
        color = "tab:blue" if c["resolver"] == "powerdns" else "tab:orange"
        marker = {"tightened": "v", "default": "o", "relaxed": "^"}[c["profile"]]
        ax.scatter(x["values"], [v * 100 for v in y["values"]], color=color, marker=marker, alpha=0.4)
        ax.scatter(
            x["median"],
            y["median"] * 100,
            color=color,
            marker=marker,
            s=90,
            label=c["resolver"] + " " + c["profile"],
        )
    ax.set(
        xlabel="Tagged upstream DNS queries / observed attack input",
        ylabel="Validated legitimate answers under attack (%)",
        ylim=(-3, 103),
        title="Native budget trade-off: five paired runs per setting",
    )
    ax.legend(fontsize=8, ncol=2)
    ax.grid(alpha=0.2)
    export(fig, "mitigation-tradeoff")

    fig, ax = plt.subplots(figsize=(10, 4.7))
    positions = np.arange(len(cells))
    for phase, offset, color in (("baseline", -0.18, "tab:gray"), ("loaded", 0.18, "tab:red")):
        summaries = [c["summaries"][phase]["benign_success_rate"] for c in cells]
        medians = [s["median"] * 100 for s in summaries]
        errors = [
            [(s["median"] - s["minimum"]) * 100 for s in summaries],
            [(s["maximum"] - s["median"]) * 100 for s in summaries],
        ]
        ax.bar(positions + offset, medians, 0.34, label=phase, color=color, yerr=errors, capsize=3)
    ax.set(
        xticks=positions,
        xticklabels=labels,
        ylabel="Validated legitimate answers (%)",
        ylim=(0, 108),
        title="Direct budget restriction at idle versus additional attack harm",
    )
    ax.legend()
    ax.text(
        0.01,
        0.98,
        "Medians and min–max ranges; n=5, no confidence intervals",
        transform=ax.transAxes,
        va="top",
        fontsize=8,
    )
    export(fig, "client-success")

    fig, ax = plt.subplots(figsize=(10, 4.7))
    summaries = [c["summaries"]["loaded_minus_baseline"]["resolver_common_send_cpu_fraction"] for c in cells]
    ax.bar(
        positions,
        [s["median"] * 100 for s in summaries],
        yerr=[
            [(s["median"] - s["minimum"]) * 100 for s in summaries],
            [(s["maximum"] - s["median"]) * 100 for s in summaries],
        ],
        capsize=3,
        color="tab:purple",
    )
    ax.set(
        xticks=positions,
        xticklabels=labels,
        ylabel="Loaded minus idle resolver CPU (percentage points)",
        title="Clock-aligned common-send CPU; n=5, median and min–max",
    )
    export(fig, "resolver-cpu-cost")

    fig, axes = plt.subplots(1, 2, figsize=(10, 4.7), sharey=True)
    for ax, phase in zip(axes, ("idle-baseline", "loaded"), strict=True):
        values = [[c["classes"][phase][str(d)]["success"]["median"] * 100 for d in (0, 4, 8)] for c in cells]
        picture = ax.imshow(values, vmin=0, vmax=100, cmap="viridis", aspect="auto")
        ax.set(
            xticks=range(3),
            xticklabels=("0", "4", "8"),
            yticks=positions,
            yticklabels=labels,
            xlabel="CNAME links",
            title=phase,
        )
        for row in range(6):
            for column in range(3):
                ax.text(
                    column,
                    row,
                    f"{values[row][column]:.0f}%",
                    ha="center",
                    va="center",
                    color="black" if values[row][column] > 65 else "white",
                    fontsize=8,
                )
    fig.colorbar(picture, ax=axes.ravel().tolist(), label="Median legitimate success (%)", fraction=0.025)
    fig.suptitle("Legitimate query classes (17 / 17 / 16 sent per phase; n=5)")
    # Shared colorbar needs an explicit layout rather than tight_layout.
    fig.subplots_adjust(left=0.16, right=0.88, bottom=0.15, top=0.85, wspace=0.25)
    for suffix in ("pdf", "svg", "png"):
        fig.savefig(args.output / f"query-classes.{suffix}", dpi=180)
    plt.close(fig)
    files = {p.name: digest(p) for p in args.output.iterdir() if p.is_file()}
    (args.output / "manifest.json").write_text(
        json.dumps(
            {
                "aggregate_sha256": digest(args.aggregate),
                "renderer_sha256": digest(Path(__file__)),
                "matplotlib": matplotlib.__version__,
                "files_sha256": files,
                "note": "Real verified observations; descriptive only",
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
