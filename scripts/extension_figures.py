"""Render combined extension figures from published aggregates (offline, real data only)."""

import hashlib
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, str(Path(__file__).parent))
from extension_tables import cells, load  # noqa: E402

OUT = Path(sys.argv[1])
NAMES = {
    "S": "study-continuation-20261206T152357Z-aggregate-afd264c253",
    "K": "campaign-20261207T010046Z-700249ffd8e1-aggregate-7d0ef97951",
    "B": "study-continuation-bind916-20261207T042219Z-aggregate-7bc2a99f04",
    "L": "campaign-20261207T051808Z-0ed3b0e8cb00-aggregate-14344d0aed",
    "X": "campaign-20261207T084955Z-b5f4edcbc3d0-aggregate-bc69c940f5",
    "B162": "campaign-20261207T032630Z-49c9242beacf-aggregate-0499f8b10c",
}
A = {k: load(v) for k, v in NAMES.items()}
COLORS = {"default": "#1f77b4", "tightened": "#d62728", "relaxed": "#2ca02c"}


def save(fig, stem):
    for ext in ("pdf", "svg", "png"):
        fig.savefig(
            OUT / f"{stem}.{ext}",
            dpi=150,
            bbox_inches="tight",
            metadata={"Creator": "extension_figures.py"} if ext != "svg" else None,
        )
    plt.close(fig)


def knot_sweep():
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6), sharey=True)
    for ax, mode in zip(axes, ("unsigned", "owned-signed"), strict=False):
        for p in A["K"]["pairs"]:
            if p["mode"] != mode:
                continue
            ax.scatter(
                p["loaded"]["tagged_upstream_dns_queries_per_attack_input"],
                p["loaded"]["benign_success_rate"],
                c=COLORS[p["profile"]],
                s=28,
                alpha=0.8,
            )
        ax.set_title(f"Knot source variants, {mode}")
        ax.set_xlabel("Tagged upstream DNS queries per attack input (per run)")
        ax.set_ylim(0.9, 1.05)
        ax.grid(alpha=0.3)
    axes[0].set_ylabel("Loaded benign validated success")
    for k, c in COLORS.items():
        axes[1].scatter([], [], c=c, label=k)
    axes[1].legend(title="KR_COUNT_NO_NSADDR_LIMIT")
    save(fig, "knot-variant-sweep")


def historic():
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.8))
    keys = []
    for mode in ("unsigned", "owned-signed"):
        for src, res in (
            ("S", "bind-9.18"),
            ("S", "bind-9.20"),
            ("B", "bind-9.16.33"),
            ("B", "bind-9.16.6"),
            ("B162", "bind-9.16.2"),
        ):
            ps = [
                p
                for p in A[src]["pairs"]
                if p["mode"] == mode and p["resolver"] == res and p["profile"] == "default"
            ]
            if ps:
                keys.append((mode, res, ps))
    labels = [f"{r}\n{'unsigned' if m == 'unsigned' else 'signed'}" for m, r, _ in keys]
    metrics = [
        ("Loaded benign success", lambda p: p["loaded"]["benign_success_rate"]),
        (
            "Δ p50 (ms, loaded - baseline)",
            lambda p: (
                p["loaded_minus_baseline"]["valid_latency_p50_seconds"]
                and p["loaded_minus_baseline"]["valid_latency_p50_seconds"] * 1000
            ),
        ),
        (
            "Δ send-window CPU (pp)",
            lambda p: p["loaded_minus_baseline"]["resolver_common_send_cpu_fraction"] * 100,
        ),
    ]
    for ax, (title, fn) in zip(axes, metrics, strict=False):
        for i, (_, res, ps) in enumerate(keys):
            ys = [fn(p) for p in ps if fn(p) is not None]
            ax.scatter([i] * len(ys), ys, s=22, c="#d62728" if "9.16" in res else "#1f77b4", alpha=0.8)
        ax.set_xticks(range(len(keys)), labels, rotation=90, fontsize=7)
        ax.set_title(title, fontsize=9)
        ax.grid(alpha=0.3)
    axes[1].set_yscale("symlog", linthresh=1)
    save(fig, "bind916-vs-current-defaults")


def sixty():
    fig, axes = plt.subplots(1, 2, figsize=(11, 4))
    ra, rb = cells(A["S"]), cells(A["X"])
    ks = sorted(k for k in set(ra) & set(rb))
    for ax, field, title in (
        (axes[0], "resolver_common_send_cpu_fraction", "Δ send-window CPU (pp)"),
        (axes[1], "valid_latency_p50_seconds", "Δ p50 (ms)"),
    ):
        scale = 100 if "cpu" in field else 1000
        for i, k in enumerate(ks):
            for ps, dx, c in ((ra[k], -0.15, "#1f77b4"), (rb[k], 0.15, "#d62728")):
                ax.scatter(
                    [i + dx] * len(ps),
                    [p["loaded_minus_baseline"][field] * scale for p in ps],
                    s=14,
                    c=c,
                    alpha=0.8,
                )
        ax.set_xticks(range(len(ks)), [f"{k[1]}/{k[2]}" for k in ks], rotation=90, fontsize=7)
        ax.set_title(title)
        ax.grid(alpha=0.3)
    axes[0].scatter([], [], c="#1f77b4", label="10 s")
    axes[0].scatter([], [], c="#d62728", label="60 s, six passes")
    axes[0].legend()
    save(fig, "sixty-vs-ten-second")


OUT.mkdir(parents=True, exist_ok=True)
knot_sweep()
historic()
sixty()
files = {
    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(OUT.glob("*.*"))
    if p.name != "manifest.json"
}
(OUT / "manifest.json").write_text(
    json.dumps(
        {
            "kind": "extension-combined-figures",
            "inputs_aggregate_directories": NAMES,
            "files_sha256": files,
            "matplotlib": matplotlib.__version__,
            "note": "Per-run points from verified published aggregates; no fitted trends. Real data only.",
        },
        indent=1,
    )
    + "\n"
)
