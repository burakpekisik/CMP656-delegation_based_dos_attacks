"""Export standard scientific figures and a readable report from an immutable campaign aggregate."""

import json
import math
import os
import platform
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import ProjectConfig
from dns_mitigation_lab.experiments.campaign import CampaignError, _campaign_errors, _save
from dns_mitigation_lab.experiments.protocol import digest
from dns_mitigation_lab.provenance import checked_source_inventory

FAMILIES = ("bind-9.18", "bind-9.20", "unbound", "knot-6", "powerdns")
MODES = ("unsigned", "owned-signed")
PROFILES = {"default": ("#0072B2", "o"), "tightened": ("#D55E00", "s"), "relaxed": ("#009E73", "^")}
DNS_FACTOR = "tagged_upstream_dns_queries_per_attack_input"


@_campaign_errors
def load_aggregate(directory: Path) -> tuple[dict, dict]:
    manifest = json.loads((directory / "manifest.json").read_text())
    report = json.loads((directory / "aggregate.json").read_text())
    if (
        manifest["schema_version"] != 1
        or manifest["kind"] != "study-aggregate-publication"
        or manifest["status"] != "completed"
        or report["schema_version"] != 1
        or report["kind"] != "mitigation-cost-campaign-aggregate"
        or manifest["campaign_complete"] != report["campaign_complete"]
        or not {"aggregate.json", "pairs.csv"} <= manifest["files_sha256"].keys()
    ):
        raise CampaignError("Plotting requires a completed immutable aggregate publication")
    for name, expected in manifest["files_sha256"].items():
        path = directory / name
        if not path.resolve().is_relative_to(directory.resolve()) or digest(path) != expected:
            raise CampaignError("Aggregate bytes changed before scientific rendering")
    cells, pairs = report["cells"], report["pairs"]
    valid = report["valid_pairs"]
    complete = (
        bool(cells)
        and all(c["valid_pairs"] == c["required_pairs"] for c in cells)
        and valid == report["required_pairs"]
    )
    if (
        len(pairs) != valid
        or len({p["pair_id"] for p in pairs}) != valid
        or sum(c["valid_pairs"] for c in cells) != valid
        or not 0 <= valid <= report["required_pairs"]
        or report["campaign_complete"] is not complete
        or report["status"] != ("completed" if complete else "incomplete")
    ):
        raise CampaignError("Aggregate completeness/replication fields disagree")
    return manifest, report


def number(value: float | None, scale: float = 1) -> str:
    if value is None:
        return "—"
    if not math.isfinite(value):
        raise CampaignError("Report contains a non-finite measurement")
    return f"{value * scale:.4g}"


def cell_value(cell: dict, phase: str, metric: str) -> float | None:
    return cell["summaries"][phase].get(metric, {}).get("median")


def markdown_report(report: dict) -> str:
    status = "Complete supported matrix" if report["campaign_complete"] else "INCOMPLETE campaign"
    lines = [
        "# DNS resolver mitigation-cost observations",
        "",
        status,
        f"{report['valid_pairs']}/{report['required_pairs']} valid supported paired observations.",
        "",
        f"Campaign: `{report['campaign_id']}`. Protocol: `{report['protocol_id']}`.",
        "",
        "Pairs are the scientific replication unit. Tables show medians of per-run metrics and "
        "paired differences; queries are not pooled.",
        "",
        "Latency is conditional on expected-answer success. Failure counts and successful sample counts "
        "remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.",
        "",
    ]
    for mode in MODES:
        lines += [
            "## " + mode,
            "",
            "| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | "
            "Δ p50 (ms) | DNS/input | Δ send CPU (pp) |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for cell in report["cells"]:
            if cell["mode"] != mode:
                continue
            values = [
                cell["resolver"] + " / " + cell["profile"],
                f"{cell['valid_pairs']}/{cell['required_pairs']}",
                number(cell_value(cell, "loaded", "benign_success_rate"), 100),
                number(cell_value(cell, "loaded_minus_baseline", "benign_success_rate"), 100),
                number(cell_value(cell, "loaded_minus_baseline", "valid_latency_p50_seconds"), 1000),
                number(cell_value(cell, "loaded", DNS_FACTOR)),
                number(cell_value(cell, "loaded_minus_baseline", "resolver_common_send_cpu_fraction"), 100),
            ]
            lines.append("| " + " | ".join(values) + " |")
        lines.append("")
    for name, caption in (
        ("mitigation-cost", "Amplification and legitimate success"),
        ("client-latency", "Conditional client latency"),
        ("resolver-resources", "Resolver resource differences"),
        ("capture-factors", "Distinct capture factors"),
    ):
        lines += [f"![{caption}]({name}.png)", "", f"[PDF]({name}.pdf) · [SVG]({name}.svg)", ""]
    lines += [
        "## Native setting evidence",
        "",
        "| Arm | Resolver / profile | Observed native limits |",
        "|---|---|---|",
    ]
    native = {}
    for pair in report["pairs"]:
        key = (pair["mode"], pair["resolver"], pair["profile"])
        text = (
            "; ".join(
                f"{name}={json.dumps(record['value'])} ({record['source']})"
                for name, record in sorted(pair.get("native_limits", {}).items())
            )
            or "unavailable"
        )
        native.setdefault(key, set()).add(text)
    for (mode, resolver, profile), values in sorted(native.items()):
        lines.append(f"| {mode} | {resolver} / {profile} | " + " / ".join(sorted(values)) + " |")
    lines.append("")
    lines += [
        "## Interpretation boundaries",
        "",
        "Native budget semantics differ; equal numbers do not establish equivalent protections. "
        "BIND's observed RRset guard stays enabled; causal claims require per-run logs. "
        "Knot has only its verified default profile; unsupported interventions remain unavailable.",
        "",
        "Captures describe tagged attributable observation-window subsets. DNS messages, captured outgoing "
        "IPv4 records and byte factors are separate; shared/unknown attribution remains visible. "
        "Resolver/sink duplicates are not summed; physical-wire amplification remains unverified.",
        "",
        "Resolver CPU is separate from generators/observers. The main resource interval ends before later "
        "quiescence controls. Common-send CPU retains sampled coverage; cgroup memory maxima are sampled "
        "usage, not RSS or true peaks. Bounded sampled quiescence does not prove all future work drained.",
        "",
        "Short windows do not establish sustained capacity, robust tails or exclusive bare-metal placement. "
        "Legitimate failures are outcomes; invalid pacing/headroom/treatment cannot supply repetitions.",
        "",
        f"Recorded attempts: {len(report['attempts'])}; "
        f"unavailable planned pairs: {len(report['unavailable'])}.",
        "",
        "See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, "
        "native settings, raw references, parser identities and retained rejections.",
        "",
    ]
    return "\n".join(lines)


@_campaign_errors
def render_campaign(project: ProjectConfig, aggregate: Path, *, output: Path | None = None) -> Path:
    source = checked_source_inventory()
    environment = {
        name: digest(project.root / name) if (project.root / name).is_file() else None
        for name in ("pyproject.toml", "uv.lock")
    }
    manifest, report = load_aggregate(aggregate)
    input_digest = digest(aggregate / "manifest.json")
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.ft2font as ft2font
        import matplotlib.pyplot as plt
        import numpy
        import PIL
        from matplotlib import font_manager
        from matplotlib.lines import Line2D
    except ImportError as exc:
        raise CampaignError(
            "Scientific reporting requires: uv run --locked --group report dns-lab campaign render ..."
        ) from exc
    base = project.paths_for("study").reports.resolve()
    destination = (output or base / (report["campaign_id"] + "-report-" + uuid4().hex[:10])).resolve()
    if destination == base or not destination.is_relative_to(base):
        raise CampaignError("Report needs a new directory under study generated reports")
    destination.mkdir(parents=True, exist_ok=False)
    title = (
        report["campaign_id"]
        + "\n"
        + ("COMPLETE supported matrix" if report["campaign_complete"] else "INCOMPLETE")
        + f" · {report['valid_pairs']}/{report['required_pairs']} paired runs"
    )
    captions = {}

    def save(figure, name, caption):
        figure.suptitle(title + "\n" + caption, fontsize=11)
        figure.tight_layout(rect=(0, 0.10 if name == "mitigation-cost" else 0.025, 1, 1))
        figure.text(
            0.01,
            0.005,
            "Paired runs; short windows; conditional latency; capture subsets; sampled resources.",
            fontsize=7,
        )
        for extension, metadata in (
            ("png", {"Software": "CMP656 dns-lab"}),
            ("pdf", {"Creator": "CMP656 dns-lab", "CreationDate": None, "ModDate": None}),
            ("svg", {"Creator": "CMP656 dns-lab", "Date": None}),
        ):
            figure.savefig(destination / (name + "." + extension), dpi=150, metadata=metadata)
        plt.close(figure)
        captions[name] = caption

    with plt.rc_context(
        {
            "font.size": 8,
            "font.family": "DejaVu Sans",
            "axes.grid": True,
            "grid.alpha": 0.2,
            "svg.fonttype": "none",
        }
    ):
        figure, axes = plt.subplots(2, 5, figsize=(17, 7), squeeze=False)
        for row, mode in enumerate(MODES):
            for column, family in enumerate(FAMILIES):
                ax = axes[row][column]
                for profile, (color, marker) in PROFILES.items():
                    points = [
                        (p["loaded"].get(DNS_FACTOR), p["loaded"]["benign_success_rate"])
                        for p in report["pairs"]
                        if (p["mode"], p["resolver"], p["profile"]) == (mode, family, profile)
                    ]
                    points = [(x, y) for x, y in points if x is not None and y is not None]
                    if points:
                        ax.scatter(
                            [x for x, y in points],
                            [100 * y for x, y in points],
                            color=color,
                            marker=marker,
                            alpha=0.65,
                            s=25,
                        )
                ax.set(
                    title=family + " / " + mode,
                    xlabel="Tagged upstream DNS queries / attack input",
                    ylabel="Expected-answer success (%)",
                    ylim=(-2, 102),
                )
                ax.set_xscale("symlog", linthresh=1)
                if not any(p["mode"] == mode and p["resolver"] == family for p in report["pairs"]):
                    ax.text(0.5, 0.5, "No valid observations", ha="center", transform=ax.transAxes)
        handles = [
            Line2D([], [], color=color, marker=marker, linestyle="", label=profile)
            for profile, (color, marker) in PROFILES.items()
        ]
        figure.legend(handles=handles, loc="lower center", ncol=3, bbox_to_anchor=(0.5, 0.025))
        save(
            figure, "mitigation-cost", "Amplification versus legitimate success; each point is one paired run"
        )

        def categorical(name, caption, metrics):
            fig, panels = plt.subplots(2, len(metrics), figsize=(max(12, 6 * len(metrics)), 8), squeeze=False)
            for row, mode in enumerate(MODES):
                cells = [c for c in report["cells"] if c["mode"] == mode]
                labels = [c["resolver"] + "/" + c["profile"] for c in cells]
                for column, (phase, key, label, scale) in enumerate(metrics):
                    ax = panels[row][column]
                    for index, cell in enumerate(cells):
                        values = cell["summaries"][phase].get(key, {}).get("values", [])
                        values = [v for v in values if v is not None]
                        color, marker = PROFILES[cell["profile"]]
                        if values:
                            offsets = [(n - (len(values) - 1) / 2) * 0.05 for n in range(len(values))]
                            ax.scatter(
                                [index + v for v in offsets],
                                [v * scale for v in values],
                                c=color,
                                marker=marker,
                                s=20,
                                alpha=0.55,
                            )
                            median = cell_value(cell, phase, key)
                            ax.plot(
                                [index - 0.2, index + 0.2], [median * scale] * 2, color="black", linewidth=1.5
                            )
                    ax.set_xticks(range(len(labels)), labels, rotation=65, ha="right")
                    ax.set(title=mode, ylabel=label)
                    ax.axhline(0, color="gray", linewidth=0.7)
            save(fig, name, caption + "; black bars show cell medians")

        categorical(
            "client-latency",
            "Successful-client latency deltas; loaded minus baseline; p95 needs >=20 successes/phase",
            [
                ("loaded_minus_baseline", "valid_latency_p50_seconds", "Δ successful-client p50 (ms)", 1000),
                (
                    "loaded_minus_baseline",
                    "valid_latency_p95_seconds",
                    "Δ descriptive p95 (ms)",
                    1000,
                ),
            ],
        )
        categorical(
            "resolver-resources",
            "Resolver resource differences; observation and common-send windows remain distinct",
            [
                (
                    "loaded_minus_baseline",
                    "resolver_common_send_cpu_fraction",
                    "Δ send CPU (percentage points)",
                    100,
                ),
                (
                    "loaded_minus_baseline",
                    "resolver_observation_cpu_seconds",
                    "Δ main observation CPU (s)",
                    1,
                ),
                (
                    "loaded_minus_baseline",
                    "resolver_observation_sampled_max_memory_bytes",
                    "Δ sampled max cgroup usage (KiB)",
                    1 / 1024,
                ),
            ],
        )
        categorical(
            "capture-factors",
            "Loaded attack: distinct DNS-message, outgoing IPv4 record and IPv4-byte factors",
            [
                ("loaded", DNS_FACTOR, "Tagged DNS queries / attack input", 1),
                (
                    "loaded",
                    "capture_tagged_outgoing_ipv4_packets_per_attack_input",
                    "Outgoing IPv4 records / input",
                    1,
                ),
                (
                    "loaded",
                    "capture_tagged_outgoing_ipv4_bytes_per_attack_input_ipv4_bytes",
                    "Outgoing / input IPv4 bytes",
                    1,
                ),
            ],
        )
    (destination / "report.md").write_text(markdown_report(report))
    font = Path(font_manager.findfont("DejaVu Sans"))
    if (
        checked_source_inventory() != source
        or digest(aggregate / "manifest.json") != input_digest
        or load_aggregate(aggregate) != (manifest, report)
        or environment
        != {
            name: digest(project.root / name) if (project.root / name).is_file() else None
            for name in environment
        }
    ):
        raise CampaignError("Source aggregate or rendering code changed before publication")
    files = {p.name: digest(p) for p in destination.iterdir() if p.is_file()}
    for path in destination.iterdir():
        if path.is_file():
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
    _save(
        destination / "manifest.json",
        {
            "schema_version": 1,
            "kind": "scientific-campaign-report",
            "status": "completed",
            "campaign_complete": report["campaign_complete"],
            "created_at": datetime.now(UTC).isoformat(),
            "campaign_id": report["campaign_id"],
            "protocol_id": report["protocol_id"],
            "aggregate": str(aggregate),
            "aggregate_manifest_sha256": input_digest,
            "renderer_source_sha256": source,
            "aggregate_source_sha256": manifest["source_sha256"],
            "environment_inputs_sha256": environment,
            "runtime": {
                "python": platform.python_version(),
                "matplotlib": matplotlib.__version__,
                "numpy": numpy.__version__,
                "pillow": PIL.__version__,
                "freetype": ft2font.__freetype_version__,
                "backend": matplotlib.get_backend(),
                "font": str(font),
                "font_sha256": digest(font),
            },
            "figures": captions,
            "files_sha256": files,
            "note": "rendered aggregate observations only; missing data are omitted, never plotted as zero",
        },
    )
    descriptor = os.open(destination, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return destination
