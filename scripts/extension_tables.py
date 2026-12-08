"""Offline per-cell tables from published aggregates (read-only; study-2026-12-06 metric definitions)."""

import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

P = Path("/home/ali_burak/Projects/CMP656/data/study/processed")


def load(name):
    return json.loads((P / name / "aggregate.json").read_text())


def cells(agg, only_valid=True):
    rows = defaultdict(list)
    for p in agg["pairs"]:
        rows[(p["mode"], p["resolver"], p["profile"])].append(p)
    return rows


def rng(vals, scale=1.0, digits=4):
    vals = [v * scale for v in vals if v is not None]
    if not vals:
        return None
    return (statistics.median(vals), min(vals), max(vals))


def num(x, d=3):
    text = f"{x:.{d}g}"
    return f"{x:.0f}" if "e" in text else text


def f(t, d=3):
    if t is None:
        return "n/a"
    if t[1] == t[2]:
        return num(t[0], d)
    return f"{num(t[0], d)} ({num(t[1], d)} to {num(t[2], d)})"


def row(ps):
    L = [p["loaded"] for p in ps]
    B = [p["baseline"] for p in ps]
    D = [p["loaded_minus_baseline"] for p in ps]
    return {
        "n": len(ps),
        "bsucc": rng([b["benign_success_rate"] for b in B]),
        "lsucc": rng([x["benign_success_rate"] for x in L]),
        "dp50": rng([d["valid_latency_p50_seconds"] for d in D], 1000),
        "dcpu": rng([d["resolver_common_send_cpu_fraction"] for d in D], 100),
        "up": rng([x["tagged_upstream_dns_queries_per_attack_input"] for x in L]),
        "tgt": rng([x["tagged_target_dns_queries_per_attack_input"] for x in L]),
        "rec": rng([x["capture_tagged_outgoing_ipv4_packets_per_attack_input"] for x in L]),
        "byt": rng([x["capture_tagged_outgoing_ipv4_bytes_per_attack_input_ipv4_bytes"] for x in L]),
    }


def md(rows, extra_target=False):
    h = (
        "| Mode | Resolver | Profile | n | Baseline success | Loaded success | Δ p50 (ms) | Δ send CPU (pp) "
        "| Upstream queries/input | Target queries/input | Capture IPv4 records/input | IPv4 byte factor |"
    )
    out = [h, "|" + "---|" * 12]
    for k, ps in sorted(rows.items()):
        r = row(ps)
        out.append(
            "| "
            + " | ".join(
                [
                    *k,
                    str(r["n"]),
                    f(r["bsucc"]),
                    f(r["lsucc"]),
                    f(r["dp50"]),
                    f(r["dcpu"]),
                    f(r["up"]),
                    f(r["tgt"]),
                    f(r["rec"]),
                    f(r["byt"]),
                ]
            )
            + " |"
        )
    return "\n".join(out)


def compare(a, b, label):
    """Per-cell median differences b minus a for cells present in both (unsigned only)."""
    ra, rb = cells(a), cells(b)
    out = [
        f"| Mode | Resolver | Profile | {label} Δ send CPU (pp) | Δ p50 (ms) | Loaded success "
        "| Δ send CPU (pp) | Δ p50 (ms) | Loaded success |",
        "|" + "---|" * 9,
    ]
    for k in sorted(set(ra) & set(rb)):
        x, y = row(ra[k]), row(rb[k])
        out.append(
            "| "
            + " | ".join(
                [*k, f(x["dcpu"]), f(x["dp50"]), f(x["lsucc"]), f(y["dcpu"]), f(y["dp50"]), f(y["lsucc"])]
            )
            + " |"
        )
    return "\n".join(out)


if __name__ == "__main__":
    if sys.argv[1] == "--compare":
        print(compare(load(sys.argv[2]), load(sys.argv[3]), sys.argv[4]))
        raise SystemExit
    for name in sys.argv[1:]:
        a = load(name)
        print(f"### {name} pairs={len(a['pairs'])}")
        print(md(cells(a)))
