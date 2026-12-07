"""CacheFlush NS-referral workload (ADR 0044): fresh 90-NS delegations and a legitimate warm set.

Deterministic from the study seed and the run identity; it never touches the original dnssim files or
their generators. Attack rows: one unique owner per row under its own delegation. Legitimate rows: W
explicit long-TTL A records, each queried exactly once in the window and once earlier in a warm-up.
"""

from __future__ import annotations

import hashlib
import re

from dns_mitigation_lab.common.dns import remap_zone
from dns_mitigation_lab.config import CACHEFLUSH_NS_PER_DELEGATION, CACHEFLUSH_TTL_SECONDS
from dns_mitigation_lab.workloads.dnssim import INPUTS, WorkloadError, dns_name, root_zone

VARIANT = "ns-referral"


def seeded_order(seed: int, run_id: str, label: str, items: list[str]) -> list[str]:
    """Deterministic permutation: sort by a hash of (seed, run, label, item); no global RNG state."""

    def key(item: str) -> bytes:
        return hashlib.sha256(f"{seed}|{run_id}|{label}|{item}".encode()).digest()

    return sorted(items, key=key)


def adapt_cacheflush(
    inputs: dict[str, bytes], phase: dict, root_ip: str, auth_ip: str, *, sink_ip: str | None = None
) -> tuple[dict, dict]:
    run_id = phase["run_id"]
    if not isinstance(run_id, str) or not re.fullmatch(r"p[0-9a-f]{32}-u[0-9]{6,}-[bl]", run_id):
        raise WorkloadError("Unsupported planned run ID")
    loaded = phase.get("phase") == "loaded"
    if phase.get("phase") not in ("loaded", "idle-baseline") or run_id[-1] != ("l" if loaded else "b"):
        raise WorkloadError("Run ID does not match the planned phase")
    spec = phase["cacheflush"]
    warm, delegations = spec["warm_names"], spec["delegations"]
    if (
        spec.get("variant") != VARIANT
        or spec["ns_per_delegation"] != CACHEFLUSH_NS_PER_DELEGATION
        or spec["ns_ttl"] != CACHEFLUSH_TTL_SECONDS
        or type(warm) is not int
        or type(delegations) is not int
        or warm < 1
        or delegations < 1
        or warm != phase["benign_qps"] * phase["duration_seconds"]
        or (loaded and delegations != phase["attack_qps"] * phase["duration_seconds"])
        or (not loaded and phase["attack_qps"] != 0)
        or type(spec["seed"]) is not int
        or phase.get("passes", 1) != 1
    ):
        raise WorkloadError("CacheFlush phase parameters are inconsistent with the planned rates")
    benign_token, attack_token = "b-" + run_id, "a-" + run_id
    if phase.get("benign_namespace") != benign_token or phase.get("attack_namespace") != (
        attack_token if loaded else None
    ):
        raise WorkloadError("Planned namespaces do not match the run identity")
    zone = inputs[INPUTS[2]].decode()
    if not re.search(r"(?m)^\$ORIGIN home\.lan\.\s", zone):
        raise WorkloadError("Unsupported upstream authority origin")
    wildcard = re.findall(r"(?m)^\*\s+IN\s+A\s+(127\.0\.0\.\d+)\s*$", zone)
    if len(wildcard) != 1:
        raise WorkloadError("Cannot establish the original benign wildcard A answer")
    # Original non-referral records stay; the benign wildcard is replaced by explicit warm records and
    # the original 50 x 1500 referrals by fresh 90-NS delegations.
    records = []
    for line in zone.splitlines():
        if line.startswith("attack") or re.fullmatch(r"\*\s+IN\s+A\s+127\.0\.0\.\d+\s*", line):
            continue
        records.append(line)
    ttl = CACHEFLUSH_TTL_SECONDS
    warm_names = [dns_name(f"b{n}.{benign_token}.home.lan.") for n in range(1, warm + 1)]
    records += [f"{name} {ttl} IN A {wildcard[0]}" for name in warm_names]
    owners = [dns_name(f"attack{n}.{attack_token}.home.lan.") for n in range(1, delegations + 1)]
    for n, owner in enumerate(owners, 1):
        for k in range(1, CACHEFLUSH_NS_PER_DELEGATION + 1):
            target = dns_name(f"ns{k}.fake{k}.fake{n}-{attack_token}.")
            records.append(f"{owner} {ttl} IN NS {target}")
    seed = spec["seed"]
    window_order = seeded_order(seed, run_id, "window", warm_names)
    warm_order = seeded_order(seed, run_id, "warmup", warm_names)
    attack_order = seeded_order(seed, run_id, "attack", owners)
    files = {
        "benign.txt": "".join(f"{name} A\n" for name in window_order),
        "attack.txt": "".join(f"{name} A\n" for name in attack_order) if loaded else "",
        "authority.zone": "\n".join(records) + "\n",
        "root.zone": root_zone(inputs, root_ip, auth_ip, sink_ip),
    }
    files["authority.zone"] = remap_zone(files["authority.zone"], root_ip, auth_ip)
    metadata = {
        "benign": {"queries": warm, "unique_names": warm, "expected_a": wildcard[0]},
        "attack": {"queries": delegations if loaded else 0, "unique_names": delegations if loaded else 0},
        "referrals": {
            "owners": delegations,
            "records": delegations * CACHEFLUSH_NS_PER_DELEGATION,
            "per_owner": CACHEFLUSH_NS_PER_DELEGATION,
            "namespace": attack_token,
        },
        "root_wildcard": {
            "original": "127.0.0.89",
            "effective": sink_ip or "127.0.0.89",
            "mode": "isolated-sink" if sink_ip else "original-loopback",
        },
        "cacheflush": {
            "variant": VARIANT,
            "seed": seed,
            "warm_names": warm,
            "delegations": delegations,
            "ns_per_delegation": CACHEFLUSH_NS_PER_DELEGATION,
            "ns_ttl": ttl,
            "warm_order": warm_order,
            "window_order": window_order,
            "expected_a": wildcard[0],
        },
    }
    return files, metadata
