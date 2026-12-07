"""Compile proposal-aligned paired schedules without launching services or writing raw evidence."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import asdict
from itertools import product

from dns_mitigation_lab.config import (
    CACHEFLUSH_NS_PER_DELEGATION,
    CACHEFLUSH_TTL_SECONDS,
    ConfigError,
    ExperimentConfig,
    ProjectConfig,
    dnssec_policy,
    load_resolver_config,
    load_upstream_config,
    target_policy,
)

REQUIRED_STUDY_RESOLVERS = ("bind-9.18", "bind-9.20", "knot-6", "unbound", "powerdns")


def cache_setting(experiment: ExperimentConfig, resolver: str) -> dict:
    """CacheFlush arm: the declared native cache values for this cell (empty means native default)."""
    mode = {"cacheflush-default-cache": "default", "cacheflush-calibrated-cache": "calibrated"}.get(
        experiment.scenario, "calibration"
    )
    return {"mode": mode, "knobs": dict(experiment.cache["values"].get(resolver, {}))}


def cacheflush_phase(project: ProjectConfig, experiment: ExperimentConfig, rate: int | None) -> dict:
    if not rate or not experiment.benign_qps or not experiment.duration_seconds or experiment.passes != 1:
        raise ConfigError("CacheFlush recipes need one attack rate, benign rate, duration and a single pass")
    return {
        "cacheflush": {
            "variant": "ns-referral",
            "warm_names": experiment.benign_qps * experiment.duration_seconds,
            "delegations": rate * experiment.duration_seconds,
            "ns_per_delegation": CACHEFLUSH_NS_PER_DELEGATION,
            "ns_ttl": CACHEFLUSH_TTL_SECONDS,
            "seed": project.study.seed,
        }
    }


def build_plan(project: ProjectConfig, experiment: ExperimentConfig, *, plan_id: str | None = None) -> dict:
    """Keep unsupported cells and unknown workload values visible in a non-executable plan."""
    plan_id = plan_id or "p" + uuid.uuid4().hex
    if not re.fullmatch(r"p[0-9a-f]{32}", plan_id):
        raise ConfigError("plan_id: expected p followed by 32 lowercase hexadecimal characters")
    upstream = load_upstream_config(project)
    resolvers = {name: load_resolver_config(project, name) for name in experiment.resolvers}
    cells = list(
        product(
            experiment.resolvers,
            experiment.profiles,
            experiment.attack_qps or (None,),
            range(1, project.study.repetitions + 1),
        )
    )

    def order(cell: tuple) -> bytes:
        # Hash ordering is deterministic across Python versions; save the full order for replay.
        key = json.dumps([project.study.seed, *cell], separators=(",", ":")).encode()
        return hashlib.sha256(key).digest()

    schedule = []
    unsupported = []
    for resolver, profile in product(experiment.resolvers, experiment.profiles):
        if profile not in resolvers[resolver].profiles:
            unsupported.append({"resolver": resolver, "profile": profile})
    for index, (resolver, profile, rate, repetition) in enumerate(sorted(cells, key=order), 1):
        pair_id = f"{plan_id}-u{index:06d}"
        phases = []
        for phase, suffix in (("idle-baseline", "b"), ("loaded", "l")):
            run_id = f"{pair_id}-{suffix}"
            loaded = phase == "loaded"
            phases.append(
                {
                    "run_id": run_id,
                    "phase": phase,
                    "status": "planned",
                    "benign_namespace": "b-" + run_id,
                    "attack_namespace": "a-" + run_id if loaded else None,
                    "attack_qps": rate if loaded else 0,
                    "benign_qps": experiment.benign_qps,
                    "duration_seconds": experiment.duration_seconds,
                    **({"passes": experiment.passes} if experiment.passes > 1 else {}),
                    **(cacheflush_phase(project, experiment, rate) if experiment.cache is not None else {}),
                }
            )
        schedule.append(
            {
                "pair_id": pair_id,
                "resolver": resolver,
                "profile": profile,
                "profile_supported": profile in resolvers[resolver].profiles,
                "repetition": repetition,
                "scenario": experiment.scenario,
                "attack_qps_condition": rate,
                "phases": phases,
                **(
                    {"cache_setting": cache_setting(experiment, resolver)}
                    if experiment.cache is not None
                    else {}
                ),
            }
        )
    inputs = [
        project.root / "configs" / name
        for name in ("study.toml", "lab.toml", "upstream.toml", f"experiments/{experiment.id}.toml")
    ] + [project.root / "configs/resolvers" / f"{name}.toml" for name in resolvers]
    inputs += sorted((project.root / "src/dns_mitigation_lab").rglob("*.py"))
    for name in ("lab/compose.yaml", "lab/task-affinity.c", "pyproject.toml", "uv.lock"):
        if (project.root / name).is_file():
            inputs.append(project.root / name)
    missing = [
        name
        for name, value in (
            ("attack_qps", experiment.attack_qps),
            ("benign_qps", experiment.benign_qps),
            ("duration_seconds", experiment.duration_seconds),
        )
        if not value
    ]
    return {
        "schema_version": 1,
        "kind": "paired-mitigation-cost-plan",
        "status": "planned",
        "plan_id": plan_id,
        "experiment": experiment.id,
        "stage": experiment.stage.value,
        "seed": project.study.seed,
        "ordering": "sha256-of-seed-and-cell-v1",
        "repetitions": project.study.repetitions,
        "upstream": upstream,
        "target_policy": target_policy(project, experiment.target_mode),
        "dnssec_policy": dnssec_policy(experiment.dnssec_mode),
        "network": {"subnet": str(project.lab.subnet), "internal": project.lab.internal},
        "resolvers": {name: asdict(config) for name, config in resolvers.items()},
        "input_sha256": {
            str(path.relative_to(project.root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in inputs
        },
        "execution_ready": False,
        "proposal_coverage": {
            "reference": "docs/planning/proposal-compliance.md",
            "missing_resolvers": sorted(set(REQUIRED_STUDY_RESOLVERS) - resolvers.keys()),
            "missing_profiles": sorted({"default", "tightened", "relaxed"} - set(experiment.profiles)),
        },
        "readiness": {
            "unsupported_cells": unsupported,
            "uncalibrated_workload_fields": missing,
            "pending_methodology": [
                "Q02: signed DNSSEC baseline",
                "Q03: pilot and matrix freeze",
                "Q04: original loopback wildcard targets and capture coverage",
            ],
            "unimplemented": [
                "measurement-time workload lifecycle and outstanding-work drain",
                "affinity continuity and host/generator/authority headroom checks during load",
                "wire-validated benign answers, latency and delivered-rate attribution",
                "capture parsing, amplification and full-load collection validity",
                "measured-run lifecycle and immutable evidence",
            ],
        },
        "schedule": schedule,
    }
