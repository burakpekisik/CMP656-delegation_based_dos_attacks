"""Read immutable planned phase inputs before materialization or execution preparation."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict
from pathlib import Path

from dns_mitigation_lab.config import (
    CACHE_KNOBS,
    CACHEFLUSH_NS_PER_DELEGATION,
    CACHEFLUSH_TTL_SECONDS,
    ORIGINAL_SCENARIO,
    SCENARIOS,
    ProjectConfig,
    dnssec_policy,
    load_experiment_config,
    load_resolver_config,
    load_upstream_config,
    target_policy,
)
from dns_mitigation_lab.provenance import checked_source_inventory


class PlanError(ValueError):
    """A stale, unsupported or inconsistent plan cannot enter execution preparation."""


def validated_phase(project: ProjectConfig, plan_path: Path, run_id: str) -> tuple:
    """Read/hash-check the plan and native selection without filesystem writes or Docker."""
    try:
        checked_source_inventory()
        plan_bytes = plan_path.read_bytes()
        plan = json.loads(plan_bytes)
        if (
            not isinstance(plan, dict)
            or type(plan.get("schema_version")) is not int
            or plan["schema_version"] != 1
            or plan.get("kind") != "paired-mitigation-cost-plan"
            or plan.get("status") != "planned"
            or not isinstance(plan.get("resolvers"), dict)
            or not isinstance(plan.get("schedule"), list)
            or plan.get("upstream") != load_upstream_config(project)
            or plan.get("network") != {"subnet": str(project.lab.subnet), "internal": True}
        ):
            raise PlanError("Plan schema, upstream pin or lab network does not match this checkout")
        hashes = plan.get("input_sha256")
        if not isinstance(hashes, dict) or not hashes:
            raise PlanError("Plan input hashes are missing")
        for name, expected in hashes.items():
            path = (project.root / name).resolve()
            if (
                not path.is_relative_to(project.root)
                or hashlib.sha256(path.read_bytes()).hexdigest() != expected
            ):
                raise PlanError("Plan inputs changed; generate a new plan before materializing")
        selected = [
            (unit, phase)
            for unit in plan["schedule"]
            for phase in unit["phases"]
            if phase["run_id"] == run_id
        ]
        if len(selected) != 1:
            raise PlanError("Select exactly one run ID present in the plan")
        unit, phase = selected[0]
        if unit.get("profile_supported") is not True or unit.get("scenario") not in SCENARIOS:
            raise PlanError("Selected profile/scenario is unsupported")
        resolver = load_resolver_config(project, unit["resolver"])
        if (
            unit["profile"] not in resolver.profiles
            or plan["resolvers"].get(resolver.id) != asdict(resolver)
            or phase.get("status") != "planned"
            or unit.get("pair_id") != run_id[:-2]
        ):
            raise PlanError("Selected native resolver/profile or phase identity does not match the plan")
        if not run_id.startswith(plan["plan_id"] + "-u"):
            raise PlanError("Selected run does not belong to this plan")
        if not re.fullmatch(r"p[0-9a-f]{32}-u[0-9]{6,}-[bl]", run_id):
            raise PlanError("Malformed planned run identity")
        loaded = run_id.endswith("-l")
        if (
            phase.get("phase") != ("loaded" if loaded else "idle-baseline")
            or phase.get("benign_namespace") != "b-" + run_id
            or phase.get("attack_namespace") != ("a-" + run_id if loaded else None)
        ):
            raise PlanError("Selected phase namespaces do not match its run identity")
        experiment = load_experiment_config(project, plan["experiment"])
        if plan.get("dnssec_policy") != dnssec_policy(experiment.dnssec_mode):
            raise PlanError("Plan DNSSEC treatment differs from its hashed experiment")
        expected_rate = unit["attack_qps_condition"]
        if expected_rate not in (experiment.attack_qps or (None,)):
            raise PlanError("Selected attack condition differs from the hashed experiment")
        if unit["scenario"] != experiment.scenario:
            raise PlanError("Selected scenario differs from the hashed experiment")
        if experiment.cache is not None:
            expected_cache = {
                "variant": "ns-referral",
                "warm_names": experiment.benign_qps * experiment.duration_seconds,
                "delegations": expected_rate * experiment.duration_seconds,
                "ns_per_delegation": CACHEFLUSH_NS_PER_DELEGATION,
                "ns_ttl": CACHEFLUSH_TTL_SECONDS,
                "seed": project.study.seed,
            }
            if phase.get("cacheflush") != expected_cache:
                raise PlanError("CacheFlush phase workload differs from the hashed experiment")
            setting = unit.get("cache_setting")
            if (
                not isinstance(setting, dict)
                or set(setting) != {"mode", "knobs"}
                or set(setting["knobs"]) - set(CACHE_KNOBS[unit["resolver"]])
                or (experiment.scenario == "cacheflush-default-cache" and setting["knobs"])
                or (
                    experiment.scenario == "cacheflush-calibrated-cache"
                    and setting["knobs"] != experiment.cache["values"][unit["resolver"]]
                )
            ):
                raise PlanError("CacheFlush cache setting differs from the hashed experiment")
        elif "cacheflush" in phase or "cache_setting" in unit or unit["scenario"] != ORIGINAL_SCENARIO:
            raise PlanError("Plan declares a CacheFlush section its hashed experiment does not")
        expected_values = {
            "attack_qps": expected_rate if loaded else 0,
            "benign_qps": experiment.benign_qps,
            "duration_seconds": experiment.duration_seconds,
        }
        if experiment.passes > 1:
            expected_values["passes"] = experiment.passes
        elif "passes" in phase:
            raise PlanError("Phase declares passes that its hashed experiment does not")
        if any(type(phase.get(k)) is not type(v) or phase.get(k) != v for k, v in expected_values.items()):
            raise PlanError("Phase workload parameters differ from the hashed experiment")
        if (
            type(plan.get("seed")) is not int
            or plan["seed"] != project.study.seed
            or type(plan.get("repetitions")) is not int
            or plan["repetitions"] != project.study.repetitions
            or type(unit.get("repetition")) is not int
            or not 1 <= unit["repetition"] <= project.study.repetitions
            or plan.get("stage") != experiment.stage.value
        ):
            raise PlanError("Plan seed, repetitions or stage differ from the hashed configuration")
        policy = target_policy(project, experiment.target_mode)
        if (
            plan["target_policy"] != policy
            or f"configs/experiments/{experiment.id}.toml" not in hashes
            or unit["resolver"] not in experiment.resolvers
            or unit["profile"] not in experiment.profiles
        ):
            raise PlanError("Plan target policy differs from the fixed lab-owned treatment")
        return plan, unit, phase, policy, plan_bytes
    except PlanError:
        raise
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise PlanError(f"Cannot validate planned phase: {exc}") from exc
