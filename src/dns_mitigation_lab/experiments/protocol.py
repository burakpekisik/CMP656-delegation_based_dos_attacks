"""Bind short-window study recipes to immutable, compatible native capacity evidence."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from dns_mitigation_lab.config import (
    CACHEFLUSH_SCENARIOS,
    EXTENSION_RESOLVERS,
    HICKORY_RESOLVERS,
    HISTORICAL_RESOLVERS,
    ORIGINAL_SCENARIO,
    STUDY_RESOLVERS,
    ProjectConfig,
    load_config,
    load_experiment_config,
    load_resolver_config,
    load_upstream_config,
    target_policy,
)
from dns_mitigation_lab.experiments.quiescence import POLICY as QUIESCENCE_POLICY
from dns_mitigation_lab.lab.kernel import ICMP_SETTINGS
from dns_mitigation_lab.measurements.calibration import (
    HEADROOM_MAXIMUM_CPU_FRACTION,
    LOOPBACK_ROLES,
    MAXIMUM_SAMPLE_GAP_SECONDS,
    MINIMUM_COVERAGE_FRACTION,
    REQUIRED_ROLES,
)
from dns_mitigation_lab.measurements.delivery import CLOCK_TOLERANCE_SECONDS
from dns_mitigation_lab.provenance import checked_source_inventory
from dns_mitigation_lab.workloads.pacing import QUERY_TIMEOUT_SECONDS

RECIPES = ("delegation-study", "delegation-signed-study")
CACHEFLUSH_RESOLVERS = ("bind-9.18", "bind-9.20", "unbound", "knot-6")
# Pilots exist for these two, but their capacity gates failed three times (ADR 0044 amendment 8).
CACHEFLUSH_UNAVAILABLE = [
    {
        "mode": "unsigned",
        "resolver": resolver,
        "profile": "default",
        "scenario": scenario,
        "status": status,
    }
    for resolver, status in (
        (
            "powerdns",
            "not-measurable: kernel queue gauge (half-closed TCP with unread data) never idle (ADR 0044)",
        ),
        ("hickory", "not-measurable: upstream queries continue into the quiescence interval (ADR 0044)"),
    )
    for scenario in ("cacheflush-default-cache", "cacheflush-calibrated-cache")
]
# Extension arms never alter the frozen five-resolver, 26-cell study contract (ADR 0033).
ARMS = {
    "study": {
        "kind": "mitigation-cost-protocol",
        "recipes": RECIPES,
        "resolvers": STUDY_RESOLVERS,
        "cells": 26,
    },
    "bind-916-controls": {
        "kind": "mitigation-cost-historical-protocol",
        "recipes": ("delegation-bind916-study", "delegation-bind916-signed-study"),
        "resolvers": HISTORICAL_RESOLVERS,
        # 9.16.2 unsigned never reached quiescence at 1,000 QPS (ADR 0036); it is not measurable there.
        "profiles": {"default"},
        "recipe_resolvers": {"delegation-bind916-study": ("bind-9.16.6", "bind-9.16.33")},
        "cells": 5,
    },
    "sixty-second-sensitivity": {
        "kind": "mitigation-cost-sensitivity-protocol",
        "recipes": ("delegation-sixty-study",),
        "resolvers": STUDY_RESOLVERS,
        "modes": {"unsigned"},
        "passes": 6,
        "cells": 13,
    },
    "original-loopback": {
        "kind": "mitigation-cost-loopback-protocol",
        "recipes": ("delegation-loopback-study",),
        "resolvers": STUDY_RESOLVERS,
        "target_mode": "original-loopback",
        "modes": {"unsigned"},
        "cells": 13,
    },
    "knot-src-extension": {
        "kind": "mitigation-cost-extension-protocol",
        "recipes": ("delegation-knot-src-study", "delegation-knot-src-signed-study"),
        "resolvers": EXTENSION_RESOLVERS,
        "cells": 6,
    },
    "cacheflush-extension": {
        "kind": "mitigation-cost-cacheflush-protocol",
        "recipes": ("delegation-cacheflush-study", "delegation-cacheflush-calibrated-study"),
        "resolvers": CACHEFLUSH_RESOLVERS,
        "scenarios": {
            "delegation-cacheflush-study": "cacheflush-default-cache",
            "delegation-cacheflush-calibrated-study": "cacheflush-calibrated-cache",
        },
        "profiles": {"default"},
        "modes": {"unsigned"},
        # Pre-declared single rate for every cell (ADR 0044 decision 9): attack, benign, window seconds.
        "parameters": (1000, 10, 10),
        # Cells declared not measurable before freezing; each entry needs evidence in the ADR amendments.
        "unavailable": CACHEFLUSH_UNAVAILABLE,
        "cells": 12,
    },
    "hickory-extension": {
        "kind": "mitigation-cost-hickory-protocol",
        "recipes": ("delegation-hickory-study", "delegation-hickory-src-study"),
        "resolvers": HICKORY_RESOLVERS,
        "recipe_resolvers": {
            "delegation-hickory-study": ("hickory",),
            "delegation-hickory-src-study": ("hickory-src",),
        },
        # Owned-signed is not measurable on 0.26.4 (wildcard NSEC proof, ADR 0039).
        "modes": {"unsigned"},
        "cells": 4,
    },
}
RUNTIME_INPUTS = ("lab/compose.yaml", "lab/task-affinity.c", "pyproject.toml", "uv.lock")
ARM_BY_KIND = {spec["kind"]: name for name, spec in ARMS.items()}
LAB_BUILD_KEYS = (
    "image",
    "kresd-sha256",
    "libkres-sha256",
    "hickory-sha256",
    "hickory-glueless-follow",
)
EXTENSION_BOUNDARIES = {
    "sixty-second-sensitivity": {
        "duration": (
            "60 s sensitivity: six passes of the original 10,000 attack rows, each in a distinct fresh "
            "namespace (ADR0038); still a bounded window, not sustained capacity"
        ),
    },
    "original-loopback": {
        "targets": (
            "original 127.0.0.89 wildcard targets inside the resolver namespace; no sink (ADR0037); "
            "native localhost guards stay enabled, so guard behaviour is an outcome"
        ),
        "kernel_icmp": (
            "campaign phases archive the resolver namespace's actual ICMP settings (read from the "
            "capture container sharing it) before observers and verify paired equality"
        ),
        "physical_wire": "not established; lo and eth observations come from one resolver capture and "
        "are never summed with duplicates",
    },
    "bind-916-controls": {
        "bind": (
            "historical dnssim BIND 9.16 reproduction controls, default profile only (ADR0034); "
            "late-reply ICMP is a separate client failure (ADR0035); 9.16.2 unsigned not measurable"
        )
    },
    "cacheflush-extension": {
        "cacheflush": (
            "CacheFlush NS-referral flood (90 NS per fresh delegation) against a warmed legitimate set at "
            "the native default and at a calibrated reduced cache size (ADR0044); the reduced size is a "
            "non-default lab setting, not a vulnerability of default deployments; cache units differ per "
            "resolver and are never compared; Knot may clear its whole cache, which is not LRU eviction"
        ),
        "cache_reset": (
            "warm-up queries follow the final native cache reset by design (ADR0044 decision 14); the "
            "warm-up is archived and checked per name"
        ),
    },
    "hickory-extension": {
        "hickory": (
            "official image `hickory` (default only) and lab-built v0.26.4 `hickory-src` varying "
            "compile-time MAX_GLUELESS_FOLLOW only (ADR0039); never pooled; owned-signed not measurable "
            "on 0.26.4; no cache flush, so cache reset is a supervised process restart"
        )
    },
    "knot-src-extension": {
        "knot": (
            "lab-built v6.5.1 workers varying compile-time KR_ITER_LIMIT only (ADR0033); not factory "
            "binaries or the dev1+80609f worker; compare tightened/relaxed with source-default only"
        )
    },
}
SOURCE_VERIFICATION = "package-import snapshot rechecked before analysis and publication"
BOUNDARIES = {
    "duration": "short controlled send windows; not sustained capacity",
    "dnssec": "explicit owned-root validating treatment; not full factory defaults",
    "knot": "default only; tightened/relaxed unavailable under ADR0023",
    "native_limits": "native budgets differ; dominant RRset guards remain enabled",
    "targets": "isolated closed-DNS sink; original-loopback remains a historical control",
    "kernel_icmp": (
        "campaign phases must archive actual sink defaults before observers and verify paired equality; "
        "pilot per-phase ICMP metadata is missing"
    ),
    "amplification": "tagged observation-window DNS messages, capture records and IPv4 bytes separately",
    "physical_wire": "not established; do not sum duplicate resolver/sink observations",
    "resources": "separate role cgroup intervals ending before later native control polling",
    "memory": "sampled cgroup usage maxima; not RSS or true peaks",
    "quiescence": "sampled native/kernel idle plus guarded DNS silence; not full future drain",
    "placement": "singleton cores and sampled native masks; not continuous or exclusive bare metal",
    "clients": "expected answers before native deadline; failures retained; latency conditional on success",
    "tails": "per-repetition samples and descriptive p50/p95; no robust p99 claim",
    "replication": "paired runs are the replication unit; capacity pilots are not campaign repetitions",
}


class ProtocolError(ValueError):
    """A protocol cannot hide stale, incomplete or incompatible supporting evidence."""


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def encoded(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def inventory(directory: Path) -> dict[str, str]:
    if not directory.is_dir() or directory.is_symlink():
        raise ProtocolError("Evidence inventory needs an actual archive directory")
    paths = sorted(directory.rglob("*"))
    if any(p.is_symlink() or not p.resolve().is_relative_to(directory.resolve()) for p in paths):
        raise ProtocolError("Evidence inventory cannot follow archive symlinks")
    return {str(p.relative_to(directory)): digest(p) for p in paths if p.is_file()}


def recipe_state(project: ProjectConfig, arm: str = "study") -> tuple[dict, list[dict], dict]:
    spec = ARMS[arm]
    recipes = {name: asdict(load_experiment_config(project, name)) for name in spec["recipes"]}
    for recipe in recipes.values():
        # Single-pass recipes keep their historical recipe shape (and thus frozen protocol hashes).
        if recipe["passes"] == 1:
            del recipe["passes"]
        if recipe["cache"] is None:
            del recipe["cache"]
    resolvers = {name: asdict(load_resolver_config(project, name)) for name in spec["resolvers"]}
    required = []
    parameters = set()
    for recipe_name, recipe in recipes.items():
        if (
            recipe["stage"] != "study"
            or recipe["scenario"] != spec.get("scenarios", {}).get(recipe_name, ORIGINAL_SCENARIO)
            or tuple(recipe["resolvers"])
            != spec.get("recipe_resolvers", {}).get(recipe_name, spec["resolvers"])
            or set(recipe["profiles"]) != spec.get("profiles", {"default", "tightened", "relaxed"})
            or recipe["target_mode"] != spec.get("target_mode", "isolated-sink")
            or len(recipe["attack_qps"]) != 1
            or recipe.get("passes", 1) != spec.get("passes", 1)
        ):
            raise ProtocolError("Study recipe differs from the disclosed single-rate owned matrix")
        parameters.add((recipe["attack_qps"][0], recipe["benign_qps"], recipe["duration_seconds"]))
        for resolver in recipe["resolvers"]:
            native = resolvers[resolver]
            for profile in recipe["profiles"]:
                if profile in native["profiles"]:
                    cell = {"mode": recipe["dnssec_mode"], "resolver": resolver, "profile": profile}
                    if recipe["scenario"] != ORIGINAL_SCENARIO:
                        cell["scenario"] = recipe["scenario"]
                    required.append(cell)
    if (
        len(parameters) != 1
        or {r["dnssec_mode"] for r in recipes.values()} != spec.get("modes", {"unsigned", "owned-signed"})
        or len(required) != spec["cells"] - len(spec.get("unavailable", []))
        or project.study.repetitions < 5
    ):
        raise ProtocolError("Study arms, supported cells or repetitions differ from the accepted scope")
    attack, benign, duration = parameters.pop()
    if "parameters" in spec and (attack, benign, duration) != spec["parameters"]:
        raise ProtocolError("Study rates/window differ from the pre-declared arm parameters")
    # Reuse the exact native generator bounds instead of creating a second capacity envelope.
    from dns_mitigation_lab.workloads.pacing import stream_limit

    passes = spec.get("passes", 1)
    stream_limit("attack", attack, duration, calibration=True, passes=passes)
    stream_limit("benign", benign, duration, calibration=True, passes=passes)
    if attack <= benign:
        raise ProtocolError("Study attack rate must exceed the benign rate")
    return (
        {"experiments": recipes, "resolvers": resolvers},
        required,
        {"attack_qps": attack, "benign_qps": benign, "duration_seconds": duration},
    )


def inspect_capacity(
    project: ProjectConfig, directory: Path, current: dict, recipe: dict, parameters: dict
) -> dict:
    manifest = json.loads((directory / "manifest.json").read_text())
    report = json.loads((directory / "analysis.json").read_text())
    raw = Path(manifest["raw_evidence"])
    if (
        not raw.is_absolute()
        or manifest["status"] != "completed"
        or manifest["kind"] != "derived-analysis-manifest"
        or manifest["source_verification"] != SOURCE_VERIFICATION
        or manifest["analysis_sha256"] != digest(directory / "analysis.json")
        or manifest["raw_input_sha256"] != inventory(raw)
        or report["status"] != "completed"
        or report["kind"] != "rate-pilot-pair-analysis"
        or report["raw_run_id"] != raw.name
        or report["campaign_valid"] is not False
    ):
        raise ProtocolError("Capacity archive/report integrity or analysis provenance is inconsistent")
    source = manifest["analysis_source_sha256"]
    if "experiments/analysis.py" not in source or not source:
        raise ProtocolError("Capacity evidence lacks actual analyzer source identity")
    reasons = []
    # CLI entry points do not participate in the direct offline analyzer; every recorded core file
    # must still match. A later changed parser requires fresh analysis, not new native DNS traffic.
    core = set(current) - {"cli.py", "experiments/protocol.py"}
    if not core <= source.keys() or any(
        current.get(name) != value
        for name, value in source.items()
        if name not in {"cli.py", "experiments/protocol.py"}
    ):
        reasons.append("analyzer-source-changed; reanalyze immutable raw evidence with current code")
    selection = report["selection"]
    if selection["scenario"] != ORIGINAL_SCENARIO and selection["scenario"] not in CACHEFLUSH_SCENARIOS:
        raise ProtocolError("Capacity evidence does not use a supported delegation scenario")
    cell = {
        "mode": report["dnssec_policy"]["mode"],
        "resolver": selection["resolver"],
        "profile": selection["profile"],
    }
    if selection["scenario"] != ORIGINAL_SCENARIO:
        cell["scenario"] = selection["scenario"]
    native = recipe["resolvers"][cell["resolver"]]
    if cell["profile"] not in native["profiles"] or cell["mode"] not in {"unsigned", "owned-signed"}:
        raise ProtocolError("Capacity evidence declares an unsupported native profile/arm")
    attempt = json.loads((raw / "attempt-plan.json").read_text())
    if attempt["stage"] != "pilot" or attempt["dnssec_policy"] != report["dnssec_policy"]:
        raise ProtocolError("Capacity attempt stage/treatment differs from its derived report")
    modes = {item["target_mode"] for item in recipe["experiments"].values()}
    if len(modes) != 1:
        raise ProtocolError("Protocol recipes disagree about their target treatment")
    mode = modes.pop()
    if attempt["upstream"] != load_upstream_config(project) or attempt["target_policy"] != target_policy(
        project, mode
    ):
        reasons.append("upstream-or-target-policy-differs")
    if report["bounded_delivery_valid"] is not True:
        reasons.append("invalid-bounded-delivery")
    if [p["phase"] for p in report["phases"]] != ["idle-baseline", "loaded"]:
        raise ProtocolError("Capacity evidence lacks a matched ordered pair")
    environment = {
        "topology": json.loads((raw / "docker-host-topology.json").read_text()),
        "placement": json.loads((raw / "summary.json").read_text())["placement"],
    }
    identity = None
    for phase in report["phases"]:
        engine = json.loads((raw / phase["phase"] / "evidence/resources.engine.json").read_text())
        host = {
            "accounting_host": engine["accounting_host"],
            "server": {
                k: engine["server"][k]
                for k in ("Version", "ApiVersion", "Os", "Arch", "KernelVersion", "GitCommit")
            },
        }
        if "host" in environment and environment["host"] != host:
            raise ProtocolError("Paired capacity phases have different Docker/accounting environments")
        environment["host"] = host
        for key in ("calibration", "quiescence", "dnssec"):
            if phase[key]["status"] != "passed":
                reasons.append(phase["phase"] + ":" + key)
        if set(phase["resources"].get("roles", {})) != set(
            REQUIRED_ROLES if mode == "isolated-sink" else LOOPBACK_ROLES
        ):
            reasons.append(phase["phase"] + ":missing-role-resources")
        observed = phase["native"]
        if cell.get("scenario") in CACHEFLUSH_SCENARIOS:
            wanted_cache = (
                {}
                if cell["scenario"] == "cacheflush-default-cache"
                else next(
                    r["cache"]["values"][cell["resolver"]]
                    for r in recipe["experiments"].values()
                    if r["scenario"] == cell["scenario"]
                )
            )
            seen_cache = {
                k: v["requested"]
                for k, v in (observed.get("cache_setting") or {"knobs": {}})["knobs"].items()
                if v.get("requested") is not None
            }
            if observed.get("cache_setting") is None or seen_cache != wanted_cache:
                reasons.append(phase["phase"] + ":native-cache-setting-differs")
            if "cacheflush" not in phase or phase["cacheflush"]["status"] != "passed":
                reasons.append(phase["phase"] + ":cacheflush-evidence")
        observed_identity = {
            k: observed.get(k)
            for k in (
                "id",
                "family",
                "version",
                "image",
                "platform",
                "manager_version",
                "workers",
                "process_user",
                "native_limits",
            )
        }
        if observed.get("source_variant") is not None:
            observed_identity["source_variant"] = observed["source_variant"]
        if identity is not None and identity != observed_identity:
            raise ProtocolError("Paired capacity phases have different native builds, workers or limits")
        identity = observed_identity
        if observed["family"] == "knot" and not isinstance(observed.get("manager_version"), str):
            raise ProtocolError("Knot capacity evidence omits its distinct native manager identity")
        if (
            observed["cpu_pinning"] is not True
            or observed["workers"] != 1
            or observed["cpu"] != environment["placement"]["resolver"]["cpu"]
        ):
            reasons.append(phase["phase"] + ":native-cpu-or-workers-differ")
        if (
            any(observed[k] != native[k] for k in ("id", "family", "version", "platform"))
            or observed["image"] != native["profiles"][cell["profile"]].get("image", native["image"])
            or observed["profile"] != cell["profile"]
        ):
            reasons.append(phase["phase"] + ":native-build-or-profile-differs")
        for knob, value in native["profiles"][cell["profile"]].items():
            if knob in LAB_BUILD_KEYS:
                continue
            if observed["native_limits"][knob]["value"] != value:
                reasons.append(phase["phase"] + ":native-budget-differs")
        variant = observed.get("source_variant")
        if variant is not None and observed["family"] == "hickory":
            pinned = native["profiles"][cell["profile"]]
            if (
                variant.get("binary_sha256") != pinned["hickory-sha256"]
                or observed["image"] != pinned["image"]
                or variant.get("limit_knob") != "hickory-glueless-follow"
                or observed["native_limits"]["MAX_GLUELESS_FOLLOW"]["value"] != variant["limit"]
                or (cell["profile"] != "default" and variant["limit"] != pinned["hickory-glueless-follow"])
            ):
                reasons.append(phase["phase"] + ":lab-build-identity-differs")
        elif variant is not None:
            pinned = native["profiles"][cell["profile"]]
            if (
                variant.get("kresd_sha256") != pinned["kresd-sha256"]
                or observed["image"] != pinned["image"]
                or variant.get("libkres_sha256") != pinned["libkres-sha256"]
                or observed["native_limits"][variant["limit_knob"]]["value"] != variant["limit"]
            ):
                reasons.append(phase["phase"] + ":lab-build-identity-differs")
            pass
        for role in ("benign", *(["attack"] if phase["phase"] == "loaded" else [])):
            stream = phase["delivery"]["streams"][role]
            if (
                stream["requested_qps"] != parameters[role + "_qps"]
                or stream["nominal_duration_seconds"] != parameters["duration_seconds"]
            ):
                reasons.append(phase["phase"] + ":workload-parameters-differ")
    return {
        "cell": cell,
        "analysis": str(directory.resolve()),
        "raw": str(raw.resolve()),
        "manifest_sha256": digest(directory / "manifest.json"),
        "environment": environment,
        "native_identity": identity,
        "eligible": not reasons,
        "reasons": reasons,
    }


def build_protocol(project: ProjectConfig, analyses: list[Path], arm: str = "study") -> dict:
    try:
        source = checked_source_inventory()
        files = [project.root / "configs" / name for name in ("study.toml", "lab.toml", "upstream.toml")]
        files += [project.root / "configs/experiments" / (name + ".toml") for name in ARMS[arm]["recipes"]]
        files += [project.root / "configs/resolvers" / (name + ".toml") for name in ARMS[arm]["resolvers"]]
        missing_runtime = [name for name in RUNTIME_INPUTS if not (project.root / name).is_file()]
        files += [project.root / name for name in RUNTIME_INPUTS if name not in missing_runtime]
        config = {str(p.relative_to(project.root)): digest(p) for p in files}
        if load_config(project.root) != project:
            raise ProtocolError("Project configuration changed; reload it before protocol validation")
        recipe, required, parameters = recipe_state(project, arm)
        evidence = [inspect_capacity(project, p.resolve(), source, recipe, parameters) for p in analyses]
        if len({e["raw"] for e in evidence}) != len(evidence):
            raise ProtocolError("A native capacity attempt cannot be counted more than once")
        environments = {encoded(e["environment"]) for e in evidence if e["eligible"]}
        if len(environments) > 1:
            raise ProtocolError(
                "Capacity evidence spans different Docker, topology or placement environments"
            )
        missing = [
            cell for cell in required if not any(e["eligible"] and e["cell"] == cell for e in evidence)
        ]
        result = {
            "schema_version": 1,
            "kind": ARMS[arm]["kind"],
            "status": "draft" if missing or missing_runtime else "frozen",
            "execution_ready": not missing and not missing_runtime,
            "recipe": recipe,
            "parameters": parameters,
            "seed": project.study.seed,
            "repetitions": project.study.repetitions,
            "target_policy": target_policy(project, ARMS[arm].get("target_mode", "isolated-sink")),
            "upstream": load_upstream_config(project),
            "required_cells": required,
            "unavailable_cells": [
                {"mode": mode, "resolver": "knot-6", "profile": profile, "status": "unsupported"}
                for mode in ("unsigned", "owned-signed")
                for profile in ("tightened", "relaxed")
            ]
            if arm == "study"
            else [
                {"mode": "unsigned", "resolver": "knot-6", "profile": profile, "status": "unsupported"}
                for profile in ("tightened", "relaxed")
            ]
            if arm in ("original-loopback", "sixty-second-sensitivity")
            else [
                {
                    "mode": "unsigned",
                    "resolver": "bind-9.16.2",
                    "profile": "default",
                    "status": "not-measurable: never quiescent within the fixed budget at 1,000 QPS",
                }
            ]
            if arm == "bind-916-controls"
            else [
                {
                    "mode": "owned-signed",
                    "resolver": name,
                    "profile": "default",
                    "status": "not-measurable: wildcard NSEC proof returns SERVFAIL on 0.26.4 (ADR 0039)",
                }
                for name in ("hickory", "hickory-src")
            ]
            if arm == "hickory-extension"
            else list(ARMS[arm].get("unavailable", [])),
            "missing_capacity_cells": missing,
            "missing_runtime_inputs": missing_runtime,
            "capacity_evidence": evidence,
            "environment": next((e["environment"] for e in evidence if e["eligible"]), None),
            "input_sha256": config,
            "source_sha256": source,
            "boundaries": {**BOUNDARIES, **EXTENSION_BOUNDARIES.get(arm, {})},
            "validity_policy": {
                "attempts": {
                    "maximum_per_planned_pair": 3,
                    "rejected_attempts": "retain all; never count as valid repetitions",
                    "stop": "after active pair cleanup and analysis",
                },
                "resources": {
                    "roles": sorted(
                        REQUIRED_ROLES
                        if ARMS[arm].get("target_mode", "isolated-sink") == "isolated-sink"
                        else LOOPBACK_ROLES
                    ),
                    "maximum_infrastructure_interval_cpu_fraction": HEADROOM_MAXIMUM_CPU_FRACTION,
                    "minimum_common_window_coverage_fraction": MINIMUM_COVERAGE_FRACTION,
                    "maximum_sample_gap_seconds": MAXIMUM_SAMPLE_GAP_SECONDS,
                    "minimum_intervals": 3,
                    "resolver_saturation": "measured outcome",
                },
                "delivery": {
                    "pacing_policy": "first-ingress-anchored-v1",
                    "clock_tolerance_seconds": CLOCK_TOLERANCE_SECONDS,
                    "schedule_tolerance_seconds": 0.01,
                    "maximum_startup_delay_seconds": 0.1,
                    "minimum_common_window_fraction": 0.8,
                    "input_count": "exact qps times duration",
                },
                "quiescence": dict(QUIESCENCE_POLICY),
                "clients": {
                    "expected_a": "127.0.0.212",
                    "timeout_seconds": QUERY_TIMEOUT_SECONDS,
                    "latency_quantile": "nearest-rank",
                    "p95_minimum_successes": 20,
                    "p99": "omitted",
                },
                (
                    "sink_kernel"
                    if ARMS[arm].get("target_mode", "isolated-sink") == "isolated-sink"
                    else "loopback_kernel"
                ): {
                    "keys": list(ICMP_SETTINGS),
                    "read_before_observers": True,
                    "keep_native_defaults": True,
                    "paired_equal": True,
                    "campaign_equal": True,
                },
            },
            "campaign_complete": False,
            "required_campaign_pairs": len(required) * project.study.repetitions,
        }
        if checked_source_inventory() != source or any(
            digest(project.root / p) != h for p, h in config.items()
        ):
            raise ProtocolError("Protocol inputs changed during validation")
        result["protocol_id"] = "protocol-" + hashlib.sha256(encoded(result)).hexdigest()[:24]
        return result
    except (ValueError, OSError, KeyError, TypeError) as exc:
        if isinstance(exc, ProtocolError):
            raise
        raise ProtocolError(f"Cannot construct evidence-bound protocol: {exc}") from exc


def write_protocol(
    project: ProjectConfig, analyses: list[Path], output: Path | None = None, arm: str = "study"
) -> Path:
    try:
        return _write_protocol(project, analyses, output, arm)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        if isinstance(exc, ProtocolError):
            raise
        raise ProtocolError(f"Cannot publish protocol: {exc}") from exc


def _write_protocol(project: ProjectConfig, analyses: list[Path], output: Path | None, arm: str) -> Path:
    result = build_protocol(project, analyses, arm)
    base = project.paths_for("study").processed.resolve()
    directory = (output or base / result["protocol_id"]).resolve()
    if directory == base or not directory.is_relative_to(base):
        raise ProtocolError("Protocol output must be a new directory under study processed storage")
    directory.mkdir(parents=True, exist_ok=False)
    with (directory / "protocol.json").open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    if encoded(build_protocol(project, analyses, arm)) != encoded(result):
        raise ProtocolError("Protocol inputs changed before completed publication")
    manifest = {
        "schema_version": 1,
        "kind": "protocol-publication",
        "status": "completed",
        "created_at": datetime.now(UTC).isoformat(),
        "protocol_sha256": digest(directory / "protocol.json"),
    }
    with (directory / "manifest.json").open("x") as stream:
        json.dump(manifest, stream, indent=2)
        stream.write("\n")
    return directory


def read_protocol_snapshot(directory: Path, *, require_frozen: bool = True) -> dict:
    """Read an archived contract without relabeling its original sources as today's execution code."""
    manifest = json.loads((directory / "manifest.json").read_text())
    result = json.loads((directory / "protocol.json").read_text())
    if (
        manifest["schema_version"] != 1
        or manifest["kind"] != "protocol-publication"
        or manifest["status"] != "completed"
        or manifest["protocol_sha256"] != digest(directory / "protocol.json")
        or result["schema_version"] != 1
        or result["kind"] not in ARM_BY_KIND
    ):
        raise ProtocolError("Protocol publication is incomplete or changed")
    identity = {k: v for k, v in result.items() if k != "protocol_id"}
    if result["protocol_id"] != "protocol-" + hashlib.sha256(encoded(identity)).hexdigest()[:24]:
        raise ProtocolError("Protocol content identity differs from its archived bytes")
    if require_frozen and (result["status"] != "frozen" or result["execution_ready"] is not True):
        raise ProtocolError("Protocol snapshot is draft and cannot authorize a study")
    return result


def load_frozen_protocol(project: ProjectConfig, directory: Path) -> dict:
    try:
        result = read_protocol_snapshot(directory)
        current = build_protocol(
            project, [Path(e["analysis"]) for e in result["capacity_evidence"]], ARM_BY_KIND[result["kind"]]
        )
        if encoded(current) != encoded(result) or result["execution_ready"] is not True:
            raise ProtocolError("Protocol is draft, stale or inconsistent with current immutable evidence")
        return result
    except (ValueError, OSError, KeyError, TypeError) as exc:
        if isinstance(exc, ProtocolError):
            raise
        raise ProtocolError(f"Cannot load frozen protocol: {exc}") from exc
