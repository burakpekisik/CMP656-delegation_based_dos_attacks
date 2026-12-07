"""Explicit command-line entry points for the measurement project."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path
from typing import Any

from dns_mitigation_lab.config import (
    CACHE_KNOBS,
    SUPPORTED_RESOLVERS,
    TARGET_MODES,
    ConfigError,
    load_config,
    load_experiment_config,
    load_resolver_config,
    load_upstream_config,
)
from dns_mitigation_lab.experiments.aggregation import aggregate_campaign
from dns_mitigation_lab.experiments.analysis import AnalysisError, analyze_pair
from dns_mitigation_lab.experiments.calibration import calibration_pair
from dns_mitigation_lab.experiments.campaign import CampaignError, campaign_state, register_campaign
from dns_mitigation_lab.experiments.dnssec import dnssec_check_pair
from dns_mitigation_lab.experiments.exercise import (
    client_check_pair,
    exercise_pair,
    quiescence_check_pair,
    runtime_check_pair,
)
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.plans import PlanError
from dns_mitigation_lab.experiments.preflight import preflight_pair
from dns_mitigation_lab.experiments.protocol import ProtocolError, write_protocol
from dns_mitigation_lab.experiments.recovery import recover_campaign
from dns_mitigation_lab.experiments.reporting import render_campaign
from dns_mitigation_lab.experiments.study import run_campaign
from dns_mitigation_lab.lab.delegation import verify_delegation
from dns_mitigation_lab.lab.loopback import audit_loopback
from dns_mitigation_lab.lab.smoke import LabError, prepare, smoke
from dns_mitigation_lab.models import Stage
from dns_mitigation_lab.workloads.dnssim import WorkloadError, materialize


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dns-lab", description=__doc__)
    parser.add_argument("--version", action="version", version=version("dns-mitigation-lab"))
    commands = parser.add_subparsers(dest="command", required=True)
    config = commands.add_parser("config", help="Inspect project configuration")
    actions = config.add_subparsers(dest="action", required=True)
    validate = actions.add_parser("validate", help="Validate configuration without starting the lab")
    validate.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: cwd)")
    campaign = commands.add_parser("campaign", help="Register, inspect or execute source-bound study pairs")
    campaign_actions = campaign.add_subparsers(dest="action", required=True)
    registration = campaign_actions.add_parser(
        "register", help="Register a frozen protocol without running DNS"
    )
    registration.add_argument("--root", type=Path, default=Path.cwd())
    registration.add_argument("--protocol", type=Path, required=True)
    registration.add_argument("--output", type=Path)
    status = campaign_actions.add_parser("status", help="Inspect immutable schedule and attempt journal")
    status.add_argument("--root", type=Path, default=Path.cwd())
    status.add_argument("--campaign", type=Path, required=True)
    run = campaign_actions.add_parser(
        "run", help="Execute complete registered study pairs with checkpointed outcomes"
    )
    run.add_argument("--root", type=Path, default=Path.cwd())
    run.add_argument("--campaign", type=Path, required=True)
    run.add_argument("--max-attempts", type=int)
    run.add_argument("--stop-file", type=Path)
    recovery = campaign_actions.add_parser("recover", help="Resolve one interrupted or unclean owned attempt")
    recovery.add_argument("--root", type=Path, default=Path.cwd())
    recovery.add_argument("--campaign", type=Path, required=True)
    aggregation = campaign_actions.add_parser(
        "aggregate", help="Publish verified paired-run CSV and campaign coverage"
    )
    aggregation.add_argument("--root", type=Path, default=Path.cwd())
    aggregation.add_argument("--campaign", type=Path, required=True)
    aggregation.add_argument("--analysis", type=Path, action="append", default=[])
    aggregation.add_argument("--output", type=Path)
    rendering = campaign_actions.add_parser(
        "render", help="Export scientific figures and a readable campaign report"
    )
    rendering.add_argument("--root", type=Path, default=Path.cwd())
    rendering.add_argument("--aggregate", type=Path, required=True)
    rendering.add_argument("--output", type=Path)
    experiment = commands.add_parser("experiment", help="Plan paired mitigation-cost experiments")
    experiment_actions = experiment.add_subparsers(dest="action", required=True)
    plan = experiment_actions.add_parser("plan", help="Print a draft schedule without executing workloads")
    plan.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: cwd)")
    plan.add_argument(
        "--experiment", default="delegation-cost", help="Configuration ID (default: delegation-cost)"
    )
    protocol = experiment_actions.add_parser(
        "protocol", help="Bind study recipes to immutable capacity evidence"
    )
    protocol.add_argument("--root", type=Path, default=Path.cwd())
    protocol.add_argument("--analysis", type=Path, action="append", default=[])
    protocol.add_argument(
        "--arm",
        choices=(
            "study",
            "knot-src-extension",
            "hickory-extension",
            "bind-916-controls",
            "original-loopback",
            "sixty-second-sensitivity",
            "cacheflush-extension",
        ),
        default="study",
    )
    protocol.add_argument("--output", type=Path, help="New directory under study processed storage")
    preflight = experiment_actions.add_parser(
        "preflight", help="Check one full-input pair without running streams"
    )
    preflight.add_argument("--root", type=Path, default=Path.cwd())
    preflight.add_argument("--plan", type=Path, required=True)
    preflight.add_argument("--pair-id", required=True)
    exercise = experiment_actions.add_parser("exercise", help="Execute a bounded pilot-only dnsperf pair")
    exercise.add_argument("--root", type=Path, default=Path.cwd())
    exercise.add_argument("--plan", type=Path, required=True)
    exercise.add_argument("--pair-id", required=True)
    client_check = experiment_actions.add_parser(
        "client-check", help="Validate bounded client answers without resource sampling"
    )
    client_check.add_argument("--root", type=Path, default=Path.cwd())
    client_check.add_argument("--plan", type=Path, required=True)
    client_check.add_argument("--pair-id", required=True)
    quiescence = experiment_actions.add_parser(
        "quiescence-check", help="Check bounded native/queue/capture quiescence"
    )
    quiescence.add_argument("--root", type=Path, default=Path.cwd())
    quiescence.add_argument("--plan", type=Path, required=True)
    quiescence.add_argument("--pair-id", required=True)
    runtime = experiment_actions.add_parser(
        "runtime-check", help="Audit instrumented task affinity during bounded streams"
    )
    runtime.add_argument("--root", type=Path, default=Path.cwd())
    runtime.add_argument("--plan", type=Path, required=True)
    runtime.add_argument("--pair-id", required=True)
    calibration = experiment_actions.add_parser(
        "calibrate", help="Execute an explicit rate-ladder pilot with infrastructure headroom evidence"
    )
    calibration.add_argument("--root", type=Path, default=Path.cwd())
    calibration.add_argument("--plan", type=Path, required=True)
    calibration.add_argument("--pair-id", required=True)
    dnssec_check = experiment_actions.add_parser(
        "dnssec-check", help="Verify owned-root DNSSEC positive, bogus and cache controls without load"
    )
    dnssec_check.add_argument("--root", type=Path, default=Path.cwd())
    dnssec_check.add_argument("--plan", type=Path, required=True)
    dnssec_check.add_argument("--pair-id", required=True)
    analyze = experiment_actions.add_parser("analyze", help="Analyze a completed pilot pair without Docker")
    analyze.add_argument("--root", type=Path, default=Path.cwd())
    analyze.add_argument("--evidence", type=Path, required=True)
    analyze.add_argument("--output", type=Path, help="New directory under pilot processed storage")
    cache_cal = experiment_actions.add_parser(
        "cacheflush-calibrate",
        help="CacheFlush control-only cache-size search or one control run; never sends attack traffic",
    )
    cache_cal.add_argument("--root", type=Path, default=Path.cwd())
    cache_cal.add_argument("--resolver", choices=tuple(CACHE_KNOBS))
    cache_cal.add_argument("--size", type=int, help="Run one control at this size, no search")
    cache_cal.add_argument(
        "--default-cache", action="store_true", help="One smoke control, all cache knobs unset"
    )
    cache_cal.add_argument(
        "--archive-analyses", action="store_true", help="Archive the full analysis of every control run"
    )
    cache_cal.add_argument("--analyze", type=Path, help="Re-evaluate one archived control run offline")
    cache_cal.add_argument("--plan-dir", type=Path, default=Path(".tmp/cacheflush/plans"))
    workload = commands.add_parser("workload", help="Materialize namespaced original dnssim inputs")
    workload_actions = workload.add_subparsers(dest="action", required=True)
    material = workload_actions.add_parser(
        "materialize", help="Prepare one planned phase without DNS traffic"
    )
    material.add_argument("--root", type=Path, default=Path.cwd())
    material.add_argument("--plan", type=Path, required=True)
    material.add_argument("--run-id", required=True)
    material.add_argument("--output", type=Path, help="New bundle directory inside the project")
    lab = commands.add_parser("lab", help="Prepare or check the isolated dnssim lab")
    lab_actions = lab.add_subparsers(dest="action", required=True)
    for action in ("prepare", "smoke", "audit-loopback", "verify-delegation"):
        command = lab_actions.add_parser(action)
        command.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: cwd)")
        command.add_argument("--resolver", choices=SUPPORTED_RESOLVERS, help="Pinned resolver")
        if action == "smoke":
            command.add_argument("--profile", choices=["default", "tightened", "relaxed"], default="default")
        if action == "verify-delegation":
            command.add_argument(
                "--target-mode",
                choices=TARGET_MODES,
                default="isolated-sink",
                help="Diagnostic target (default: isolated-sink; plans retain original-loopback)",
            )
    args = parser.parse_args(argv)
    try:
        project = load_config(args.root)
        if args.command == "campaign":
            if args.action == "render":
                print(
                    json.dumps(
                        {"report": str(render_campaign(project, args.aggregate, output=args.output))},
                        indent=2,
                    )
                )
                return 0
            if args.action == "aggregate":
                print(
                    json.dumps(
                        {
                            "aggregate": str(
                                aggregate_campaign(
                                    project, args.campaign, analyses=args.analysis, output=args.output
                                )
                            )
                        },
                        indent=2,
                    )
                )
                return 0
            if args.action == "recover":
                print(json.dumps(recover_campaign(project, args.campaign), indent=2))
                return 0
            if args.action == "run":
                print(
                    json.dumps(
                        run_campaign(
                            project, args.campaign, max_attempts=args.max_attempts, stop_file=args.stop_file
                        ),
                        indent=2,
                    )
                )
                return 0
            result = (
                {"campaign": str(register_campaign(project, args.protocol, args.output))}
                if args.action == "register"
                else campaign_state(project, args.campaign)
            )
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "workload":
            path = materialize(project, args.plan, args.run_id, args.output)
            print(json.dumps({"bundle": str(path)}, indent=2))
            return 0
        if args.command == "experiment":
            if args.action == "protocol":
                path = write_protocol(project, args.analysis, args.output, args.arm)
                result = json.loads((path / "protocol.json").read_text())
                print(
                    json.dumps(
                        {
                            "protocol": str(path),
                            "status": result["status"],
                            "missing_capacity_cells": len(result["missing_capacity_cells"]),
                            "missing_runtime_inputs": result["missing_runtime_inputs"],
                        }
                    )
                )
                return 0
            if args.action == "cacheflush-calibrate":
                from dns_mitigation_lab.experiments import cache_calibration as cc

                plan_dir = args.plan_dir if args.plan_dir.is_absolute() else project.root / args.plan_dir
                if not (args.archive_analyses or args.analyze or args.resolver):
                    raise ConfigError(
                        "cacheflush-calibrate needs --resolver unless archiving or re-analyzing"
                    )
                if args.archive_analyses:
                    print(json.dumps({"analyses": str(cc.archive_analyses(project))}, indent=2))
                elif args.analyze:
                    print(json.dumps(cc.analyze_control(project, args.analyze), indent=2))
                elif args.size or args.default_cache:
                    outcome = cc.run_and_analyze(project, args.resolver, args.size, plan_dir)
                    print(json.dumps(outcome, indent=2))
                else:
                    outcome = cc.search(
                        args.resolver, lambda size: cc.run_and_analyze(project, args.resolver, size, plan_dir)
                    )
                    print(
                        json.dumps(
                            {
                                "search": str(cc.record_search(project, args.resolver, outcome)),
                                "status": outcome["status"],
                                "s_min": outcome["s_min"],
                            },
                            indent=2,
                        )
                    )
                return 0
            if args.action == "analyze":
                print(
                    json.dumps({"analysis": str(analyze_pair(project, args.evidence, args.output))}, indent=2)
                )
                return 0
            result = (
                build_plan(project, load_experiment_config(project, args.experiment))
                if args.action == "plan"
                else {
                    "evidence": str(
                        {
                            "exercise": exercise_pair,
                            "preflight": preflight_pair,
                            "client-check": client_check_pair,
                            "quiescence-check": quiescence_check_pair,
                            "runtime-check": runtime_check_pair,
                            "calibrate": calibration_pair,
                            "dnssec-check": dnssec_check_pair,
                        }[args.action](project, args.plan, args.pair_id)
                    )
                }
            )
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "lab":
            if args.action == "prepare":
                print(json.dumps(prepare(project, args.resolver), indent=2))
            elif args.action == "smoke":
                print(json.dumps({"evidence": str(smoke(project, args.resolver, args.profile))}, indent=2))
            elif args.action == "audit-loopback":
                print(json.dumps({"evidence": str(audit_loopback(project, args.resolver))}, indent=2))
            else:
                print(
                    json.dumps(
                        {"evidence": str(verify_delegation(project, args.resolver, args.target_mode))},
                        indent=2,
                    )
                )
            return 0
        upstream = load_upstream_config(project)
        resolvers = {
            resolver_id: asdict(load_resolver_config(project, resolver_id))
            for resolver_id in SUPPORTED_RESOLVERS
        }
        experiments = {
            name: asdict(load_experiment_config(project, name))
            for name in (
                "delegation-cost",
                "delegation-sink-pilot",
                "delegation-exercise",
                "delegation-runtime-check",
                "delegation-rate-pilot",
                "delegation-dnssec-check",
                "delegation-signed-rate-pilot",
                "delegation-profile-pilot",
                "delegation-signed-profile-pilot",
                "delegation-study",
                "delegation-signed-study",
                "delegation-hickory-pilot",
                "delegation-hickory-signed-pilot",
                "delegation-hickory-src-pilot",
                "delegation-hickory-src-signed-pilot",
                "delegation-hickory-dnssec-check",
                "delegation-cacheflush-calibration",
                "delegation-cacheflush-pilot",
                "delegation-cacheflush-study",
            )
        }
        # Calibrated recipes exist only after the control-only search has produced native sizes (ADR 0044).
        for name in ("delegation-cacheflush-calibrated-pilot", "delegation-cacheflush-calibrated-study"):
            if (project.root / "configs/experiments" / (name + ".toml")).is_file():
                experiments[name] = asdict(load_experiment_config(project, name))
    except (ConfigError, PlanError, ProtocolError, CampaignError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except LabError as exc:
        print(f"Lab error: {exc}", file=sys.stderr)
        return 1
    except WorkloadError as exc:
        print(f"Workload error: {exc}", file=sys.stderr)
        return 2
    except AnalysisError as exc:
        print(f"Analysis error: {exc}", file=sys.stderr)
        return 2
    result: dict[str, Any] = {
        "root": str(project.root),
        "study": {
            "id": project.study.id,
            "seed": project.study.seed,
            "repetitions": project.study.repetitions,
        },
        "network": {"subnet": str(project.lab.subnet), "internal": project.lab.internal},
        "upstream": upstream,
        "resolvers": resolvers,
        "experiments": experiments,
        "artifacts": {
            stage.value: {
                "raw": str(paths.raw),
                "processed": str(paths.processed),
                "reports": str(paths.reports),
            }
            for stage in Stage
            for paths in [project.paths_for(stage)]
        },
    }
    print(json.dumps(result, indent=2))
    return 0
