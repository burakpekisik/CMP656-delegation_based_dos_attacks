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
    SUPPORTED_RESOLVERS,
    ConfigError,
    load_config,
    load_experiment_config,
    load_resolver_config,
    load_upstream_config,
)
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.lab.smoke import LabError, prepare, smoke
from dns_mitigation_lab.models import Stage


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dns-lab", description=__doc__)
    parser.add_argument("--version", action="version", version=version("dns-mitigation-lab"))
    commands = parser.add_subparsers(dest="command", required=True)
    config = commands.add_parser("config", help="Inspect project configuration")
    actions = config.add_subparsers(dest="action", required=True)
    validate = actions.add_parser("validate", help="Validate configuration without starting the lab")
    validate.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: cwd)")
    experiment = commands.add_parser("experiment", help="Plan paired mitigation-cost experiments")
    experiment_actions = experiment.add_subparsers(dest="action", required=True)
    plan = experiment_actions.add_parser("plan", help="Print a draft schedule without executing workloads")
    plan.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: cwd)")
    plan.add_argument(
        "--experiment", default="delegation-cost", help="Configuration ID (default: delegation-cost)"
    )
    lab = commands.add_parser("lab", help="Prepare or check the isolated dnssim lab")
    lab_actions = lab.add_subparsers(dest="action", required=True)
    for action in ("prepare", "smoke"):
        command = lab_actions.add_parser(action)
        command.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: cwd)")
        command.add_argument("--resolver", choices=SUPPORTED_RESOLVERS, help="Pinned resolver")
        if action == "smoke":
            command.add_argument("--profile", choices=["default", "tightened", "relaxed"], default="default")
    args = parser.parse_args(argv)
    try:
        project = load_config(args.root)
        if args.command == "experiment":
            result = build_plan(project, load_experiment_config(project, args.experiment))
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "lab":
            if args.action == "prepare":
                print(json.dumps(prepare(project, args.resolver), indent=2))
            else:
                print(json.dumps({"evidence": str(smoke(project, args.resolver, args.profile))}, indent=2))
            return 0
        upstream = load_upstream_config(project)
        resolvers = {
            resolver_id: asdict(load_resolver_config(project, resolver_id))
            for resolver_id in SUPPORTED_RESOLVERS
        }
        experiment = asdict(load_experiment_config(project, "delegation-cost"))
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except LabError as exc:
        print(f"Lab error: {exc}", file=sys.stderr)
        return 1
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
        "experiments": {"delegation-cost": experiment},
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
