"""Explicit command-line entry points for the measurement project."""

from __future__ import annotations

import argparse
import json
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any

from dns_mitigation_lab.config import ConfigError, load_config
from dns_mitigation_lab.models import Stage


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dns-lab", description=__doc__)
    parser.add_argument("--version", action="version", version=version("dns-mitigation-lab"))
    commands = parser.add_subparsers(dest="command", required=True)
    config = commands.add_parser("config", help="Inspect project configuration")
    actions = config.add_subparsers(dest="action", required=True)
    validate = actions.add_parser("validate", help="Validate configuration without starting the lab")
    validate.add_argument("--root", type=Path, default=Path.cwd(), help="Project root (default: cwd)")
    args = parser.parse_args(argv)
    try:
        project = load_config(args.root)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    result: dict[str, Any] = {
        "root": str(project.root),
        "study": {
            "id": project.study.id,
            "seed": project.study.seed,
            "repetitions": project.study.repetitions,
        },
        "network": {"subnet": str(project.lab.subnet), "internal": project.lab.internal},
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
