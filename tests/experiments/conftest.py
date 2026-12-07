"""Synthetic immutable capacity archives shared by protocol and campaign control tests."""

import copy
import json
from pathlib import Path
from shutil import copy2

import pytest

from dns_mitigation_lab.config import load_config, load_upstream_config, target_policy
from dns_mitigation_lab.experiments import protocol as module
from dns_mitigation_lab.measurements.calibration import REQUIRED_ROLES
from dns_mitigation_lab.provenance import checked_source_inventory


@pytest.fixture
def capacity_matrix(project, tmp_path):
    """Synthetic archive joins test protocol logic; they are not native DNS measurements."""
    return build_matrix(project, tmp_path, "study")


@pytest.fixture
def extension_matrix(project, tmp_path):
    """Synthetic capacity archives for the separate Knot source-variant arm."""
    return build_matrix(project, tmp_path, "knot-src-extension")


@pytest.fixture
def hickory_matrix(project, tmp_path):
    """Synthetic capacity archives for the separate Hickory arm."""
    return build_matrix(project, tmp_path, "hickory-extension")


def build_matrix(project, tmp_path, arm):
    root = Path(__file__).resolve().parents[2]
    for name in ("lab/compose.yaml", "lab/task-affinity.c", "pyproject.toml", "uv.lock"):
        target = project / name
        target.parent.mkdir(parents=True, exist_ok=True)
        copy2(root / name, target)
    config = load_config(project)
    recipe, required, parameters = module.recipe_state(config, arm)
    paths = []
    for index, cell in enumerate(required):
        raw = tmp_path / "synthetic-raw" / f"attempt-{index}"
        derived = tmp_path / "synthetic-derived" / f"analysis-{index}"
        raw.mkdir(parents=True)
        derived.mkdir(parents=True)
        attempt = {
            "stage": "pilot",
            "upstream": load_upstream_config(config),
            "target_policy": target_policy(config, "isolated-sink"),
            "dnssec_policy": {"mode": cell["mode"]},
        }
        (raw / "attempt-plan.json").write_text(json.dumps(attempt))
        roles = [
            "resolver",
            "attack-client",
            "client",
            "root",
            "authority",
            "capture",
            "sink",
            "sink-capture",
        ]
        placement = {
            r: {"cpu": i * 2, "package": 0, "core": i, "siblings": f"{i * 2}-{i * 2 + 1}"}
            for i, r in enumerate(roles)
        }
        (raw / "summary.json").write_text(json.dumps({"placement": placement}))
        (raw / "docker-host-topology.json").write_text(
            json.dumps({"synthetic": True, "allowed": list(range(16))})
        )
        native = copy.deepcopy(recipe["resolvers"][cell["resolver"]])
        native["profile"] = cell["profile"]
        native.update(cpu=0, cpu_pinning=True, workers=1, process_user="synthetic-user")
        if cell["resolver"].startswith("knot-6"):
            native["manager_version"] = "6.5.1"
        pinned = native["profiles"][cell["profile"]]
        native["image"] = pinned.get("image", native["image"])
        native["native_limits"] = {
            k: {"value": v} for k, v in pinned.items() if k not in module.LAB_BUILD_KEYS
        }
        if "kresd-sha256" in pinned:
            limit = pinned.get("kr-nsaddr-limit", 5)
            native["native_limits"]["kr-nsaddr-limit"] = {"value": limit}
            native["source_variant"] = {
                "kresd_sha256": pinned["kresd-sha256"],
                "libkres_sha256": pinned["libkres-sha256"],
                "limit_knob": "kr-nsaddr-limit",
                "limit": limit,
            }
        if "hickory-sha256" in pinned:
            limit = pinned.get("hickory-glueless-follow", 5)
            native["native_limits"]["MAX_GLUELESS_FOLLOW"] = {"value": limit}
            native["source_variant"] = {
                "binary_sha256": pinned["hickory-sha256"],
                "limit_knob": "hickory-glueless-follow",
                "limit": limit,
            }
        phases = []
        for name in ("idle-baseline", "loaded"):
            evidence = raw / name / "evidence"
            evidence.mkdir(parents=True)
            (evidence / "resources.engine.json").write_text(
                json.dumps(
                    {
                        "accounting_host": {"KernelVersion": "synthetic-kernel"},
                        "server": {
                            k: "synthetic"
                            for k in ("Version", "ApiVersion", "Os", "Arch", "KernelVersion", "GitCommit")
                        },
                    }
                )
            )
            streams = {
                role: {
                    "requested_qps": parameters[role + "_qps"],
                    "nominal_duration_seconds": parameters["duration_seconds"],
                }
                for role in ("benign", *(["attack"] if name == "loaded" else []))
            }
            phases.append(
                {
                    "phase": name,
                    "native": native,
                    "delivery": {"streams": streams},
                    "calibration": {"status": "passed"},
                    "quiescence": {"status": "passed"},
                    "dnssec": {"status": "passed"},
                    "resources": {"roles": {r: {} for r in REQUIRED_ROLES}},
                }
            )
        report = {
            "status": "completed",
            "kind": "rate-pilot-pair-analysis",
            "raw_run_id": raw.name,
            "campaign_valid": False,
            "bounded_delivery_valid": True,
            "dnssec_policy": {"mode": cell["mode"]},
            "selection": {
                "resolver": cell["resolver"],
                "profile": cell["profile"],
                "scenario": "nrdelegation-reproduction",
            },
            "phases": phases,
        }
        (derived / "analysis.json").write_text(json.dumps(report))
        manifest = {
            "status": "completed",
            "kind": "derived-analysis-manifest",
            "source_verification": module.SOURCE_VERIFICATION,
            "raw_evidence": str(raw),
            "analysis_sha256": module.digest(derived / "analysis.json"),
            "raw_input_sha256": module.inventory(raw),
            "analysis_source_sha256": checked_source_inventory(),
        }
        (derived / "manifest.json").write_text(json.dumps(manifest))
        paths.append(derived)
    return config, paths
