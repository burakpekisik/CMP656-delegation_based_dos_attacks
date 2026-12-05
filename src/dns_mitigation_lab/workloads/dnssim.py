"""Materialize one planned phase's namespaced dnssim files without generating DNS traffic."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections import Counter
from dataclasses import asdict
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from dns_mitigation_lab.common.dns import remap_zone
from dns_mitigation_lab.config import (
    ProjectConfig,
    load_experiment_config,
    load_resolver_config,
    load_upstream_config,
    target_policy,
)

INPUTS = (
    "reproduction/benignNamesE2.txt",
    "reproduction/attackerNamesE2.txt",
    "reproduction/home.lan.forward",
    "nsd_root/net.forward",
    "reproduction/genNamesToCheck.py",
    "reproduction/genAttackers.py",
)


class WorkloadError(ValueError):
    """An unverified plan/input or incomplete materialization cannot be used as a workload."""


def verified_inputs(project: ProjectConfig) -> dict[str, bytes]:
    """Read only the clean, exact pinned checkout; never execute the original scripts."""
    source = project.root / "external/dnssim"
    pin = load_upstream_config(project)["revision"]
    try:
        outputs = []
        for command in (["rev-parse", "HEAD"], ["status", "--porcelain"]):
            result = subprocess.run(
                ["git", "-C", str(source), *command],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            outputs.append(result.stdout.strip())
        if outputs != [pin, ""]:
            raise WorkloadError("dnssim checkout must be clean and match its pinned revision")
        return {name: (source / name).read_bytes() for name in INPUTS}
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkloadError(
            "Cannot read pinned dnssim inputs; run lab prepare and verify the checkout"
        ) from exc


def query_rows(text: str, prefix: str) -> list[str]:
    rows = text.splitlines()
    pattern = rf"{prefix}\d+\.home\.lan\. A"
    if not rows or any(re.fullmatch(pattern, row) is None for row in rows):
        raise WorkloadError(f"Unsupported upstream {prefix} query format; expected original A-query rows")
    return rows


def dns_name(name: str) -> str:
    labels = name.removesuffix(".").split(".")
    if len(name) > 253 or any(re.fullmatch(r"[a-z0-9-]{1,63}", label) is None for label in labels):
        raise WorkloadError("Generated name exceeds DNS wire/label limits or has invalid characters")
    return name


def adapt_inputs(
    inputs: dict[str, bytes], phase: dict, root_ip: str, auth_ip: str, *, sink_ip: str | None = None
) -> tuple[dict, dict]:
    """Preserve query sequence/multiplicity and NS fan-out while separating all phase namespaces."""
    run_id = phase["run_id"]
    if not isinstance(run_id, str) or not re.fullmatch(r"p[0-9a-f]{32}-u[0-9]{6,}-[bl]", run_id):
        raise WorkloadError("Unsupported planned run ID")
    loaded = phase.get("phase") == "loaded"
    if phase.get("phase") not in ("loaded", "idle-baseline") or run_id[-1] != ("l" if loaded else "b"):
        raise WorkloadError("Run ID does not match the planned phase")
    benign_token, attack_token = "b-" + run_id, "a-" + run_id
    if (
        phase.get("benign_namespace") != benign_token
        or phase.get("attack_namespace") != (attack_token if loaded else None)
        or len(attack_token) > 50
    ):
        raise WorkloadError("Planned namespaces do not match the run identity or DNS label limits")
    benign = query_rows(inputs[INPUTS[0]].decode(), "b")
    attack = query_rows(inputs[INPUTS[1]].decode(), "attack")
    zone = inputs[INPUTS[2]].decode()
    if not re.search(r"(?m)^\$ORIGIN home\.lan\.\s", zone):
        raise WorkloadError("Unsupported upstream authority origin")
    wildcard = re.findall(r"(?m)^\*\s+IN\s+A\s+(127\.0\.0\.\d+)\s*$", zone)
    if len(wildcard) != 1:
        raise WorkloadError("Cannot establish the original benign wildcard A answer")
    owners = Counter()
    targets = set()
    records = []
    for line in zone.splitlines():
        if line.startswith("attack"):
            match = re.fullmatch(r"attack(\d+)\s+IN\s+NS\s+ns(\d+)\.fake\2\.fake\1\.\s*", line)
            if not match:
                raise WorkloadError("Unsupported upstream attack referral format")
            owner, target = match.groups()
            if (owner, target) in targets:
                raise WorkloadError("Duplicate upstream referral target")
            targets.add((owner, target))
            owners[f"attack{owner}.home.lan. A"] += 1
            renamed_owner = dns_name(f"attack{owner}.{attack_token}.home.lan.")
            renamed_target = dns_name(f"ns{target}.fake{target}.fake{owner}-{attack_token}.")
            records.append(f"{renamed_owner} IN NS {renamed_target}")
        elif re.fullmatch(r"\*\s+IN\s+A\s+127\.0\.0\.\d+\s*", line):
            records.append(f"*.{benign_token} IN A {wildcard[0]}")
        else:
            records.append(line)
    if set(owners) != set(attack) or len(set(owners.values())) != 1:
        raise WorkloadError("Query owners and uniform referral fan-out do not agree")

    def renamed(rows: list[str], token: str) -> str:
        return "".join(
            dns_name(row.split()[0].replace(".home.lan.", f".{token}.home.lan.")) + " A\n" for row in rows
        )

    root = remap_zone(inputs[INPUTS[3]].decode(), root_ip, auth_ip)
    wildcards = re.findall(r"(?m)^\*\s+IN\s+A\s+([0-9.]+)[ \t]*$", root)
    if wildcards != ["127.0.0.89"]:
        raise WorkloadError("Cannot establish the original root wildcard target")
    if sink_ip is not None:
        address = IPv4Address(sink_ip)
        if not any(address in IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise WorkloadError("A controlled sink must use an RFC1918 IPv4 address")
        root = re.sub(
            r"(?m)^(\*\s+IN\s+A\s+)127\.0\.0\.89([ \t]*)$", lambda match: match[1] + sink_ip + match[2], root
        )
    files = {
        "benign.txt": renamed(benign, benign_token),
        "attack.txt": renamed(attack, attack_token) if loaded else "",
        "authority.zone": remap_zone("\n".join(records) + "\n", root_ip, auth_ip),
        "root.zone": root,
    }
    metadata = {
        "benign": {"queries": len(benign), "unique_names": len(set(benign)), "expected_a": wildcard[0]},
        "attack": {
            "queries": len(attack) if loaded else 0,
            "unique_names": len(set(attack)) if loaded else 0,
        },
        "referrals": {
            "owners": len(owners),
            "records": sum(owners.values()),
            "per_owner": next(iter(owners.values())),
            "namespace": attack_token,
        },
        "root_wildcard": {
            "original": "127.0.0.89",
            "effective": sink_ip or "127.0.0.89",
            "mode": "isolated-sink" if sink_ip else "original-loopback",
        },
    }
    return files, metadata


def materialize(project: ProjectConfig, plan_path: Path, run_id: str, output: Path | None = None) -> Path:
    """Write one new bundle, never overwrite it; a manifest marks completed materialization only."""
    try:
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
            raise WorkloadError("Plan schema, upstream pin or lab network does not match this checkout")
        hashes = plan.get("input_sha256")
        if not isinstance(hashes, dict) or not hashes:
            raise WorkloadError("Plan input hashes are missing")
        for name, expected in hashes.items():
            path = (project.root / name).resolve()
            if (
                not path.is_relative_to(project.root)
                or hashlib.sha256(path.read_bytes()).hexdigest() != expected
            ):
                raise WorkloadError("Plan inputs changed; generate a new plan before materializing")
        selected = [
            (unit, phase)
            for unit in plan["schedule"]
            for phase in unit["phases"]
            if phase["run_id"] == run_id
        ]
        if len(selected) != 1:
            raise WorkloadError("Select exactly one run ID present in the plan")
        unit, phase = selected[0]
        if unit.get("profile_supported") is not True or unit.get("scenario") != "nrdelegation-reproduction":
            raise WorkloadError("Selected profile/scenario is unsupported")
        resolver = load_resolver_config(project, unit["resolver"])
        if (
            unit["profile"] not in resolver.profiles
            or plan["resolvers"].get(resolver.id) != asdict(resolver)
            or phase.get("status") != "planned"
            or unit.get("pair_id") != run_id[:-2]
        ):
            raise WorkloadError("Selected native resolver/profile or phase identity does not match the plan")
        if not run_id.startswith(plan["plan_id"] + "-u"):
            raise WorkloadError("Selected run does not belong to this plan")
        experiment = load_experiment_config(project, plan["experiment"])
        policy = target_policy(project, experiment.target_mode)
        if (
            plan["target_policy"] != policy
            or f"configs/experiments/{experiment.id}.toml" not in hashes
            or unit["resolver"] not in experiment.resolvers
            or unit["profile"] not in experiment.profiles
        ):
            raise WorkloadError("Plan target policy differs from the fixed lab-owned treatment")
        inputs = verified_inputs(project)
        files, metadata = adapt_inputs(
            inputs,
            phase,
            str(project.lab.subnet[2]),
            str(project.lab.subnet[3]),
            sink_ip=policy["sink_address"],
        )
        destination = (output or project.root / ".tmp/workloads" / run_id).resolve()
        if not destination.is_relative_to(project.root) or destination == project.root:
            raise WorkloadError("Workload output must be a new directory inside the project")
        manifest = {
            "schema_version": 1,
            "kind": "dnssim-namespaced-workload",
            "status": "materialized",
            "run_id": run_id,
            "phase": phase["phase"],
            "planned_unit": unit,
            "execution_ready": False,
            "upstream": plan["upstream"],
            "network": plan["network"],
            "target_policy": policy,
            "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(),
            "source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in inputs.items()},
            "files_sha256": {name: hashlib.sha256(text.encode()).hexdigest() for name, text in files.items()},
            "workload": metadata,
            "validation": {"native_zone_check": "not-run", "traffic": "not-generated"},
        }
        destination.mkdir(parents=True, exist_ok=False)
        for name, text in files.items():
            (destination / name).write_text(text)
        (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        return destination
    except WorkloadError:
        raise
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise WorkloadError(f"Cannot materialize workload: {exc}") from exc
