"""Recover only one registered attempt's owned Docker objects; preserve partial raw evidence."""

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import ProjectConfig
from dns_mitigation_lab.experiments.campaign import CampaignError, CampaignSession, _save, campaign_state
from dns_mitigation_lab.experiments.protocol import digest, inventory
from dns_mitigation_lab.experiments.study import cleanup_verified, outcome_from_archive, owned_projects
from dns_mitigation_lab.lab.smoke import LabError, _checked
from dns_mitigation_lab.provenance import checked_source_inventory


def cleanup_owned(project: ProjectConfig, spec: dict, image: str, records: list) -> bool:
    """Inspect all candidates before removing IDs, never invoke untrusted archived Compose files."""

    def command(args):
        try:
            output = _checked(args, timeout=30)
        except LabError as exc:
            records.append({"command": args, "status": "failed", "error": str(exc)})
            raise
        records.append({"command": args, "stdout": output})
        return output

    raw = Path(spec["raw"]).resolve()
    if raw.parent != project.paths_for("study").raw.resolve() or raw.name != spec["run_id"]:
        raise CampaignError("Recovery raw directory differs from the registered study attempt")
    containers, networks = [], []
    projects = owned_projects(spec)
    for name in projects:
        suffix = "idle-baseline" if name.endswith("-b") else "loaded"
        expected = str(raw / suffix / "compose.preflight.json")
        for kind, target in (("container", containers), ("network", networks)):
            args = [
                "docker",
                kind,
                "ls",
                "--filter",
                "label=com.docker.compose.project=" + name,
                "--format",
                "{{.ID}}",
                "--no-trunc",
            ]
            if kind == "container":
                args.insert(3, "--all")
            ids = command(args).split()
            if any(not re.fullmatch(r"[0-9a-f]{64}", token) for token in ids):
                raise CampaignError("Recovery candidate lacks a full Docker object identity")
            if not ids:
                continue
            objects = json.loads(command(["docker", kind, "inspect", *ids]))
            if {o["Id"] for o in objects} != set(ids):
                raise CampaignError("Recovery inspect does not match discovered Docker objects")
            for obj in objects:
                labels = obj["Config"].get("Labels", {}) if kind == "container" else obj.get("Labels", {})
                if labels.get("com.docker.compose.project") != name:
                    raise CampaignError("Recovery object has a foreign Compose owner")
                if kind == "container":
                    files = labels.get("com.docker.compose.project.config_files", "").split(",")
                    if files != [str(project.root / "lab/compose.yaml"), expected]:
                        raise CampaignError("Recovery container does not belong to the registered raw phase")
                else:
                    if (
                        obj["Name"] != name + "_lab"
                        or obj["Internal"] is not True
                        or [row.get("Subnet") for row in obj["IPAM"]["Config"]] != [str(project.lab.subnet)]
                    ):
                        raise CampaignError("Recovery network differs from the owned isolated lab subnet")
                    if any(key not in {c["Id"] for c in containers} for key in obj.get("Containers", {})):
                        raise CampaignError("Recovery network contains a foreign/uninspected endpoint")
                target.append(obj)
    # Signing helpers use no Compose project. Exact private bind mount plus pinned image and
    # network-none identify only helpers belonging to these two raw phase directories.
    helpers = command(
        [
            "docker",
            "container",
            "ls",
            "--all",
            "--filter",
            "name=cmp656-dnssec-sign-",
            "--format",
            "{{.ID}}",
            "--no-trunc",
        ]
    ).split()
    if any(not re.fullmatch(r"[0-9a-f]{64}", token) for token in helpers):
        raise CampaignError("Signing helper lacks a full Docker identity")
    if helpers:
        for obj in json.loads(command(["docker", "container", "inspect", *helpers])):
            mounts = obj.get("Mounts", [])
            private = {str(raw / phase / "signing-private") for phase in ("idle-baseline", "loaded")}
            if not any(m.get("Source") in private for m in mounts):
                continue
            if (
                obj["Id"] not in helpers
                or obj["Config"]["Image"] != image
                or obj["HostConfig"]["NetworkMode"] != "none"
                or len(mounts) != 1
                or mounts[0]["Destination"] != "/work"
            ):
                raise CampaignError("Private signing mount belongs to an unexpected helper")
            containers.append(obj)
    inspectors = command(
        [
            "docker",
            "container",
            "ls",
            "--all",
            "--filter",
            "name=cmp656-affinity-",
            "--format",
            "{{.ID}}",
            "--no-trunc",
        ]
    ).split()
    if any(not re.fullmatch(r"[0-9a-f]{64}", token) for token in inspectors):
        raise CampaignError("Affinity helper lacks a full Docker identity")
    if inspectors:
        owners = {"container:" + obj["Id"] for obj in containers}
        for obj in json.loads(command(["docker", "container", "inspect", *inspectors])):
            if obj["HostConfig"].get("PidMode") not in owners:
                continue
            if (
                obj["Id"] not in inspectors
                or obj["Config"]["Image"] != image
                or obj["HostConfig"]["NetworkMode"] != "none"
            ):
                raise CampaignError("Owned PID namespace belongs to an unexpected affinity helper")
            containers.append(obj)
    for obj in containers:
        command(["docker", "container", "rm", "--force", obj["Id"]])
    for obj in networks:
        command(["docker", "network", "rm", obj["Id"]])
    if not cleanup_verified(spec):
        return False
    # Reinspect matching signing helpers: absence of Compose objects alone is insufficient.
    for obj in containers:
        if obj["Name"].lstrip("/").startswith(("cmp656-dnssec-sign-", "cmp656-affinity-")):
            remaining = command(
                ["docker", "container", "ls", "--all", "--filter", "id=" + obj["Id"], "--format", "{{.ID}}"]
            )
            if remaining.strip():
                return False
    return True


def recover_campaign(project: ProjectConfig, directory: Path) -> dict:
    """Under both locks, close orphan work and resolve one interrupted or unclean attempt."""
    with CampaignSession(project, directory) as session:
        state = campaign_state(project, directory)
        active = state["active_attempt"]
        spec = active or next(
            (a for row in state["units"] for a in row["attempts"] if a.get("cleanup_verified") is not True),
            None,
        )
        if spec is None:
            session.checkpoint("recovery inspected journal; no unresolved attempt")
            return campaign_state(project, directory)
        records, error = [], None
        try:
            clean = cleanup_owned(project, spec, session.protocol["upstream"]["image"], records)
        except (LabError, ValueError, OSError, KeyError, TypeError) as exc:
            clean, error = False, str(exc)
        output = project.paths_for("study").processed / (spec["run_id"] + "-recovery-" + uuid4().hex[:10])
        output.mkdir(parents=True, exist_ok=False)
        report = {
            "schema_version": 1,
            "kind": "study-attempt-recovery",
            "campaign_id": session.manifest["campaign_id"],
            "attempt_id": spec["attempt_id"],
            "cleanup_verified": clean,
            "error": error,
            "recorded_at": datetime.now(UTC).isoformat(),
            "commands": records,
            "raw_evidence": spec["raw"],
            "raw_files_sha256": inventory(Path(spec["raw"])) if Path(spec["raw"]).exists() else {},
            "scope": "scoped owned object cleanup; partial raw evidence remains partial",
        }
        _save(output / "recovery.json", report)
        manifest = {
            "schema_version": 1,
            "kind": "study-recovery-publication",
            "status": "completed",
            "recovery_sha256": digest(output / "recovery.json"),
            "source_sha256": checked_source_inventory(),
        }
        _save(output / "manifest.json", manifest)
        descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if not clean:
            raise CampaignError(
                "Scoped cleanup remains unverified; retained recovery evidence: " + str(output)
            )
        if active:
            try:
                outcome = outcome_from_archive(session, spec)
            except (LabError, ValueError, OSError, KeyError, TypeError) as exc:
                outcome = {
                    "status": "failed",
                    "cleanup_verified": True,
                    "error": "Interrupted attempt retains incomplete/unusable raw evidence: " + str(exc),
                }
            if outcome["cleanup_verified"] is not True:
                raise CampaignError(
                    "Post-analysis cleanup check failed; the active attempt remains unresolved"
                )
            session.finish(
                spec,
                {
                    **outcome,
                    "recovery": {"path": str(output), "manifest_sha256": digest(output / "manifest.json")},
                },
            )
        else:
            session.confirm_cleanup(spec["attempt_id"], output)
    return campaign_state(project, directory)
