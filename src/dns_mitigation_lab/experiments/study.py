"""Dispatch registered whole study pairs through the existing native isolated lab pipeline."""

import json
import re
from pathlib import Path

from dns_mitigation_lab.config import ProjectConfig
from dns_mitigation_lab.experiments.analysis import analyze_pair
from dns_mitigation_lab.experiments.calibration import observe_calibration, validate_calibration
from dns_mitigation_lab.experiments.campaign import CampaignError, CampaignSession, campaign_state
from dns_mitigation_lab.experiments.preflight import prepare_pair, read_pair
from dns_mitigation_lab.lab.smoke import LabError, _checked
from dns_mitigation_lab.workloads.dnssec import sign_workload_zones


def owned_projects(spec: dict) -> list[str]:
    if not re.fullmatch(r"p[0-9a-f]{32}", spec["attempt_id"]):
        raise CampaignError("Native attempt has an invalid allocated namespace")
    return ["cmp656-exercise-" + spec["attempt_id"][1:11] + "-" + suffix for suffix in ("b", "l")]


def cleanup_verified(spec: dict) -> bool:
    try:
        for name in owned_projects(spec):
            for object_type in ("container", "network"):
                command = [
                    "docker",
                    object_type,
                    "ls",
                    "--filter",
                    "label=com.docker.compose.project=" + name,
                    "--format",
                    "{{.ID}}",
                ]
                if object_type == "container":
                    command.insert(3, "--all")
                if _checked(command, timeout=15).strip():
                    return False
        return True
    except LabError:
        return False


def outcome_from_archive(session: CampaignSession, spec: dict) -> dict:
    path = analyze_pair(session.project, Path(spec["raw"]))
    report = json.loads((path / "analysis.json").read_text())
    valid = report["campaign_valid"] is True
    return {
        "status": "valid" if valid else "invalid",
        "analysis": str(path),
        **({} if valid else {"error": "; ".join(report["study_validity"]["violations"])}),
        "cleanup_verified": cleanup_verified(spec),
    }


def execute_attempt(session: CampaignSession, spec: dict) -> dict:
    if campaign_state(session.project, session.directory)["active_attempt"] != spec:
        raise CampaignError("Native dispatch requires the registered active attempt")
    entry = session.schedule["units"][spec["sequence"]]
    signed = entry["mode"] == "owned-signed"
    metadata = {
        "campaign_id": session.manifest["campaign_id"],
        "protocol_id": session.protocol["protocol_id"],
        "attempt_id": spec["attempt_id"],
        "planned_pair_id": spec["pair_id"],
    }
    try:
        plan, unit, _ = read_pair(session.project, Path(spec["plan"]), spec["pair_id"])
        validate_calibration(plan, unit, expected_stage="study")
        raw = prepare_pair(
            session.project,
            Path(spec["plan"]),
            spec["pair_id"],
            activity=observe_calibration,
            purpose=spec["purpose"],
            zone_preparer=sign_workload_zones if signed else None,
            attempt_id=spec["attempt_id"],
            run_name=spec["run_id"],
            campaign=metadata,
            protocol_directory=session.directory / "protocol",
            prepared_callback=lambda context: session.bind_kernel(spec, context),
        )
        if raw.resolve() != Path(spec["raw"]).resolve():
            raise CampaignError("Native producer returned another attempt's raw directory")
        return outcome_from_archive(session, spec)
    except (ValueError, OSError, KeyError, TypeError, LabError) as exc:
        return {
            "status": "failed",
            "error": str(exc),
            "raw": spec["raw"],
            "cleanup_verified": cleanup_verified(spec),
        }


def run_campaign(
    project: ProjectConfig, directory: Path, *, max_attempts: int | None = None, stop_file: Path | None = None
) -> dict:
    if max_attempts is not None and (type(max_attempts) is not int or max_attempts < 1):
        raise CampaignError("Maximum attempts must be a positive integer")
    stop = stop_file or directory / "STOP"
    completed = 0
    with CampaignSession(project, directory) as session:
        while max_attempts is None or completed < max_attempts:
            if stop.exists():
                session.checkpoint("requested stop before the next complete pair")
                break
            spec = session.begin_next()
            if spec is None:
                session.checkpoint(
                    "all planned pairs have recorded valid outcomes; aggregation still required"
                )
                break
            outcome = execute_attempt(session, spec)
            session.finish(spec, outcome)
            completed += 1
            if outcome["cleanup_verified"] is not True:
                raise CampaignError("Native attempt cleanup is unverified; no further dispatch is allowed")
        else:
            session.checkpoint("bounded attempt count reached")
    return campaign_state(project, directory)
