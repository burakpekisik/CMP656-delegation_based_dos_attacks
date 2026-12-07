"""Register immutable study schedules and journal fresh attempts without running DNS implicitly."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import ProjectConfig, load_experiment_config
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.experiments.protocol import (
    ARM_BY_KIND,
    ARMS,
    digest,
    encoded,
    inventory,
    load_frozen_protocol,
    read_protocol_snapshot,
)
from dns_mitigation_lab.provenance import checked_source_inventory


class CampaignError(ValueError):
    """A stale registration, broken journal or unsafe attempt cannot advance the study."""


def _campaign_errors(function):
    @wraps(function)
    def checked(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except (ValueError, OSError, KeyError, TypeError, IndexError) as exc:
            if isinstance(exc, CampaignError):
                raise
            raise CampaignError(f"Campaign {function.__name__} rejected: {exc}") from exc

    return checked


def combined_schedule(plans: dict, seed: int) -> tuple[list[dict], list[dict]]:
    selected, unavailable = [], []
    for name, plan in plans.items():
        for unit in plan["schedule"]:
            row = {
                "experiment": name,
                "mode": plan["dnssec_policy"]["mode"],
                "plan": f"plans/{name}.json",
                "pair_id": unit["pair_id"],
                **{
                    k: unit[k]
                    for k in ("resolver", "profile", "repetition", "attack_qps_condition", "scenario")
                },
            }
            if not unit["profile_supported"]:
                unavailable.append({**row, "status": "unsupported"})
                continue
            identity = {k: v for k, v in row.items() if k not in {"plan", "pair_id", "experiment"}}
            row["order_key"] = hashlib.sha256(encoded({"seed": seed, **identity})).hexdigest()
            selected.append(row)
    selected.sort(
        key=lambda row: (row["order_key"], row["mode"], row["resolver"], row["profile"], row["repetition"])
    )
    for index, row in enumerate(selected):
        row["sequence"] = index
    return selected, unavailable


def lab_lock_path(root: Path) -> Path:
    """Share the existing lab lock across this Git repository's worktrees; no Git process needed."""
    git = root / ".git"
    if git.is_file():
        pointer = git.read_text().strip()
        if not pointer.startswith("gitdir: "):
            raise CampaignError("Malformed Git worktree metadata; cannot establish a common lab lock")
        git = (root / pointer.removeprefix("gitdir: ")).resolve()
    if git.is_dir():
        common = git / "commondir"
        if common.is_file():
            git = (git / common.read_text().strip()).resolve()
        if git.name == ".git":
            root = git.parent
    return root / ".tmp/native-rate.lock"


def _save(path: Path, value: object) -> None:
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def register_campaign(project: ProjectConfig, protocol: Path, output: Path | None = None) -> Path:
    try:
        source = checked_source_inventory()
        frozen = load_frozen_protocol(project, protocol)
        campaign_id = "campaign-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:12]
        base = (project.data_dir / "study/campaigns").resolve()
        directory = (output or base / campaign_id).resolve()
        if directory == base or not directory.is_relative_to(base) or not base.is_relative_to(project.root):
            raise CampaignError("Campaign registration needs a new directory under study campaigns storage")
        directory.mkdir(parents=True, exist_ok=False)
        for name in ("plans", "protocol", "journal"):
            (directory / name).mkdir()
        for name in ("protocol.json", "manifest.json"):
            with (directory / "protocol" / name).open("xb") as stream:
                stream.write((protocol / name).read_bytes())
        recipes = ARMS[ARM_BY_KIND[frozen["kind"]]]["recipes"]
        plans = {name: build_plan(project, load_experiment_config(project, name)) for name in recipes}
        selected, unavailable = combined_schedule(plans, frozen["seed"])
        if len(selected) != frozen["required_campaign_pairs"] or len({r["pair_id"] for r in selected}) != len(
            selected
        ):
            raise CampaignError("Registered schedule differs from the frozen supported matrix")
        for name, plan in plans.items():
            _save(directory / "plans" / (name + ".json"), plan)
        schedule = {
            "schema_version": 1,
            "campaign_id": campaign_id,
            "protocol_id": frozen["protocol_id"],
            "seed": frozen["seed"],
            "ordering": "sha256-seed-cell-arm-v1",
            "units": selected,
            "unavailable": unavailable,
            "maximum_attempts_per_pair": 3,
            "note": "paired baseline/load remains adjacent; capacity pilots are not campaign repetitions",
        }
        _save(directory / "schedule.json", schedule)
        if (
            checked_source_inventory() != source
            or load_frozen_protocol(project, directory / "protocol") != frozen
        ):
            raise CampaignError("Registration inputs changed before completed publication")
        files = {str(p.relative_to(directory)): digest(p) for p in directory.rglob("*") if p.is_file()}
        _save(
            directory / "manifest.json",
            {
                "schema_version": 1,
                "kind": "study-campaign-registration",
                "status": "completed",
                "campaign_id": campaign_id,
                "protocol_id": frozen["protocol_id"],
                "source_sha256": source,
                "files_sha256": files,
                "created_at": datetime.now(UTC).isoformat(),
                "campaign_complete": False,
            },
        )
        return directory
    except (ValueError, OSError, KeyError, TypeError) as exc:
        if isinstance(exc, CampaignError):
            raise
        raise CampaignError(f"Cannot register study campaign: {exc}") from exc


@_campaign_errors
def load_campaign(
    project: ProjectConfig, directory: Path, *, archived: bool = False
) -> tuple[dict, dict, dict]:
    manifest = json.loads((directory / "manifest.json").read_text())
    if (
        manifest["kind"] != "study-campaign-registration"
        or manifest["status"] != "completed"
        or (not archived and manifest["source_sha256"] != checked_source_inventory())
    ):
        raise CampaignError("Campaign registration is incomplete or has stale source identity")
    for name, expected in manifest["files_sha256"].items():
        path = directory / name
        if not path.resolve().is_relative_to(directory.resolve()) or digest(path) != expected:
            raise CampaignError("Immutable campaign registration bytes changed")
    frozen = (
        read_protocol_snapshot(directory / "protocol")
        if archived
        else load_frozen_protocol(project, directory / "protocol")
    )
    schedule = json.loads((directory / "schedule.json").read_text())
    recipes = ARMS[ARM_BY_KIND[frozen["kind"]]]["recipes"]
    plans = {name: json.loads((directory / "plans" / (name + ".json")).read_text()) for name in recipes}
    selected, unavailable = combined_schedule(plans, frozen["seed"])
    if (
        schedule["campaign_id"] != manifest["campaign_id"]
        or schedule["protocol_id"] != frozen["protocol_id"]
        or schedule["units"] != selected
        or schedule["unavailable"] != unavailable
        or schedule["maximum_attempts_per_pair"] != 3
        or len(selected) != frozen["required_campaign_pairs"]
        or manifest["source_sha256"] != frozen["source_sha256"]
    ):
        raise CampaignError("Registered schedule differs from immutable plans/protocol")
    return manifest, schedule, frozen


@_campaign_errors
def read_events(directory: Path) -> list[dict]:
    events, previous = [], digest(directory / "manifest.json")
    for index, path in enumerate(sorted((directory / "journal").glob("*.json")), 1):
        event = json.loads(path.read_text())
        checksum = event.pop("sha256")
        if (
            event["index"] != index
            or event["previous_sha256"] != previous
            or hashlib.sha256(encoded(event)).hexdigest() != checksum
            or path.name != f"{index:08d}-{checksum[:24]}.json"
        ):
            raise CampaignError("Campaign event sequence/hash chain is inconsistent")
        events.append({**event, "sha256": checksum})
        previous = checksum
    return events


@_campaign_errors
def campaign_state(project: ProjectConfig, directory: Path, *, archived: bool = False) -> dict:
    manifest, schedule, _ = load_campaign(project, directory, archived=archived)
    rows = [{"sequence": r["sequence"], "status": "planned", "attempts": []} for r in schedule["units"]]
    active = None
    kernel_reference = None
    kernel_binding_event = None
    events = read_events(directory)
    for event in events:
        if event["campaign_id"] != manifest["campaign_id"]:
            raise CampaignError("Journal event belongs to another campaign")
        if event["type"] == "attempt-started":
            spec = event["attempt"]
            sequence = spec["sequence"]
            if type(sequence) is not int or not 0 <= sequence < len(rows):
                raise CampaignError("Invalid planned sequence")
            row = rows[sequence]
            if active or row["status"] == "valid" or len(row["attempts"]) >= 3:
                raise CampaignError("Journal starts a duplicate, overlapping or exhausted attempt")
            if spec["pair_id"] != schedule["units"][sequence]["pair_id"]:
                raise CampaignError("Journal attempt differs from its planned pair")
            row["attempts"].append(copy_attempt := dict(spec))
            copy_attempt["status"] = "running"
            row["status"] = "running"
            active = spec
        elif event["type"] == "attempt-finished":
            if not active or event["attempt_id"] != active["attempt_id"]:
                raise CampaignError("Journal outcome lacks its active attempt")
            outcome = event["outcome"]
            if outcome["status"] not in {"valid", "invalid", "failed"}:
                raise CampaignError("Unknown attempt outcome")
            row = rows[active["sequence"]]
            row["status"] = outcome["status"]
            row["attempts"][-1].update(outcome)
            active = None
        elif event["type"] == "kernel-bound":
            reference = event["reference"]
            if not active or kernel_reference or reference["origin_attempt_id"] != active["attempt_id"]:
                raise CampaignError("Kernel binding lacks its first active prepared attempt")
            kernel_reference, kernel_binding_event = reference, event
        elif event["type"] == "cleanup-confirmed":
            matches = [a for row in rows for a in row["attempts"] if a["attempt_id"] == event["attempt_id"]]
            if (
                len(matches) != 1
                or matches[0]["status"] == "running"
                or matches[0].get("cleanup_verified") is True
            ):
                raise CampaignError("Cleanup confirmation lacks a completed unresolved attempt")
            proof = Path(event["recovery"]["path"])
            if digest(proof / "manifest.json") != event["recovery"]["manifest_sha256"]:
                raise CampaignError("Cleanup recovery publication changed after confirmation")
            proof_manifest = json.loads((proof / "manifest.json").read_text())
            report = json.loads((proof / "recovery.json").read_text())
            if (
                proof_manifest["recovery_sha256"] != digest(proof / "recovery.json")
                or report["attempt_id"] != event["attempt_id"]
                or report["campaign_id"] != manifest["campaign_id"]
                or report["cleanup_verified"] is not True
            ):
                raise CampaignError("Cleanup confirmation no longer has matching native recovery evidence")
            matches[0].update(cleanup_verified=True, recovery=event["recovery"])
        elif event["type"] != "checkpoint":
            raise CampaignError("Unknown campaign journal event")
    valid = sum(row["status"] == "valid" for row in rows)
    return {
        "campaign_id": manifest["campaign_id"],
        "protocol_id": manifest["protocol_id"],
        "required_pairs": len(rows),
        "journal_valid_pairs": valid,
        "recorded_complete": valid == len(rows),
        "active_attempt": active,
        "kernel_reference": kernel_reference,
        "kernel_binding_event": kernel_binding_event,
        "units": rows,
        "events": len(events),
        "unpublished_journal_parts": [p.name for p in sorted((directory / "journal").glob("*.part"))],
        "interpretation": "journal progress; final measurement aggregation still revalidates archives",
    }


class CampaignSession:
    """Hold campaign/lab locks while publishing immutable attempt checkpoints."""

    def __init__(self, project: ProjectConfig, directory: Path):
        self.project, self.directory = project, directory.resolve()
        self.locks = []

    @_campaign_errors
    def __enter__(self):
        try:
            for path in (self.directory / ".runner.lock", lab_lock_path(self.project.root)):
                path.parent.mkdir(parents=True, exist_ok=True)
                stream = path.open("a+")
                self.locks.append(stream)
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.manifest, self.schedule, self.protocol = load_campaign(self.project, self.directory)
            campaign_state(self.project, self.directory)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *args):
        for stream in reversed(self.locks):
            stream.close()
        self.locks = []

    def _event(self, kind: str, **payload) -> dict:
        if not self.locks:
            raise CampaignError("Campaign mutation requires its exclusive session lock")
        events = read_events(self.directory)
        previous = events[-1]["sha256"] if events else digest(self.directory / "manifest.json")
        event = {
            "schema_version": 1,
            "index": len(events) + 1,
            "previous_sha256": previous,
            "campaign_id": self.manifest["campaign_id"],
            "type": kind,
            "recorded_at": datetime.now(UTC).isoformat(),
            **payload,
        }
        checksum = hashlib.sha256(encoded(event)).hexdigest()
        event["sha256"] = checksum
        temporary = self.directory / "journal" / f"{event['index']:08d}-{uuid4().hex}.part"
        _save(temporary, event)
        final = temporary.parent / f"{event['index']:08d}-{checksum[:24]}.json"
        os.link(temporary, final)
        temporary.unlink()
        descriptor = os.open(temporary.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return event

    @_campaign_errors
    def begin_next(self) -> dict | None:
        state = campaign_state(self.project, self.directory)
        if state["active_attempt"]:
            raise CampaignError("Interrupted/running attempt requires recovery before another dispatch")
        if any(a.get("cleanup_verified") is not True for row in state["units"] for a in row["attempts"]):
            raise CampaignError("An earlier attempt still requires scoped cleanup verification")
        pending = next((row for row in state["units"] if row["status"] != "valid"), None)
        if pending is None:
            return None
        if len(pending["attempts"]) >= 3:
            raise CampaignError("Planned pair exhausted its three-attempt budget; diagnosis required")
        entry = self.schedule["units"][pending["sequence"]]
        token = "p" + uuid4().hex
        purpose = "signed-campaign" if entry["mode"] == "owned-signed" else "campaign"
        run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + purpose + "-" + token[1:11]
        spec = {
            "sequence": entry["sequence"],
            "pair_id": entry["pair_id"],
            "attempt_id": token,
            "run_id": run_id,
            "purpose": purpose,
            "raw": str(self.project.paths_for("study").raw / run_id),
            "plan": str(self.directory / entry["plan"]),
            "attempt_number": len(pending["attempts"]) + 1,
        }
        if Path(spec["raw"]).exists():
            raise CampaignError("Fresh attempt raw directory already exists")
        self._event("attempt-started", attempt=spec)
        return spec

    @_campaign_errors
    def bind_kernel(self, spec: dict, prepared: dict) -> dict:
        state = campaign_state(self.project, self.directory)
        if state["active_attempt"] != spec or not prepared["phase"]["run_id"].startswith(
            spec["attempt_id"] + "-u"
        ):
            raise CampaignError("Prepared kernel observation belongs to a different active attempt")
        loopback = "loopback_kernel" in prepared["summary"]
        record = prepared["summary"]["loopback_kernel" if loopback else "sink_kernel"]
        observed = record["observation"]
        expected = self.protocol["environment"]
        topology = json.loads((Path(spec["raw"]) / "docker-host-topology.json").read_text())
        if (
            record["status"] != "completed"
            or observed["status"] != "passed"
            or record["image"] != self.protocol["upstream"]["image"]
            or record["container_id"] != prepared["containers"]["capture" if loopback else "sink"]["Id"]
            or observed["kernel"] != expected["host"]["accounting_host"]["KernelVersion"]
            or prepared["placement"] != expected["placement"]
            or topology != expected["topology"]
            or set(observed["values"])
            != set(self.protocol["validity_policy"]["loopback_kernel" if loopback else "sink_kernel"]["keys"])
        ):
            raise CampaignError("Prepared native kernel/topology differs from frozen study conditions")
        reference = state["kernel_reference"]
        if reference is None:
            reference = {
                "values": dict(observed["values"]),
                "kernel": observed["kernel"],
                "origin_attempt_id": spec["attempt_id"],
                "origin_phase_run_id": prepared["phase"]["run_id"],
                "bound_monotonic_ns": time.monotonic_ns(),
                "native_stdout_sha256": record["stdout_sha256"],
            }
            event = self._event("kernel-bound", reference=reference)
        else:
            if observed["values"] != reference["values"] or observed["kernel"] != reference["kernel"]:
                raise CampaignError("Actual sink ICMP settings changed within this campaign")
            event = state["kernel_binding_event"]
        return {
            "campaign_id": self.manifest["campaign_id"],
            "protocol_id": self.protocol["protocol_id"],
            "kernel_reference": reference,
            "binding_event": event,
        }

    @_campaign_errors
    def finish(self, spec: dict, outcome: dict) -> None:
        state = campaign_state(self.project, self.directory)
        if state["active_attempt"] != spec:
            raise CampaignError("Outcome does not match the active attempt")
        if outcome.get("status") not in {"valid", "invalid", "failed"}:
            raise CampaignError("Outcome must retain valid, invalid or failed classification")
        if outcome["status"] == "valid":
            if outcome.get("cleanup_verified") is not True:
                raise CampaignError("Valid measurement credit requires verified native cleanup")
            path = Path(outcome["analysis"])
            manifest = json.loads((path / "manifest.json").read_text())
            report = json.loads((path / "analysis.json").read_text())
            entry = self.schedule["units"][spec["sequence"]]
            if (
                manifest["status"] != "completed"
                or manifest["analysis_sha256"] != digest(path / "analysis.json")
                or manifest["raw_evidence"] != spec["raw"]
                or manifest["raw_input_sha256"] != inventory(Path(spec["raw"]))
                or manifest["analysis_source_sha256"] != self.protocol["source_sha256"]
                or report["status"] != "completed"
                or report["kind"] != "study-pair-analysis"
                or report["campaign_valid"] is not True
                or report["protocol_id"] != self.protocol["protocol_id"]
                or report["campaign_id"] != self.manifest["campaign_id"]
                or report["raw_run_id"] != spec["run_id"]
                or any(
                    report["selection"][k] != entry[k]
                    for k in ("resolver", "profile", "repetition", "scenario")
                )
            ):
                raise CampaignError(
                    "Only matching completed current-protocol study evidence can count as valid"
                )
            outcome = {
                **outcome,
                "analysis_manifest_sha256": digest(path / "manifest.json"),
            }
        elif not outcome.get("error"):
            raise CampaignError("Rejected attempts must retain their error/invalidity reason")
        self._event("attempt-finished", attempt_id=spec["attempt_id"], outcome=outcome)

    @_campaign_errors
    def checkpoint(self, reason: str) -> None:
        if campaign_state(self.project, self.directory)["active_attempt"]:
            raise CampaignError("Checkpoint waits until the active attempt is resolved")
        self._event("checkpoint", reason=reason)

    @_campaign_errors
    def confirm_cleanup(self, attempt_id: str, recovery: Path) -> None:
        state = campaign_state(self.project, self.directory)
        matches = [a for row in state["units"] for a in row["attempts"] if a["attempt_id"] == attempt_id]
        if (
            len(matches) != 1
            or matches[0]["status"] == "running"
            or matches[0].get("cleanup_verified") is True
        ):
            raise CampaignError("Cleanup confirmation needs one completed unresolved attempt")
        manifest = json.loads((recovery / "manifest.json").read_text())
        report = json.loads((recovery / "recovery.json").read_text())
        if (
            manifest["status"] != "completed"
            or manifest["kind"] != "study-recovery-publication"
            or manifest["source_sha256"] != checked_source_inventory()
            or manifest["recovery_sha256"] != digest(recovery / "recovery.json")
            or report["attempt_id"] != attempt_id
            or report["campaign_id"] != self.manifest["campaign_id"]
            or report["cleanup_verified"] is not True
            or report["raw_evidence"] != matches[0]["raw"]
            or report["raw_files_sha256"]
            != (inventory(Path(matches[0]["raw"])) if Path(matches[0]["raw"]).exists() else {})
        ):
            raise CampaignError("Cleanup recovery lacks matching completed native proof")
        self._event(
            "cleanup-confirmed",
            attempt_id=attempt_id,
            recovery={"path": str(recovery), "manifest_sha256": digest(recovery / "manifest.json")},
        )
