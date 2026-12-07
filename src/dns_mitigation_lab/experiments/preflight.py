"""Validate one planned pair's complete inputs, native cache lifecycle and physical CPU placement."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.common.dns import valid_answer
from dns_mitigation_lab.config import ProjectConfig, load_resolver_config
from dns_mitigation_lab.experiments.affinity import assign_cores, docker_topology, observe_affinity
from dns_mitigation_lab.experiments.plans import PlanError, validated_phase
from dns_mitigation_lab.experiments.probes import build_task_probe
from dns_mitigation_lab.lab.delegation import wait_authority, wait_benign
from dns_mitigation_lab.lab.kernel import snapshot_sink
from dns_mitigation_lab.lab.loopback import tool_versions
from dns_mitigation_lab.lab.query import positive_probe
from dns_mitigation_lab.lab.smoke import (
    LabError,
    _check_network_available,
    _checked,
    _environment,
    _render,
    _run,
)
from dns_mitigation_lab.resolvers.activity import snapshot_activity
from dns_mitigation_lab.resolvers.dnssec import snapshot_dnssec
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.workloads.bundles import verify_bundle
from dns_mitigation_lab.workloads.dnssim import WorkloadError, materialize


def read_pair(project: ProjectConfig, path: Path, pair_id: str) -> tuple[dict, dict, bytes]:
    baseline = validated_phase(project, path, pair_id + "-b")
    loaded = validated_phase(project, path, pair_id + "-l")
    plan, unit, _, _, raw = baseline
    if unit != loaded[1] or [p["phase"] for p in unit["phases"]] != ["idle-baseline", "loaded"]:
        raise PlanError("A preflight pair must have exactly one ordered baseline/load pair")
    if "lab/compose.yaml" not in plan["input_sha256"]:
        raise PlanError("Plan lacks the Compose template hash; generate a new plan")
    for key in ("benign_qps", "duration_seconds"):
        if unit["phases"][0][key] != unit["phases"][1][key]:
            raise PlanError("Baseline and loaded benign parameters differ")
    return plan, unit, raw


def rebase_plan(plan: dict, pair_id: str, fresh_id: str | None = None) -> tuple[dict, dict]:
    """Keep condition order fixed, but allocate new identities/names even when a plan is retried."""
    new = copy.deepcopy(plan)
    fresh_id = fresh_id or "p" + uuid4().hex
    if not re.fullmatch(r"p[0-9a-f]{32}", fresh_id) or fresh_id == plan["plan_id"]:
        raise PlanError("A fresh attempt requires a distinct plan namespace")
    seen = set()
    selected = None
    for unit in new["schedule"]:
        old = unit["pair_id"]
        if old in seen or not re.fullmatch(re.escape(plan["plan_id"]) + r"-u[0-9]{6,}", old):
            raise PlanError("Ambiguous or malformed pair identities")
        seen.add(old)
        unit["pair_id"] = fresh_id + old[len(plan["plan_id"]) :]
        if [p["run_id"] for p in unit["phases"]] != [old + "-b", old + "-l"]:
            raise PlanError("Malformed planned phase identities")
        for phase, suffix in zip(unit["phases"], ("b", "l"), strict=True):
            phase["run_id"] = unit["pair_id"] + "-" + suffix
            phase["benign_namespace"] = "b-" + phase["run_id"]
            phase["attack_namespace"] = "a-" + phase["run_id"] if suffix == "l" else None
        if old == pair_id:
            selected = unit
    if selected is None:
        raise PlanError("Pair is absent from the parent plan")
    new["parent_plan_id"] = plan["plan_id"]
    new["plan_id"] = fresh_id
    new["execution_ready"] = False
    new["purpose"] = "paired-preflight-only"
    return new, selected


def cache_preflight(adapter, execute, client, resolver_ip: str, output: Path) -> dict:
    """Prove warm -> reset -> miss -> valid refill, then reset again after the observing queries."""
    answer = client(["dig", "@" + resolver_ip, "firewall.home.lan.", "A", "+recurse", "+time=1", "+tries=1"])
    (output / "cache-control.txt").write_text(answer)
    if not valid_answer(answer):
        raise LabError("Native cache control did not return the expected answer")
    warm = adapter.probe_cache(execute, client, resolver_ip)
    (output / "cache-warm.txt").write_text(warm)
    if not adapter.cache_hit(warm):
        raise LabError("Native cache warm proof failed")
    (output / "cache-reset.txt").write_text(adapter.reset_cache(execute))
    cold = adapter.probe_cache(execute, client, resolver_ip)
    (output / "cache-cold.txt").write_text(cold)
    if not adapter.cache_miss(cold):
        raise LabError("Native cache miss proof failed")
    refill = client(["dig", "@" + resolver_ip, "firewall.home.lan.", "A", "+recurse", "+time=1", "+tries=1"])
    (output / "cache-refill.txt").write_text(refill)
    if not valid_answer(refill):
        raise LabError("Native cache refill did not recover the expected answer")
    reset_start = time.monotonic_ns()
    reset_text = adapter.reset_cache(execute)
    reset_end = time.monotonic_ns()
    (output / "cache-final-reset.txt").write_text(reset_text)
    return {
        "proof": adapter.cache_proof,
        "final_reset_after_observing_queries": True,
        "final_reset": "native-acknowledged; no later DNS probe",
        "outstanding_work_drain": "not-verified",
        "final_reset_coordinator_monotonic_ns": {"start": reset_start, "end": reset_end},
    }


def _phase(
    project,
    plan_path,
    unit,
    phase,
    directory,
    placement,
    *,
    activity=None,
    affinity_probe=None,
    zone_preparer=None,
    prepared_callback=None,
) -> Path:
    directory.mkdir()
    summary = {
        "kind": "phase-study" if prepared_callback else "phase-exercise" if activity else "phase-preflight",
        "status": "running",
        "run_id": phase["run_id"],
        "phase": phase["phase"],
        "workload_executed": False,
        "execution_ready": prepared_callback is not None,
        "started_at": datetime.now(UTC).isoformat(),
    }
    manifest = directory / "summary.json"
    compose = None
    env = None
    error = None
    try:
        bundle = materialize(project, plan_path, phase["run_id"], directory / "workload")
        bundle_data = verify_bundle(bundle)
        pins = bundle_data["upstream"]
        adapter = create_adapter(
            load_resolver_config(project, unit["resolver"]),
            unit["profile"],
            unit["cache_setting"]["knobs"] if "cache_setting" in unit else None,
        )
        for image in {pins["image"], adapter.config.image}:
            _checked(["docker", "image", "inspect", image])
        _check_network_available(project)
        config, evidence = directory / "config", directory / "evidence"
        config.mkdir()
        evidence.mkdir()
        addresses = _render(project, project.root / "external/dnssim", config, legacy=False)
        for filename in ("root.zone", "authority.zone"):
            shutil.copyfile(bundle / filename, config / filename)
            if (
                hashlib.sha256((config / filename).read_bytes()).hexdigest()
                != bundle_data["files_sha256"][filename]
            ):
                raise LabError("Served zone differs from its immutable workload bundle")
        served = sum(
            line.startswith("attack") for line in (config / "authority.zone").read_text().splitlines()
        )
        if served != bundle_data["workload"]["referrals"]["records"]:
            raise LabError("Served referral count differs from the complete materialized workload")
        if zone_preparer:
            signing = zone_preparer(config, bundle_data, pins["image"], directory)
            diagnostic = json.loads(plan_path.read_text())["purpose"] == "bounded-dnssec-check-only"
            if signing["diagnostic_control"] is not diagnostic or (
                not diagnostic and signing["bogus_control"] is not None
            ):
                raise LabError("Signed workload must not contain the corrupted diagnostic control")
            summary["dnssec_signing"] = signing
            adapter.render(config, addresses["root"], dnssec_anchor=signing["root_ds"])
        else:
            adapter.render(config, addresses["root"])
        name = (
            "cmp656-"
            + ("exercise-" if activity else "preflight-")
            + phase["run_id"][1:11]
            + "-"
            + phase["run_id"][-1]
        )
        summary.update(
            compose_project=name,
            target_policy=bundle_data["target_policy"],
            dnssec_policy=bundle_data["dnssec_policy"],
            workload=bundle_data["workload"],
            placement=placement,
            generator_state="both containers idle; no dnsperf execution",
            capture_state="observer roles idle; no collector execution",
        )
        env = _environment(project, pins, config, evidence, addresses, adapter)
        services = {role: {"cpuset": str(row["cpu"])} for role, row in placement.items()}
        services["resolver"]["entrypoint"] = adapter.startup_command
        services["capture"]["entrypoint"] = ["sleep", "infinity"]
        services["client"]["volumes"] = [f"{bundle}:/workload:ro"]
        services["attack-client"].update(
            {
                "image": pins["image"],
                "pull_policy": "never",
                "init": True,
                "dns": ["127.0.0.1"],
                "entrypoint": ["sleep", "infinity"],
                "volumes": [f"{bundle}:/workload:ro"],
                "networks": {"lab": {"ipv4_address": str(project.lab.subnet[7])}},
            }
        )
        if activity:
            events = directory / "events"
            events.mkdir()
            for role in ("client", "attack-client"):
                services[role]["volumes"].append(f"{events}:/events")
            services["client"]["volumes"].append(f"{evidence}:/evidence")
        sink = bundle_data["target_policy"]["sink_address"]
        if sink:
            services["sink"].update(
                {
                    "image": pins["image"],
                    "pull_policy": "never",
                    "init": True,
                    "dns": ["127.0.0.1"],
                    "entrypoint": ["sleep", "infinity"],
                    "networks": {"lab": {"ipv4_address": sink}},
                }
            )
            services["sink-capture"].update(
                {
                    "image": pins["image"],
                    "pull_policy": "never",
                    "init": True,
                    "network_mode": "service:sink",
                    "depends_on": ["sink"],
                    "entrypoint": ["sleep", "infinity"],
                    "volumes": [f"{evidence}:/evidence"],
                }
            )
        if affinity_probe:
            build_dir = Path(affinity_probe["build_directory"])
            for source_name, target in (
                ("task-affinity", "task-affinity"),
                ("task-affinity.c", "task-affinity.c"),
                ("compiler.log", "task-affinity-compiler.log"),
                ("toolchain-image.json", "task-affinity-toolchain-image.json"),
            ):
                shutil.copyfile(build_dir / source_name, evidence / target)
            (evidence / "task-affinity").chmod(0o555)
            (evidence / "task-affinity-build.json").write_text(json.dumps(affinity_probe, indent=2) + "\n")
            for service in services.values():
                service.setdefault("volumes", []).append(
                    f"{evidence / 'task-affinity'}:/opt/cmp656/task-affinity:ro"
                )
        override = directory / "compose.preflight.json"
        override.write_text(json.dumps({"services": services}, indent=2) + "\n")
        compose = [
            "docker",
            "compose",
            "-f",
            str(project.root / "lab/compose.yaml"),
            "-f",
            str(override),
            "-p",
            name,
        ]
        (directory / "compose.resolved.json").write_text(
            _checked(compose + ["config", "--format", "json"], env=env)
        )
        _checked(compose + ["up", "-d"], env=env, timeout=90)
        network = json.loads(_checked(["docker", "network", "inspect", name + "_lab"]))[0]
        (directory / "network.json").write_text(json.dumps(network, indent=2) + "\n")
        if network["Internal"] is not True:
            raise LabError("Preflight network is not internal")
        for role, zone in (("root", "."), ("authority", "home.lan")):
            text = _checked(
                compose + ["exec", "-T", role, "nsd-checkzone", zone, f"/lab/{role}.zone"], env=env
            )
            (directory / (role + "-zone-check.txt")).write_text(text)

        def execute(command):
            return _checked(compose + ["exec", "-T", "resolver", *command], env=env, timeout=15)

        def client(command):
            return _checked(compose + ["exec", "-T", "client", *command], env=env, timeout=15)

        benign = (bundle / "benign.txt").read_text().split()[0]
        if phase.get("passes", 1) > 1:
            # A multi-pass authority zone holds hundreds of thousands of NS records and loads for
            # seconds; some resolvers throttle an authority that fails early, so wait for it first.
            wait_authority(
                lambda: _run(
                    compose
                    + [
                        "exec",
                        "-T",
                        "client",
                        "dig",
                        "@" + addresses["authority"],
                        benign,
                        "A",
                        "+norecurse",
                        "+time=1",
                        "+tries=1",
                    ],
                    env=env,
                    timeout=5,
                ),
                directory / "authority-readiness.txt",
                benign,
                bundle_data["workload"]["benign"]["expected_a"],
            )
        wait_benign(
            lambda: _run(
                compose
                + [
                    "exec",
                    "-T",
                    "client",
                    "dig",
                    "@" + addresses["resolver"],
                    benign,
                    "A",
                    "+time=1",
                    "+tries=1",
                ],
                env=env,
                timeout=5,
            ),
            directory / "readiness.txt",
            benign,
            bundle_data["workload"]["benign"]["expected_a"],
        )
        native = adapter.snapshot(execute, directory)
        identifiers = _checked(compose + ["ps", "-q"], env=env).split()
        containers = json.loads(_checked(["docker", "inspect", *identifiers]))
        (directory / "containers.json").write_text(json.dumps(containers, indent=2) + "\n")
        by_role = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in containers}
        if set(by_role) != set(placement):
            raise LabError("Running roles differ from the physical-core placement")
        affinity = directory / "affinity"
        affinity.mkdir()
        for role, row in placement.items():
            observe_affinity(pins["image"], by_role[role], row["cpu"], affinity / (role + ".json"))
        native.update(
            cpu_pinning=True,
            cpu_pinning_evidence="affinity/resolver.json",
            cpu=placement["resolver"]["cpu"],
            family=adapter.config.family,
        )
        (directory / "resolver-settings.json").write_text(json.dumps(native, indent=2) + "\n")
        (directory / "resolver-image.json").write_text(
            _checked(["docker", "image", "inspect", adapter.config.image])
        )
        (directory / "tools-version.txt").write_text(tool_versions(by_role["client"]["Id"]))
        if "sink" in by_role:
            summary["sink_kernel"] = snapshot_sink(
                by_role["sink"], placement["sink"]["cpu"], directory / "sink-kernel"
            )
        else:
            # Original-loopback: the resolver namespace owns the ICMP behaviour; observe it from
            # the capture container that shares that namespace.
            summary["loopback_kernel"] = snapshot_sink(
                by_role["capture"],
                placement["capture"]["cpu"],
                directory / "loopback-kernel",
                "loopback",
            )
        summary["native_dnssec"] = snapshot_dnssec(
            adapter, execute, directory / "dnssec-native", adapter.dnssec_anchor
        )
        if adapter.dnssec_anchor:
            positive_start = time.monotonic_ns()
            summary["dnssec_positive"] = positive_probe(
                client,
                addresses["resolver"],
                addresses["client"],
                placement["client"]["cpu"],
                directory / "dnssec-positive.json",
            )
            summary["dnssec_positive_rpc_monotonic_ns"] = {
                "start": positive_start,
                "end": time.monotonic_ns(),
            }
        summary["cache"] = cache_preflight(adapter, execute, client, addresses["resolver"], directory)
        summary["native_activity_before"] = snapshot_activity(adapter, execute, directory / "activity-before")
        # Preflight ends without further DNS; exercise starts only after the final observing reset.
        verify_bundle(bundle)
        if activity:
            context = {
                "phase": phase,
                "summary": summary,
                "directory": directory,
                "compose": compose,
                "env": env,
                "addresses": addresses,
                "placement": placement,
                "containers": by_role,
                "adapter": adapter,
            }
            if prepared_callback:
                summary["study_preparation"] = prepared_callback(context)
            summary["execution"] = activity(context)
            verify_bundle(bundle)
            summary["native_activity_after"] = snapshot_activity(
                adapter, execute, directory / "activity-after"
            )
        summary["status"] = "completed"
    except (LabError, WorkloadError, ValueError, OSError, KeyError, KeyboardInterrupt) as exc:
        error = exc
        summary.update(status="failed", error=str(exc) or "Interrupted")
    finally:
        if compose is not None:
            try:
                logs = _run(compose + ["logs", "--no-color"], env=env)
                (directory / "containers.log").write_text(logs.stdout + logs.stderr)
                if logs.returncode:
                    raise LabError("Phase preflight log collection failed")
            except (LabError, OSError) as exc:
                error = error or exc
                summary.update(status="failed", logs_error=str(exc))
            try:
                down = _run(compose + ["down", "--volumes", "--remove-orphans", "--timeout", "5"], env=env)
                (directory / "cleanup.log").write_text(down.stdout + down.stderr)
                if down.returncode:
                    raise LabError("Phase preflight cleanup failed")
                if _checked(
                    [
                        "docker",
                        "ps",
                        "-aq",
                        "--filter",
                        "label=com.docker.compose.project=" + summary["compose_project"],
                    ]
                ).strip():
                    raise LabError("Preflight containers remain")
                if _checked(
                    [
                        "docker",
                        "network",
                        "ls",
                        "-q",
                        "--filter",
                        "label=com.docker.compose.project=" + summary["compose_project"],
                    ]
                ).strip():
                    raise LabError("Preflight network remains")
                summary["cleanup"] = "completed"
            except (LabError, OSError) as exc:
                error = error or exc
                summary.update(status="failed", cleanup="failed", cleanup_error=str(exc))
        else:
            summary["cleanup"] = "not-required"
        summary["finished_at"] = datetime.now(UTC).isoformat()
        manifest.write_text(json.dumps(summary, indent=2) + "\n")
    if error:
        raise LabError(f"{str(error) or 'Interrupted'}; phase evidence preserved at {directory}") from error
    return directory


def prepare_pair(
    project: ProjectConfig,
    parent_path: Path,
    pair_id: str,
    *,
    activity=None,
    purpose="preflight",
    zone_preparer=None,
    attempt_id=None,
    run_name=None,
    campaign=None,
    protocol_directory=None,
    prepared_callback=None,
    only_phases: tuple[str, ...] | None = None,
) -> Path:
    """`only_phases` (CacheFlush control-only runs, ADR 0044) executes a subset of the planned phases."""
    parent, _, raw = read_pair(project, parent_path, pair_id)
    study = parent["stage"] == "study"
    frozen = None
    if study:
        from dns_mitigation_lab.experiments.protocol import load_frozen_protocol

        if (
            not activity
            or purpose not in {"campaign", "signed-campaign"}
            or not campaign
            or not protocol_directory
            or not attempt_id
            or not run_name
            or not prepared_callback
        ):
            raise PlanError(
                "Study execution requires registered identity, frozen protocol and preparation gates"
            )
        frozen = load_frozen_protocol(project, protocol_directory)
        if (
            campaign["protocol_id"] != frozen["protocol_id"]
            or campaign["attempt_id"] != attempt_id
            or campaign["planned_pair_id"] != pair_id
        ):
            raise PlanError("Study registration/protocol/attempt identities differ")
    elif any(
        value is not None for value in (attempt_id, run_name, campaign, protocol_directory, prepared_callback)
    ):
        raise PlanError("Study execution metadata cannot relabel a pilot")
    signed = parent["dnssec_policy"]["mode"] == "owned-signed"
    signed_purposes = {"dnssec-check", "signed-rate-calibration", "signed-campaign"}
    if signed != (purpose in signed_purposes) or signed != (zone_preparer is not None):
        raise PlanError("Signed execution requires its explicit treatment, purpose and zone derivation")
    attempt, unit = rebase_plan(parent, pair_id, fresh_id=attempt_id)
    token = attempt["plan_id"][1:]
    run_id = run_name or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + purpose + "-" + token[:10]
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-" + re.escape(purpose) + "-" + token[:10], run_id):
        raise PlanError("Attempt raw directory differs from its allocated native namespace")
    directory = project.paths_for("study" if study else "pilot" if activity else "smoke").raw / run_id
    directory.mkdir(parents=True)
    (directory / "parent-plan.json").write_bytes(raw)
    if study:
        (directory / "protocol").mkdir()
        for filename in ("protocol.json", "manifest.json"):
            shutil.copyfile(protocol_directory / filename, directory / "protocol" / filename)
        attempt["campaign"] = campaign
    attempt["purpose"] = "bounded-" + purpose + "-only" if activity else "paired-preflight-only"
    if purpose == "dnssec-check":
        attempt["dnssec_treatment"] = {
            "mode": "owned-signed-validation",
            "negative_control": "corrupted-additional-A",
        }
    attempt_path = directory / "attempt-plan.json"
    attempt_path.write_text(json.dumps(attempt, indent=2) + "\n")
    summary = {
        "kind": (
            {
                "client-check": "paired-client-check",
                "quiescence-check": "paired-quiescence-check",
                "runtime-check": "paired-runtime-check",
                "rate-calibration": "paired-rate-calibration",
                "signed-rate-calibration": "paired-signed-rate-calibration",
                "dnssec-check": "paired-dnssec-check",
                "campaign": "paired-campaign",
                "signed-campaign": "paired-signed-campaign",
                "cacheflush-calibration": "paired-cacheflush-calibration",
            }.get(purpose, "paired-bounded-exercise")
            if activity
            else "paired-experiment-preflight"
        ),
        "status": "running",
        "run_id": run_id,
        "parent_plan_sha256": hashlib.sha256(raw).hexdigest(),
        "parent_pair_id": pair_id,
        "dnssec_policy": parent["dnssec_policy"],
        **({"campaign": campaign} if study else {}),
        "attempt_pair_id": unit["pair_id"],
        "execution_ready": study,
        "workload_executed": False,
        "started_at": datetime.now(UTC).isoformat(),
        "phases": [
            {"run_id": p["run_id"], "phase": p["phase"], "status": "not-started"}
            for p in unit["phases"]
            if only_phases is None or p["phase"] in only_phases
        ],
    }
    error = None
    try:
        affinity_probe = build_task_probe(project) if purpose == "runtime-check" else None
        image = attempt["upstream"]["image"]
        _checked(["docker", "image", "inspect", image])
        topology = docker_topology(image)
        (directory / "docker-host-topology.json").write_text(json.dumps(topology, indent=2) + "\n")
        roles = ["resolver", "attack-client", "client", "root", "authority", "capture"]
        if attempt["target_policy"]["sink_address"]:
            roles += ["sink", "sink-capture"]
        placement = assign_cores(topology, roles)
        summary["placement"] = placement
        for index, phase in enumerate(
            p for p in unit["phases"] if only_phases is None or p["phase"] in only_phases
        ):
            path = directory / phase["phase"]
            try:
                if activity:
                    options = {"activity": activity}
                    if affinity_probe:
                        options["affinity_probe"] = affinity_probe
                    if zone_preparer:
                        options["zone_preparer"] = zone_preparer
                    if prepared_callback:
                        options["prepared_callback"] = prepared_callback
                    _phase(project, attempt_path, unit, phase, path, placement, **options)
                else:
                    _phase(project, attempt_path, unit, phase, path, placement)
            finally:
                if (path / "summary.json").exists():
                    summary["phases"][index].update(
                        json.loads((path / "summary.json").read_text()), evidence=str(path)
                    )
                    summary["workload_executed"] = any(p.get("workload_executed") for p in summary["phases"])
        summary["status"] = "completed"
    except (LabError, ValueError, OSError, KeyError, KeyboardInterrupt) as exc:
        error = exc
        summary.update(status="failed", error=str(exc) or "Interrupted")
    finally:
        summary["finished_at"] = datetime.now(UTC).isoformat()
        (directory / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    if error:
        raise LabError(f"{error}; paired {purpose} evidence: {directory}") from error
    return directory


def preflight_pair(project: ProjectConfig, parent_path: Path, pair_id: str) -> Path:
    return prepare_pair(project, parent_path, pair_id)
