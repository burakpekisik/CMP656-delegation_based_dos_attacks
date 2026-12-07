"""Produce new immutable derived artifacts from completed bounded-pair evidence without Docker."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
from collections import Counter
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from uuid import uuid4

import dns
import dns.exception

from dns_mitigation_lab.config import ProjectConfig, dnssec_policy
from dns_mitigation_lab.experiments.calibration import validate_calibration
from dns_mitigation_lab.experiments.quiescence import verify_quiet_capture
from dns_mitigation_lab.lab.kernel import paired_sink_settings, verify_sink
from dns_mitigation_lab.lab.loopback import capture_stats
from dns_mitigation_lab.measurements.amplification import analyze_amplification
from dns_mitigation_lab.measurements.cacheflush import analyze_cacheflush
from dns_mitigation_lab.measurements.calibration import assess_calibration
from dns_mitigation_lab.measurements.client import analyze_client
from dns_mitigation_lab.measurements.delivery import analyze_delivery
from dns_mitigation_lab.measurements.network import ipv4, udp
from dns_mitigation_lab.measurements.pcap import read_pcap
from dns_mitigation_lab.measurements.resources import summarize
from dns_mitigation_lab.measurements.runtime import PROBE, validate_runtime, validate_runtime_completion
from dns_mitigation_lab.measurements.signed import analyze_signed
from dns_mitigation_lab.measurements.study import validate_study
from dns_mitigation_lab.models import Stage
from dns_mitigation_lab.provenance import checked_source_inventory
from dns_mitigation_lab.resolvers.dnssec import verify_snapshot
from dns_mitigation_lab.workloads.bundles import verify_bundle


class AnalysisError(ValueError):
    """An incomplete or inconsistent archive cannot become a completed derived result."""


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def archived_addresses(containers: list, manifest: dict) -> dict:
    loopback = manifest["target_policy"]["mode"] == "original-loopback"
    needed = {"root", "authority", "resolver", "client", "attack-client"} | (set() if loopback else {"sink"})
    result = {}
    subnet = IPv4Network(manifest["network"]["subnet"])
    for container in containers:
        role = container["Config"]["Labels"]["com.docker.compose.service"]
        if role not in needed:
            continue
        if role in result:
            raise AnalysisError("Duplicate archived container role")
        addresses = {
            n["IPAddress"] for n in container["NetworkSettings"]["Networks"].values() if n.get("IPAddress")
        }
        if len(addresses) != 1:
            raise AnalysisError("Ambiguous archived role address")
        address = addresses.pop()
        if IPv4Address(address) not in subnet:
            raise AnalysisError("Archived role is outside its declared lab subnet")
        result[role] = address
    if result.keys() != needed or len(set(result.values())) != len(needed):
        raise AnalysisError("Missing or overlapping archived role addresses")
    if loopback:
        if manifest["target_policy"]["sink_address"] is not None:
            raise AnalysisError("Original-loopback treatment must not declare a sink")
    elif (
        manifest["target_policy"]["mode"] != "isolated-sink"
        or result["sink"] != manifest["target_policy"]["sink_address"]
    ):
        raise AnalysisError("Analysis requires the explicit isolated-sink or original-loopback treatment")
    return result


def client_inputs(path: Path, addresses: dict) -> Counter:
    result = Counter()
    for frame in read_pcap(path):
        p = ipv4(frame)
        if (p.source, p.destination, p.protocol) != (addresses["client"], addresses["resolver"], 17):
            continue
        source, destination, payload = udp(p)
        if destination == 53:
            result[(source, destination, payload)] += 1
    return result


def analyze_pair(project: ProjectConfig, evidence: Path, output: Path | None = None) -> Path:
    try:
        return _analyze_pair(project, evidence, output)
    except AnalysisError:
        raise
    except (ValueError, OSError, KeyError, TypeError, dns.exception.DNSException) as exc:
        raise AnalysisError(f"Cannot analyze paired evidence: {exc}") from exc


def _analyze_pair(project: ProjectConfig, evidence: Path, output: Path | None) -> Path:
    code = checked_source_inventory()
    root = evidence.resolve()
    inputs = {}

    def record(path):
        if not path.resolve().is_relative_to(root):
            raise AnalysisError("Archive input escapes its evidence directory")
        key, digest = str(path.relative_to(root)), sha256(path)
        if key in inputs and inputs[key] != digest:
            raise AnalysisError("Raw evidence changed during analysis")
        inputs[key] = digest
        return path

    def read(path):
        return json.loads(record(path).read_text())

    original = read(root / "summary.json")
    if (
        original.get("kind")
        not in {
            "paired-bounded-exercise",
            "paired-client-check",
            "paired-quiescence-check",
            "paired-runtime-check",
            "paired-rate-calibration",
            "paired-signed-rate-calibration",
            "paired-campaign",
            "paired-signed-campaign",
        }
        or original.get("status") != "completed"
    ):
        raise AnalysisError("Select a completed bounded exercise/client-check pair")
    for path in sorted(root.rglob("*")):
        if path.is_file():
            record(path)
    plan = read(root / "attempt-plan.json")
    study = original["kind"] in {"paired-campaign", "paired-signed-campaign"}
    if plan["stage"] != ("study" if study else "pilot"):
        raise AnalysisError("Archive kind differs from its declared execution stage")
    record(root / "parent-plan.json")
    if inputs["parent-plan.json"] != original["parent_plan_sha256"]:
        raise AnalysisError("Archived parent plan hash mismatch")
    selected = [u for u in plan["schedule"] if u["pair_id"] == original["attempt_pair_id"]]
    if len(selected) != 1:
        raise AnalysisError("Ambiguous archived planned pair")
    unit = selected[0]
    signed = original["kind"] in {"paired-signed-rate-calibration", "paired-signed-campaign"}
    calibration = study or original["kind"] in {"paired-rate-calibration", "paired-signed-rate-calibration"}
    policy = plan.get("dnssec_policy")
    if policy is not None:
        if policy != dnssec_policy(policy["mode"]) or signed != (policy["mode"] == "owned-signed"):
            raise AnalysisError("Archive kind differs from its declared DNSSEC treatment")
    elif signed:
        raise AnalysisError("Signed measurement lacks its explicit archived DNSSEC treatment")
    quiescent = original["kind"] in {
        "paired-quiescence-check",
        "paired-runtime-check",
        "paired-rate-calibration",
        "paired-signed-rate-calibration",
        "paired-campaign",
        "paired-signed-campaign",
    }
    if calibration:
        validate_calibration(plan, unit, expected_stage="study" if study else "pilot")
    if [p["phase"] for p in original["phases"]] != ["idle-baseline", "loaded"]:
        raise AnalysisError("Archive lacks one ordered matched baseline/load pair")
    if len(unit["phases"]) != 2:
        raise AnalysisError("Archived plan has unexpected phase count")
    for key in ("benign_qps", "duration_seconds"):
        if unit["phases"][0][key] != unit["phases"][1][key]:
            raise AnalysisError("Archived baseline/load conditions differ")
    phases = []
    for index, parent in enumerate(original["phases"]):
        name = parent["phase"]
        directory = root / name
        phase = read(directory / "summary.json")
        if (
            phase["status"] != "completed"
            or phase["cleanup"] != "completed"
            or any(parent.get(k) != v for k, v in phase.items())
        ):
            raise AnalysisError("Parent/phase terminal evidence is inconsistent")
        if (
            phase["run_id"] != unit["phases"][index]["run_id"]
            or phase["phase"] != name
            or not phase["workload_executed"]
        ):
            raise AnalysisError("Archived phase identity/execution does not match its plan")
        bundle_manifest = read(directory / "workload/manifest.json")
        for filename in ("benign.txt", "attack.txt", "root.zone", "authority.zone"):
            record(directory / "workload" / filename)
        bundle = verify_bundle(directory / "workload")
        if (
            bundle != bundle_manifest
            or bundle["run_id"] != phase["run_id"]
            or bundle["phase"] != name
            or bundle["plan_sha256"] != inputs["attempt-plan.json"]
            or bundle["planned_unit"] != unit
            or bundle["upstream"] != plan["upstream"]
            or bundle["network"] != plan["network"]
            or bundle["target_policy"] != plan["target_policy"]
            or bundle["target_policy"] != phase["target_policy"]
            or bundle.get("dnssec_policy") != policy
        ):
            raise AnalysisError("Workload provenance differs from the archived attempt")
        network = read(directory / "network.json")
        if network["Internal"] is not True or bundle["network"]["internal"] is not True:
            raise AnalysisError("Archived lab network is not internal")
        containers = read(directory / "containers.json")
        if calibration and (
            (directory / "evidence/runtime-affinity").exists()
            or any(m["Destination"] == PROBE for c in containers for m in c.get("Mounts", []))
        ):
            raise AnalysisError("Rate calibration cannot include the instrumented runtime task probe")
        addresses = archived_addresses(containers, bundle)
        native = read(directory / "resolver-settings.json")
        if native["id"] != unit["resolver"] or native["profile"] != unit["profile"]:
            raise AnalysisError("Archived native selection differs from the plan")
        pinned = plan["resolvers"][unit["resolver"]]
        expected_image = pinned["profiles"][unit["profile"]].get("image", pinned["image"])
        if any(native[k] != pinned[k] for k in ("version", "platform")) or native["image"] != expected_image:
            raise AnalysisError("Archived native build differs from the pinned selection")
        dnssec = None
        if policy is not None:
            if phase["dnssec_policy"] != policy or original["dnssec_policy"] != policy:
                raise AnalysisError("Paired/phase DNSSEC treatment declarations differ")
            if signed:
                dnssec = analyze_signed(directory, bundle, phase, native, addresses, containers)
            else:
                if (directory / "signing-manifest.json").exists() or native["dnssec"] is not False:
                    raise AnalysisError("Unsigned phase unexpectedly contains a signed/validating treatment")
                for role in ("root", "authority"):
                    if (
                        sha256(directory / "config" / (role + ".zone"))
                        != bundle["files_sha256"][role + ".zone"]
                    ):
                        raise AnalysisError("Unsigned served zones differ from their original bundle")
                observed = verify_snapshot(directory / "dnssec-native", native["family"], None)
                if observed != phase["native_dnssec"]:
                    raise AnalysisError("Unsigned native DNSSEC configuration evidence differs")
                dnssec = {"status": "passed", "policy": policy, "native": observed["native"]}
        observations = read(directory / "evidence/observations.json")
        if observations != phase["observations"] or observations["status"] != "completed":
            raise AnalysisError("Incomplete or inconsistent observation evidence")
        kernel = None
        loopback = bundle["target_policy"]["mode"] == "original-loopback"
        kernel_key, kernel_dir = (
            ("loopback_kernel", "loopback-kernel") if loopback else ("sink_kernel", "sink-kernel")
        )
        if (kernel_key in phase) != (directory / kernel_dir).exists():
            raise AnalysisError("Kernel evidence cannot be omitted from its phase summary")
        if kernel_key in phase:
            kernel = verify_sink(
                directory,
                phase,
                containers,
                resources_requested=observations["resources"].get("status") != "not-requested",
                upstream_image=bundle["upstream"]["image"],
                topology="loopback" if loopback else "sink",
            )
        if set(observations["captures"]) != (
            {"resolver", "benign"} if loopback else {"resolver", "sink", "benign"}
        ):
            raise AnalysisError("Analysis requires every independent capture point of its topology")
        for label, capture in observations["captures"].items():
            path = record(directory / "evidence" / (label + ".pcap"))
            if inputs[str(path.relative_to(root))] != capture["sha256"]:
                raise AnalysisError("Archived PCAP hash mismatch")
            log = record(directory / "evidence" / (label + ".log")).read_text()
            counters = capture_stats(log, allow_empty=label == "sink")
            if counters != capture["counters"] or sum(1 for _ in read_pcap(path)) != counters["captured"]:
                raise AnalysisError("PCAP/native counter cardinality mismatch")
        for stream in ("benign", *(["attack"] if name == "loaded" else [])):
            for filename in ("command.json", "ready.json", "stdout.txt", "stderr.txt", "result.json"):
                record(directory / "events" / stream / filename)
        raw_client = read(directory / "evidence/client-validation.json")
        if raw_client != phase["client_validation"]:
            raise AnalysisError("Raw client validation summary mismatch")
        client = analyze_client(directory, addresses["resolver"], addresses["client"])
        observed_client = client_inputs(directory / "evidence/benign.pcap", addresses)
        if observed_client != client_inputs(directory / "evidence/resolver.pcap", addresses):
            raise AnalysisError("Independent client/resolver input datagrams differ")
        amplification = analyze_amplification(directory, bundle, addresses)
        delivery = analyze_delivery(directory, unit["phases"][index], addresses, calibration=calibration)
        quiescence = {"status": "not-recorded", "outstanding_work_drain": "not-verified"}
        if quiescent:
            quiescence = verify_quiet_capture(directory, observations["quiescence"], observations["captures"])
            if quiescence["status"] != "passed" or quiescence != observations["quiescence_validation"]:
                raise AnalysisError("Quiescence validation differs from independent reconstruction")
            if read(directory / "evidence/quiescence-validation.json") != quiescence:
                raise AnalysisError("Archived quiescence validation summary mismatch")
            cutoff = observations["resource_window_closed_monotonic_ns"]
            if cutoff > observations["quiescence"]["rounds"][0]["start_monotonic_ns"]:
                raise AnalysisError("Resource window overlaps native quiescence controls")
        raw_resources = observations["resources"]
        if raw_resources.get("status") == "not-requested":
            if quiescent:
                raise AnalysisError("Quiescence check requires its distinct resource window")
            resources = dict(raw_resources)
        else:
            path = record(directory / "evidence/resources.jsonl")
            metadata = read(directory / "evidence/resources.engine.json")
            ids = {c["Config"]["Labels"]["com.docker.compose.service"]: c["Id"] for c in containers}
            if metadata["containers"] != ids:
                raise AnalysisError("Resource metadata/role identities differ")
            for line in path.read_text().splitlines():
                sample = json.loads(line)
                if quiescent and sample["request_end_monotonic"] * 1e9 > cutoff:
                    raise AnalysisError("Raw resource samples overlap quiescence controls")
                if sample.get("raw", {}).get("id") != ids.get(sample.get("role")):
                    raise AnalysisError("Resource sample container identity mismatch")
            roles = summarize(path, set(ids))
            if roles != raw_resources["roles"]:
                raise AnalysisError("Raw resource summary mismatch")
            resources = {**raw_resources, "roles": roles}
        cacheflush = (
            analyze_cacheflush(directory, bundle, addresses, client, native, unit)
            if "cacheflush" in bundle.get("workload", {})
            else None
        )
        runtime = {"status": "not-recorded"}
        if original["kind"] == "paired-runtime-check":
            validate_runtime_completion(directory)
            runtime = validate_runtime(directory)
            if runtime != observations["runtime_affinity"]:
                raise AnalysisError("Runtime task assessment differs from its archived proof")
            build = read(directory / "evidence/task-affinity-build.json")
            if (
                build["image"] != plan["upstream"]["image"]
                or build["source_sha256"] != plan["input_sha256"]["lab/task-affinity.c"]
            ):
                raise AnalysisError("Runtime observer build differs from its pinned plan")
        phases.append(
            {
                "phase": name,
                "run_id": phase["run_id"],
                "addresses": addresses,
                "native": native,
                "client": client,
                "client_input_corroboration": {"matched": True, "queries": sum(observed_client.values())},
                "raw_client_validation_matches": client == raw_client,
                "amplification": amplification,
                "delivery": delivery,
                "resources": resources,
                "quiescence": quiescence,
                "runtime_affinity": runtime,
                **({"dnssec": dnssec} if policy is not None else {}),
                **({"cacheflush": cacheflush} if cacheflush is not None else {}),
                **({kernel_key: kernel} if kernel is not None else {}),
                **({"calibration": assess_calibration(directory, delivery, set(ids))} if calibration else {}),
            }
        )
    # A newer parser deliberately does not compare old experiment code/config hashes to today's
    # checkout. Raw byte integrity and current analysis implementation provenance are separate.
    for name, expected in inputs.items():
        if sha256(root / name) != expected:
            raise AnalysisError("Raw evidence changed during analysis")
    if {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()} != inputs.keys():
        raise AnalysisError("Raw evidence inventory changed during analysis")
    baseline, loaded = (p["client"] for p in phases)
    kernel_pair = paired_sink_settings(phases, kernel_key)
    contract = validate_study(root, original, plan, unit, phases) if study else None
    a, b = baseline["median_valid_client_latency_seconds"], loaded["median_valid_client_latency_seconds"]
    report = {
        "schema_version": 1,
        "kind": "study-pair-analysis"
        if study
        else "rate-pilot-pair-analysis"
        if calibration
        else "bounded-windowed-pair-analysis",
        "status": "completed",
        "campaign_valid": contract["status"] == "passed" if study else False,
        **(
            {
                "study_validity": contract,
                "campaign_id": contract["campaign_id"],
                "protocol_id": contract["protocol_id"],
            }
            if study
            else {}
        ),
        "bounded_delivery_valid": all(p["delivery"]["status"] == "passed" for p in phases),
        "raw_run_id": original["run_id"],
        **({"dnssec_policy": policy} if policy is not None else {}),
        **({kernel_key + "_pair": kernel_pair} if kernel_pair is not None else {}),
        "selection": {k: unit[k] for k in ("resolver", "profile", "repetition", "scenario")},
        "phases": phases,
        "paired_benign": {
            "valid_success_rate_difference": loaded["valid_answer_success_rate"]
            - baseline["valid_answer_success_rate"],
            "median_valid_latency_difference_seconds": b - a if a is not None and b is not None else None,
            "interpretation": "paired study observation; repeated-cell aggregation remains required"
            if study
            else "descriptive bounded pair only; no calibrated mitigation-cost inference",
        },
        **(
            {
                "paired_cacheflush": {
                    "baseline_miss_fraction_of_answered": phases[0]["cacheflush"]["window"][
                        "miss_fraction_of_answered"
                    ],
                    "loaded_miss_fraction_of_answered": phases[1]["cacheflush"]["window"][
                        "miss_fraction_of_answered"
                    ],
                    "interpretation": "paired CacheFlush observation; aggregation over repetitions required",
                }
            }
            if all("cacheflush" in p for p in phases)
            else {}
        ),
        "limitations": [
            "native outstanding-work drain not verified",
            "tagged attributable observation-window subset",
            "capture packets are not established physical-wire packets",
            "short observation windows; no robust tail inference"
            if study
            else "short pilot samples; no campaign/tail inference",
        ],
    }
    processed = project.paths_for(Stage.STUDY if study else Stage.PILOT).processed.resolve()
    destination = (output or processed / (root.name + "-analysis-" + uuid4().hex[:10])).resolve()
    if (
        not processed.is_relative_to(project.root)
        or not destination.is_relative_to(processed)
        or destination == processed
        or destination.is_relative_to(root)
        or any(destination.is_relative_to(project.paths_for(stage).raw.resolve()) for stage in Stage)
    ):
        raise AnalysisError("Derived output must be a new processed directory outside raw evidence")
    checked_source_inventory()
    revision = subprocess.run(
        ["git", "-C", str(project.root), "rev-parse", "HEAD"], capture_output=True, text=True, check=False
    )
    manifest = {
        "schema_version": 1,
        "kind": "derived-analysis-manifest",
        "status": "completed",
        "created_at": datetime.now(UTC).isoformat(),
        "raw_evidence": str(root),
        "raw_input_sha256": inputs,
        "analysis_source_sha256": code,
        "source_verification": "package-import snapshot rechecked before analysis and publication",
        "git_commit_reference": revision.stdout.strip() if revision.returncode == 0 else None,
        "runtime": {"python": platform.python_version(), "dnspython": dns.__version__},
        "note": "source hashes identify actual analysis bytes, independently of archived experimental code",
    }
    destination.mkdir(parents=True, exist_ok=False)
    (destination / "analysis.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    manifest["analysis_sha256"] = sha256(destination / "analysis.json")
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return destination
