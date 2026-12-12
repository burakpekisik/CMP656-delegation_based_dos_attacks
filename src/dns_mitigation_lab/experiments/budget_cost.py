"""Exploratory native budget cost arm; separate registration and archives (ADR 0046)."""

from __future__ import annotations

import fcntl
import hashlib
import json
import random
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.config import load_config, load_resolver_config, load_upstream_config, target_policy
from dns_mitigation_lab.experiments.affinity import assign_cores, docker_topology, observe_affinity
from dns_mitigation_lab.experiments.campaign import lab_lock_path
from dns_mitigation_lab.experiments.preflight import cache_preflight
from dns_mitigation_lab.experiments.quiescence import observe_quiescence, verify_quiet_capture
from dns_mitigation_lab.experiments.streams import run_streams
from dns_mitigation_lab.lab.delegation import wait_authority, wait_benign
from dns_mitigation_lab.lab.kernel import snapshot_sink
from dns_mitigation_lab.lab.loopback import tool_versions
from dns_mitigation_lab.lab.smoke import (
    LabError,
    _check_network_available,
    _checked,
    _environment,
    _render,
    _run,
)
from dns_mitigation_lab.measurements.aggregation import paired_metrics, percentile
from dns_mitigation_lab.measurements.amplification import analyze_amplification
from dns_mitigation_lab.measurements.calibration import REQUIRED_ROLES, assess_calibration
from dns_mitigation_lab.measurements.captures import Captures
from dns_mitigation_lab.measurements.client import analyze_client
from dns_mitigation_lab.measurements.delivery import analyze_delivery
from dns_mitigation_lab.measurements.resources import Engine, ResourceSampler
from dns_mitigation_lab.resolvers.activity import snapshot_activity
from dns_mitigation_lab.resolvers.factory import create_adapter
from dns_mitigation_lab.workloads.dnssim import adapt_inputs, verified_inputs

CONDITIONS = [
    {"resolver": resolver, "knob": knob, "profile": profile, "value": value}
    for resolver, knob, values in (
        ("powerdns", "outgoing.max_qperq", (5, None, 200)),
        ("unbound", "max-global-quota", (16, None, 800)),
    )
    for profile, value in zip(("tightened", "default", "relaxed"), values, strict=True)
]
PARAMETERS = {"attack_qps": 1000, "benign_qps": 5, "duration_seconds": 10}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path: Path, value, *, exclusive=False) -> None:
    with path.open("x" if exclusive else "w") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def inventory(root: Path) -> dict:
    paths = [
        *root.glob("src/**/*.py"),
        *root.glob("configs/**/*.toml"),
        root / "lab/compose.yaml",
        root / "scripts/budget_cost.py",
        root / "pyproject.toml",
        root / "uv.lock",
        root / "docs/decisions/0046-native-budget-mitigation-cost.md",
    ]
    return {str(p.relative_to(root)): digest(p) for p in sorted(paths)}


def host_identity() -> dict:
    engine = Engine()
    info = engine.get("/info")
    return {
        "version": engine.get("/version")["Version"],
        **{k: info[k] for k in ("KernelVersion", "NCPU", "MemTotal", "CgroupVersion", "CgroupDriver")},
    }


def kernel_condition(snapshot: dict) -> dict:
    observed = snapshot["observation"]
    if snapshot["status"] != "completed" or observed["status"] != "passed":
        raise LabError("Native sink kernel snapshot is not verified")
    return {"kernel": observed["kernel"], "values": observed["values"]}


def workload(inputs: dict, phase: dict, addresses: dict) -> tuple[dict, dict]:
    files, original = adapt_inputs(
        inputs, phase, addresses["root"], addresses["authority"], sink_ip=addresses["sink"]
    )
    token = phase["benign_namespace"]
    parent = files["authority.zone"].rstrip() + "\n"
    policy, zones, queries = {}, {}, []
    for index in range(50):
        links = (0, 4, 8)[index % 3]
        qname = f"b{index}.s0q{index}.{token}.home.lan."
        policy[qname] = links
        queries.append(qname + " A")
        for step in range(links + 1):
            zone = f"s{step}q{index}.{token}.home.lan."
            ns = f"ns{step}q{index}.{token}.home.lan."
            role = "root" if step % 2 == 0 else "authority"
            parent += f"{zone} 60 IN NS {ns}\n{ns} 60 IN A {addresses[role]}\n"
            record = (
                f"b{index} 60 IN CNAME b{index}.s{step + 1}q{index}.{token}.home.lan."
                if step < links
                else f"b{index} 60 IN A 127.0.0.212"
            )
            filename = f"chain-{index}-{step}.zone"
            files[filename] = (
                f"$ORIGIN {zone}\n@ 60 IN SOA {ns} hostmaster.home.lan. 1 60 60 60 60\n"
                f"@ 60 IN NS {ns}\n{record}\n"
            )
            zones[filename] = {"zone": zone, "role": role}
    files["authority.zone"] = parent
    files["benign.txt"] = "\n".join(queries) + "\n"
    return files, {"original": original, "cname_policy": policy, "child_zones": zones}


def phase_metrics(directory: Path, phase: dict, addresses: dict, manifest: dict) -> dict:
    summary = json.loads((directory / "summary.json").read_text())
    links = manifest["cname_policy"]
    client = analyze_client(directory, addresses["resolver"], addresses["client"], expected_cname_links=links)
    classes = {}
    for depth in (0, 4, 8):
        names = {name for name, length in links.items() if length == depth}
        samples = [s["client_latency_seconds"] for s in client["samples"] if s["qname"] in names]
        classes[str(depth)] = {
            "sent": len(names),
            "valid": len(samples),
            "success": len(samples) / len(names),
            "failed": len(names) - len(samples),
            "p50_seconds": percentile(samples, 0.5),
            "p95_seconds": percentile(samples, 0.95) if len(samples) >= 20 else None,
        }
    delivery = analyze_delivery(directory, phase, addresses, calibration=True)
    capacity = assess_calibration(directory, delivery, REQUIRED_ROLES)
    expansion = analyze_amplification(
        directory,
        {"run_id": phase["run_id"], "phase": phase["phase"], "target_policy": summary["target_policy"]},
        addresses,
    )
    if capacity["status"] != "passed" or expansion["coverage"]["issues"]:
        raise LabError(
            "Admission failed: " + str(capacity["violations"]) + str(expansion["coverage"]["issues"])
        )
    return {
        "phase": phase["phase"],
        "client": client,
        "client_classes": classes,
        "delivery": delivery,
        "calibration": capacity,
        "amplification": expansion,
        "resources": summary["observations"]["resources"],
        "native": summary["native"],
        "sink_kernel": summary["sink_kernel"],
    }


def run_phase(project, directory: Path, unit: dict, phase: dict, placement: dict, bound: dict) -> dict:
    directory.mkdir()
    config, evidence, bundle, events = (directory / n for n in ("config", "evidence", "workload", "events"))
    for folder in (config, evidence, bundle, events):
        folder.mkdir()
    native = load_resolver_config(project, unit["resolver"])
    adapter = create_adapter(
        replace(
            native,
            profiles={
                **native.profiles,
                "budget-cost": ({} if unit["value"] is None else {unit["knob"]: unit["value"]}),
            },
        ),
        "budget-cost",
    )
    pins = load_upstream_config(project)
    _check_network_available(project)
    addresses = _render(project, project.root / "external/dnssim", config, legacy=False)
    addresses.update(sink=str(project.lab.subnet[6]), **{"attack-client": str(project.lab.subnet[7])})
    files, manifest = workload(verified_inputs(project), phase, addresses)
    for name, text in files.items():
        (bundle / name).write_text(text)
        if name.endswith(".zone"):
            (config / name).write_text(text)
    for name, spec in manifest["child_zones"].items():
        with (config / (spec["role"] + ".conf")).open("a") as stream:
            stream.write(f'zone:\n  name: "{spec["zone"]}"\n  zonefile: "/lab/{name}"\n')
    manifest["files_sha256"] = {p.name: digest(p) for p in bundle.iterdir()}
    save(bundle / "manifest.json", manifest)
    adapter.render(config, addresses["root"])
    env = _environment(project, pins, config, evidence, addresses, adapter)
    name = "cmp656-budget-cost-" + phase["run_id"][1:11] + "-" + phase["run_id"][-1]
    services = {role: {"cpuset": str(row["cpu"])} for role, row in placement.items()}
    services["resolver"]["entrypoint"] = adapter.startup_command
    services["capture"]["entrypoint"] = ["sleep", "infinity"]
    for role in ("client", "attack-client"):
        services[role]["volumes"] = [f"{bundle}:/workload:ro", f"{events}:/events", f"{evidence}:/evidence"]
    for role in ("attack-client", "sink", "sink-capture"):
        services[role].update(
            image=pins["image"], pull_policy="never", init=True, entrypoint=["sleep", "infinity"]
        )
    for role in ("attack-client", "sink"):
        services[role].update(dns=["127.0.0.1"], networks={"lab": {"ipv4_address": addresses[role]}})
    services["sink-capture"].update(
        network_mode="service:sink", depends_on=["sink"], volumes=[f"{evidence}:/evidence"]
    )
    override = directory / "compose.json"
    save(override, {"services": services})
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
    summary = {
        "status": "running",
        "phase": phase["phase"],
        "parameters": phase,
        "target_policy": target_policy(project, "isolated-sink"),
        "compose_project": name,
    }
    context = {
        "phase": phase,
        "summary": summary,
        "directory": directory,
        "compose": compose,
        "env": env,
        "addresses": addresses,
        "placement": placement,
        "adapter": adapter,
    }
    captures = resources = None
    resources_closed = False

    def call(role, args, timeout=30):
        return _checked(compose + ["exec", "-T", role, *args], env=env, timeout=timeout)

    def execute(args):
        return call("resolver", args)

    try:
        if inventory(project.root) != bound["source"] or host_identity() != bound["host"]:
            raise LabError("Frozen source/host identity changed")
        (directory / "compose.resolved.json").write_text(
            _checked(compose + ["config", "--format", "json"], env=env)
        )
        _checked(compose + ["up", "-d"], env=env, timeout=90)
        network = json.loads(_checked(["docker", "network", "inspect", name + "_lab"]))[0]
        save(directory / "network.json", network)
        if not network["Internal"]:
            raise LabError("Non-internal lab network")
        validate = [
            (".", "root.zone"),
            ("home.lan", "authority.zone"),
            *[(s["zone"], f) for f, s in manifest["child_zones"].items()],
        ]
        text = call(
            "client",
            [
                "python3",
                "-c",
                "import json,subprocess,sys; "
                "[subprocess.check_call(['nsd-checkzone',z,'/lab/'+f]) for z,f in json.loads(sys.argv[1])]",
                json.dumps(validate),
            ],
            timeout=90,
        )
        (directory / "zone-validation.txt").write_text(text)
        control = next(iter(manifest["cname_policy"]))
        wait_authority(
            lambda: _run(
                compose
                + [
                    "exec",
                    "-T",
                    "client",
                    "dig",
                    "@" + addresses["root"],
                    control,
                    "A",
                    "+norecurse",
                    "+time=1",
                    "+tries=1",
                ],
                env=env,
            ),
            directory / "authority-ready.txt",
            control,
            "127.0.0.212",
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
                    control,
                    "A",
                    "+time=1",
                    "+tries=1",
                ],
                env=env,
            ),
            directory / "readiness.txt",
            control,
            "127.0.0.212",
        )
        summary["native"] = adapter.snapshot(execute, directory)
        summary["native"].update(family=native.family, cpu=placement["resolver"]["cpu"], cpu_pinning=True)
        save(directory / "resolver-settings.json", summary["native"])
        identifiers = _checked(compose + ["ps", "-q"], env=env).split()
        containers = json.loads(_checked(["docker", "inspect", *identifiers]))
        save(directory / "containers.json", containers)
        by_role = {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in containers}
        if set(by_role) != REQUIRED_ROLES:
            raise LabError("Wrong native role set")
        context["containers"] = by_role
        affinity = directory / "affinity"
        affinity.mkdir()
        for role in placement:
            observe_affinity(
                pins["image"], by_role[role], placement[role]["cpu"], affinity / (role + ".json")
            )
        (directory / "tools-version.txt").write_text(tool_versions(by_role["client"]["Id"]))
        save(
            directory / "images.json",
            json.loads(_checked(["docker", "image", "inspect", pins["image"], native.image])),
        )
        summary["sink_kernel"] = snapshot_sink(
            by_role["sink"], placement["sink"]["cpu"], directory / "sink-kernel"
        )
        summary["cache"] = cache_preflight(
            adapter, execute, lambda args: call("client", args), addresses["resolver"], directory
        )
        summary["native_activity_before"] = snapshot_activity(adapter, execute, directory / "activity-before")
        resources = ResourceSampler(by_role, evidence / "resources.jsonl")
        resources.prepare()
        captures = Captures(context)
        captures.start()
        resources.start()
        summary["execution"] = run_streams({**context, "calibration": True})
        time.sleep(2)
        summary["observations"] = {
            "resources": resources.stop(),
            "resource_window_closed_wall_ns": time.time_ns(),
            "resource_window_closed_monotonic_ns": time.monotonic_ns(),
        }
        resources_closed = True
        summary["observations"]["quiescence"] = observe_quiescence(context)
        summary["observations"]["captures"] = captures.stop()
        captures = None
        quiet = verify_quiet_capture(
            directory, summary["observations"]["quiescence"], summary["observations"]["captures"]
        )
        summary["observations"]["quiescence_validation"] = quiet
        if quiet["status"] != "passed":
            raise LabError("Independent quiescence capture check failed")
        save(directory / "summary.json", summary)
        result = phase_metrics(directory, phase, addresses, manifest)
        summary["status"] = "valid"
        save(directory / "metrics.json", result)
        return result
    except BaseException as exc:
        summary.update(status="failed", error=str(exc) or type(exc).__name__)
        raise
    finally:
        for collector in (resources if not resources_closed else None, captures):
            if collector:
                try:
                    collector.stop()
                except Exception as exc:
                    summary.update(status="failed", collector_error=str(exc))
        logs = _run(compose + ["logs", "--no-color"], env=env)
        (directory / "containers.log").write_text(logs.stdout + logs.stderr)
        down = _run(
            compose + ["down", "--volumes", "--remove-orphans", "--timeout", "5"], env=env, timeout=60
        )
        (directory / "cleanup.log").write_text(down.stdout + down.stderr)
        if down.returncode:
            summary.update(status="failed", cleanup_error=down.stderr)
        save(directory / "summary.json", summary)
        if down.returncode or logs.returncode or "collector_error" in summary:
            raise LabError("Native phase collector/log/cleanup failed")


def run_pair(project, output: Path, unit: dict, bound: dict, placement: dict) -> dict:
    token = "p" + uuid4().hex
    directory = output / (datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + token[1:11])
    directory.mkdir()
    summary = {
        "kind": "budget-mitigation-cost-pair",
        "raw_run_id": directory.name,
        "status": "running",
        "unit": unit,
        "bound": bound,
    }
    save(directory / "summary.json", summary)
    try:
        phases = []
        for name, suffix in (("idle-baseline", "b"), ("loaded", "l")):
            run_id = token + f"-u{unit['sequence']:06d}-" + suffix
            phase = {
                "run_id": run_id,
                "phase": name,
                "benign_namespace": "b-" + run_id,
                "attack_namespace": "a-" + run_id if suffix == "l" else None,
                **PARAMETERS,
                "attack_qps": PARAMETERS["attack_qps"] if suffix == "l" else 0,
            }
            phases.append(run_phase(project, directory / name, unit, phase, placement, bound))
        first_kernel = kernel_condition(phases[0]["sink_kernel"])
        if first_kernel != kernel_condition(phases[1]["sink_kernel"]):
            raise LabError("Paired ICMP settings differ")
        if bound.get("sink_kernel") is not None and first_kernel != bound["sink_kernel"]:
            raise LabError("Registered campaign ICMP condition changed")
        summary.update(status="valid", phases=phases)
        metrics = paired_metrics(
            summary,
            {**unit, "mode": "unsigned", "pair_id": token, "scenario": "native-budget-mitigation-cost"},
        )
        metrics["client_classes"] = {p["phase"]: p["client_classes"] for p in phases}
        save(directory / "paired.json", metrics)
    except BaseException as exc:
        summary.update(status="failed", error=str(exc) or type(exc).__name__)
        raise
    finally:
        save(directory / "summary.json", summary)
        save(
            directory / "manifest.json",
            {
                "files_sha256": {
                    str(p.relative_to(directory)): digest(p)
                    for p in sorted(directory.rglob("*"))
                    if p.is_file()
                }
            },
        )
    return {"raw": str(directory), "manifest_sha256": digest(directory / "manifest.json"), "paired": metrics}


def read_events(directory: Path) -> list[dict]:
    previous = None
    items = []
    for index, path in enumerate(sorted(directory.glob("event-*.json"))):
        item = json.loads(path.read_text())
        if path.name != f"event-{index:04d}.json" or item["previous_sha256"] != previous:
            raise LabError("Outcome journal hash chain is invalid")
        previous = digest(path)
        items.append(item)
    return items


def event(directory: Path, data: dict) -> None:
    read_events(directory)
    events = sorted(directory.glob("event-*.json"))
    save(
        directory / f"event-{len(events):04d}.json",
        {
            "previous_sha256": digest(events[-1]) if events else None,
            "recorded_at": datetime.now(UTC).isoformat(),
            **data,
        },
        exclusive=True,
    )


def start_registration(root: Path, output: Path) -> None:
    project = load_config(root)
    if _checked(["docker", "ps", "-q"]).strip():
        raise LabError("Only an idle Docker engine may start this arm")
    output.mkdir(parents=True, exist_ok=False)
    (output / "raw").mkdir()
    pins = load_upstream_config(project)
    placement = assign_cores(docker_topology(pins["image"]), sorted(REQUIRED_ROLES))
    bound = {"source": inventory(root), "host": host_identity(), "placement": placement, "pins": pins}
    save(
        output / "candidate.json",
        {
            "bound": bound,
            "conditions": CONDITIONS,
            "parameters": PARAMETERS,
            "decision": "ADR0046",
            "repetitions": 5,
        },
        exclusive=True,
    )
    pilots = []
    for sequence, condition in enumerate(CONDITIONS):
        for attempt in range(1, 4):
            try:
                result = run_pair(
                    project,
                    output / "raw",
                    {**condition, "sequence": sequence, "repetition": 0},
                    bound,
                    placement,
                )
                event(
                    output,
                    {
                        "kind": "pilot",
                        "condition": condition,
                        "attempt": attempt,
                        "status": "valid",
                        "raw": result["raw"],
                        "manifest_sha256": result["manifest_sha256"],
                    },
                )
                pilots.append({"condition": condition, **{k: result[k] for k in ("raw", "manifest_sha256")}})
                print(json.dumps({"admitted_pilots": len(pilots), "condition": condition}), flush=True)
                break
            except (ValueError, OSError, LabError) as exc:
                event(
                    output,
                    {
                        "kind": "pilot",
                        "condition": condition,
                        "attempt": attempt,
                        "status": "failed",
                        "error": str(exc),
                    },
                )
                if _checked(["docker", "ps", "-q"]).strip():
                    raise LabError("Unverified cleanup; stop") from exc
        else:
            raise LabError("Pilot attempt budget exhausted; do not register a partial matrix")
    schedule = [
        {**condition, "repetition": repetition} for condition in CONDITIONS for repetition in range(1, 6)
    ]
    kernels = [
        kernel_condition(
            json.loads((Path(p["raw"]) / "summary.json").read_text())["phases"][0]["sink_kernel"]
        )
        for p in pilots
    ]
    if any(k != kernels[0] for k in kernels):
        raise LabError("Pilot native ICMP conditions differ")
    bound["sink_kernel"] = kernels[0]
    random.Random(656).shuffle(schedule)
    schedule = [{**unit, "sequence": sequence} for sequence, unit in enumerate(schedule)]
    save(
        output / "registration.json",
        {
            "kind": "exploratory-native-budget-cost-registration",
            "bound": bound,
            "capacity_pilots": pilots,
            "schedule": schedule,
            "parameters": PARAMETERS,
            "maximum_attempts": 3,
        },
        exclusive=True,
    )
    save(
        output / "registration-manifest.json",
        {"registration_sha256": digest(output / "registration.json")},
        exclusive=True,
    )


def dispatch(root: Path, output: Path, *, maximum_pairs: int | None = None) -> None:
    project = load_config(root)
    if _checked(["docker", "ps", "-q"]).strip():
        raise LabError("Only an idle Docker engine may dispatch")
    if (
        digest(output / "registration.json")
        != json.loads((output / "registration-manifest.json").read_text())["registration_sha256"]
    ):
        raise LabError("Registration hash mismatch")
    registration = json.loads((output / "registration.json").read_text())
    completed = set()
    entries = read_events(output)
    for item in entries:
        if item["kind"] == "study" and item["status"] == "valid":
            if digest(Path(item["raw"]) / "manifest.json") != item["manifest_sha256"]:
                raise LabError("Credited raw manifest changed")
            completed.add(item["sequence"])
    started = {(e["sequence"], e["attempt"]) for e in entries if e["kind"] == "study-start"}
    finished = {(e["sequence"], e["attempt"]) for e in entries if e["kind"] == "study"}
    if started != finished:
        raise LabError("Interrupted attempt needs scoped recovery before dispatch")
    count = 0
    for unit in registration["schedule"]:
        if unit["sequence"] in completed:
            continue
        previous = read_events(output)
        attempts = sum(e["kind"] == "study-start" and e["sequence"] == unit["sequence"] for e in previous)
        for attempt in range(attempts + 1, 4):
            event(output, {"kind": "study-start", "sequence": unit["sequence"], "attempt": attempt})
            try:
                result = run_pair(
                    project, output / "raw", unit, registration["bound"], registration["bound"]["placement"]
                )
                event(
                    output,
                    {
                        "kind": "study",
                        "sequence": unit["sequence"],
                        "attempt": attempt,
                        "status": "valid",
                        "raw": result["raw"],
                        "manifest_sha256": result["manifest_sha256"],
                    },
                )
                print(
                    json.dumps({"completed_pairs": len(completed) + count + 1, "condition": unit}), flush=True
                )
                break
            except (ValueError, OSError, LabError) as exc:
                event(
                    output,
                    {
                        "kind": "study",
                        "sequence": unit["sequence"],
                        "attempt": attempt,
                        "status": "failed",
                        "error": str(exc),
                    },
                )
                if _checked(["docker", "ps", "-q"]).strip():
                    raise LabError("Unverified cleanup; stop") from exc
        else:
            raise LabError("Three-attempt budget exhausted")
        count += 1
        if maximum_pairs is not None and count >= maximum_pairs:
            break


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "run"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--max-pairs", type=int)
    args = parser.parse_args()
    root = Path.cwd()
    lock = lab_lock_path(root)
    lock.parent.mkdir(exist_ok=True)
    with lock.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == "prepare":
            (args.directory / "raw").parent.parent.mkdir(parents=True, exist_ok=True)
            start_registration(root, args.directory.resolve())
        else:
            dispatch(root, args.directory.resolve(), maximum_pairs=args.max_pairs)
