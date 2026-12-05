"""A bounded benign-only recursive lookup across separate dnssim containers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from datetime import UTC, datetime
from ipaddress import ip_network
from pathlib import Path
from uuid import uuid4

from dns_mitigation_lab.common.dns import valid_answer
from dns_mitigation_lab.config import ConfigError, ProjectConfig, load_resolver_config, load_upstream_config
from dns_mitigation_lab.resolvers.factory import create_adapter


class LabError(RuntimeError):
    """Lab preparation, execution or cleanup failed."""


def _run(args: list[str], *, timeout: int = 60, env=None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LabError(f"{args[0]}: {exc}") from exc


def _checked(args: list[str], *, timeout: int = 60, env=None) -> str:
    result = _run(args, timeout=timeout, env=env)
    if result.returncode:
        raise LabError(f"{' '.join(args[:5])}: {(result.stderr or result.stdout)[-1200:]}")
    return result.stdout


def _source(project: ProjectConfig, pins: dict[str, str]) -> Path:
    source = project.root / "external/dnssim"
    if not (source / ".git").exists():
        raise LabError("Pinned dnssim checkout is missing; run dns-lab lab prepare first")
    head = _checked(["git", "-C", str(source), "rev-parse", "HEAD"]).strip()
    dirty = _checked(["git", "-C", str(source), "status", "--porcelain"])
    if head != pins["revision"] or dirty:
        raise LabError(
            "The dnssim checkout differs from its pin; preserve it and resolve this before running"
        )
    return source


def prepare(project: ProjectConfig, resolver_id: str | None = None) -> dict:
    """Fetch pinned upstream artifacts before entering the internal experiment network."""
    pins = load_upstream_config(project)
    resolver = load_resolver_config(project, resolver_id) if resolver_id else None
    source = project.root / "external/dnssim"
    if not source.exists():
        source.parent.mkdir(parents=True, exist_ok=True)
        _checked(
            ["git", "clone", "--no-checkout", "--no-recurse-submodules", pins["repository"], str(source)],
            timeout=180,
        )
        _checked(["git", "-C", str(source), "checkout", "--detach", pins["revision"]])
    _source(project, pins)
    if _run(["docker", "image", "inspect", pins["image"]]).returncode:
        _checked(["docker", "pull", pins["image"]], timeout=600)
    if resolver:
        if _run(["docker", "image", "inspect", resolver.image]).returncode:
            _checked(["docker", "pull", "--platform", resolver.platform, resolver.image], timeout=600)
        return {"dnssim": pins, "resolver": {"id": resolver.id, "image": resolver.image}}
    return pins


def remap_zone(text: str, root_ip: str, auth_ip: str) -> str:
    """Remap exact upstream server addresses without corrupting .200 or .207 answers."""
    addresses = {"127.0.0.2": root_ip, "127.0.0.200": auth_ip}
    return re.sub(r"(?<![\d.])127\.0\.0\.(?:200|2)(?![\d.])", lambda match: addresses[match.group()], text)


def _render(project: ProjectConfig, source: Path, config_dir: Path, *, legacy: bool = True) -> dict[str, str]:
    subnet = project.lab.subnet
    addresses = {
        role: str(subnet[offset])
        for role, offset in (("root", 2), ("authority", 3), ("resolver", 4), ("client", 5))
    }
    for role, zone, path in (
        ("root", ".", source / "nsd_root/net.forward"),
        ("authority", "home.lan", source / "nsd_attack/home.lan.forward"),
    ):
        (config_dir / f"{role}.zone").write_text(
            remap_zone(path.read_text(), addresses["root"], addresses["authority"])
        )
        (config_dir / f"{role}.conf").write_text(
            f"server:\n  ip-address: {addresses[role]}\n  do-ip6: no\n  username: root\n"
            f'  chroot: ""\n  zonesdir: "/lab"\n  database: "/tmp/{role}.db"\n'
            f'  pidfile: "/tmp/{role}.pid"\n  logfile: ""\n  server-count: 1\n'
            f'zone:\n  name: "{zone}"\n  zonefile: "/lab/{role}.zone"\n'
            "remote-control:\n  control-enable: no\n"
        )
    (config_dir / "root.hints").write_text(
        f". 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A {addresses['root']}\n"
    )
    if legacy:
        (config_dir / "named.conf").write_text(
            'options {\n  directory "/tmp";\n  listen-on { any; };\n  listen-on-v6 { none; };\n'
            "  recursion yes;\n  allow-query { any; };\n  allow-recursion { any; };\n"
            "  dnssec-validation no;\n  empty-zones-enable no;\n"
            '  session-keyfile "/tmp/session.key";\n};\ncontrols {};\n'
            'zone "." { type hint; file "/lab/root.hints"; };\n'
        )
    return addresses


def smoke(project: ProjectConfig, resolver_id: str | None = None, profile: str = "default") -> Path:
    """Preserve run evidence and remove only this run's containers/network on every exit."""
    pins = load_upstream_config(project)
    adapter = create_adapter(load_resolver_config(project, resolver_id), profile) if resolver_id else None
    if not adapter and profile != "default":
        raise ConfigError("A non-default profile requires --resolver")
    source = _source(project, pins)
    _checked(["docker", "image", "inspect", pins["image"]])
    if adapter:
        _checked(["docker", "image", "inspect", adapter.config.image])
    network_ids = _checked(["docker", "network", "ls", "-q"]).split()
    networks = json.loads(_checked(["docker", "network", "inspect", *network_ids])) if network_ids else []
    for network in networks:
        for item in network.get("IPAM", {}).get("Config") or []:
            existing = ip_network(item["Subnet"])
            if existing.version == 4 and existing.overlaps(project.lab.subnet):
                raise LabError(f"Lab subnet overlaps Docker network {network['Name']}")

    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    run_dir = project.paths_for("smoke").raw / run_id
    config_dir = run_dir / "config"
    config_dir.mkdir(parents=True)
    evidence = run_dir / "evidence"
    evidence.mkdir()
    addresses = _render(project, source, config_dir, legacy=adapter is None)
    if adapter:
        adapter.render(config_dir, addresses["root"])
    name = "cmp656-smoke-" + uuid4().hex[:10]
    env = os.environ | {
        "CMP656_IMAGE": pins["image"],
        "CMP656_RESOLVER_IMAGE": adapter.config.image if adapter else pins["image"],
        "CMP656_RESOLVER_PLATFORM": adapter.config.platform if adapter else "linux/amd64",
        "CMP656_CONTROL_GID": str(
            (config_dir / "control.key").stat().st_gid
            if (config_dir / "control.key").exists()
            else os.getgid()
        ),
        "CMP656_CONFIG": str(config_dir),
        "CMP656_EVIDENCE": str(evidence),
        "CMP656_SUBNET": str(project.lab.subnet),
        "CMP656_ROOT_IP": addresses["root"],
        "CMP656_AUTH_IP": addresses["authority"],
        "CMP656_RESOLVER_IP": addresses["resolver"],
        "CMP656_CLIENT_IP": addresses["client"],
    }
    compose = ["docker", "compose", "-f", str(project.root / "lab/compose.yaml"), "-p", name]
    if adapter:
        override = run_dir / "compose.resolver.json"
        override.write_text(
            json.dumps({"services": {"resolver": {"entrypoint": adapter.startup_command}}}, indent=2)
        )
        compose.extend(["-f", str(override)])
    summary = {
        "schema_version": 1,
        "run_id": run_id,
        "kind": "benign-only-compatibility",
        "status": "running",
        "started_at": datetime.now(UTC).isoformat(),
        "upstream": pins,
        "requested_resolver": {
            "id": adapter.config.id if adapter else "dnssim-bundled-bind",
            "image": adapter.config.image if adapter else pins["image"],
            "profile": profile,
        },
        "addresses": addresses,
        "compose_project": name,
        "input_sha256": {
            str(path.relative_to(project.root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in [
                *sorted((project.root / "src").rglob("*.py")),
                *sorted((project.root / "configs").rglob("*.toml")),
                project.root / "lab/compose.yaml",
            ]
        },
        "source_zone_sha256": {
            str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (source / "nsd_root/net.forward", source / "nsd_attack/home.lan.forward")
        },
    }
    manifest = run_dir / "summary.json"
    manifest.write_text(json.dumps(summary, indent=2) + "\n")
    error = None
    try:
        if adapter:
            image = json.loads(
                _checked(["docker", "image", "inspect", adapter.config.image, "--format", "{{json .}}"])
            )
            metadata = {key: image[key] for key in ("Id", "RepoDigests", "Architecture", "Os")}
            metadata["labels"] = image.get("Config", {}).get("Labels") or {}
            (run_dir / "resolver-image.json").write_text(json.dumps(metadata, indent=2) + "\n")
        resolved = _checked(compose + ["config", "--format", "json"], env=env)
        (run_dir / "compose.resolved.json").write_text(resolved)
        _checked(compose + ["up", "-d"], env=env, timeout=90)
        actual_network = json.loads(_checked(["docker", "network", "inspect", name + "_lab"]))[0]
        (run_dir / "network.json").write_text(json.dumps(actual_network, indent=2))
        if actual_network["Internal"] is not True:
            raise LabError("The smoke network is not internal")
        if adapter:

            def execute(command: list[str] | tuple[str, ...]) -> str:
                return _checked(compose + ["exec", "-T", "resolver", *command], env=env, timeout=10)

            for _ in range(20):
                try:
                    status = execute(adapter.control_command("status"))
                    if adapter.ready(status):
                        break
                except LabError:
                    pass
                time.sleep(0.2)
            else:
                raise LabError("Resolver control channel did not become ready")
            (run_dir / "resolver-status.txt").write_text(status)
            summary["resolver"] = adapter.snapshot(execute, run_dir)
            (run_dir / "resolver-settings.json").write_text(json.dumps(summary["resolver"], indent=2) + "\n")
        # Ensure tcpdump is listening before the first recursive query.
        for _ in range(30):
            capture_log = _checked(compose + ["logs", "--no-color", "capture"], env=env)
            if "listening on eth0" in capture_log:
                break
            time.sleep(0.2)
        else:
            raise LabError("Packet capture did not become ready")
        output = ""
        for _ in range(20):
            result = _run(
                compose
                + [
                    "exec",
                    "-T",
                    "client",
                    "dig",
                    "@" + addresses["resolver"],
                    "firewall.home.lan",
                    "A",
                    "+time=1",
                    "+tries=1",
                ],
                env=env,
            )
            output = result.stdout + result.stderr
            with (run_dir / "lookup-attempts.txt").open("a") as stream:
                stream.write(output + "\n")
            if result.returncode == 0 and valid_answer(output):
                break
            time.sleep(0.2)
        else:
            raise LabError("Recursive lookup did not return the expected benign answer")
        (run_dir / "dig.txt").write_text(output)
        if adapter:

            def client(command):
                return _checked(compose + ["exec", "-T", "client", *command], env=env, timeout=10)

            warm = adapter.probe_cache(execute, client, addresses["resolver"])
            (run_dir / "cache-before.txt").write_text(warm)
            if not adapter.cache_hit(warm):
                raise LabError("Benign answer was not present in cache before flushing")
            flush = adapter.reset_cache(execute)
            (run_dir / "cache-flush.txt").write_text(flush)
            cold = adapter.probe_cache(execute, client, addresses["resolver"])
            (run_dir / "cache-after.txt").write_text(cold)
            if not adapter.cache_miss(cold):
                raise LabError("Native cache evidence did not confirm a miss after flushing")
            refill = client(
                [
                    "dig",
                    "@" + addresses["resolver"],
                    "firewall.home.lan",
                    "A",
                    "+recurse",
                    "+time=1",
                    "+tries=1",
                ]
            )
            (run_dir / "cache-refill.txt").write_text(refill)
            if not valid_answer(refill):
                raise LabError("Resolver did not recover the benign answer after flushing")
            summary["cache_reset"] = adapter.cache_proof
        for tool, service, args in (
            (
                "unbound" if adapter and adapter.config.family == "unbound" else "named",
                "resolver",
                list(adapter.version_command) if adapter else ["named", "-V"],
            ),
            ("nsd", "authority", ["nsd", "-v"]),
            ("dnsperf", "client", ["dnsperf", "-h"]),
            ("tcpdump", "client", ["tcpdump", "--version"]),
        ):
            result = _run(compose + ["exec", "-T", service, *args], env=env)
            (run_dir / f"{tool}-version.txt").write_text(result.stdout + result.stderr)
        _checked(compose + ["stop", "-t", "5", "capture"], env=env)
        packets = _checked(
            compose + ["exec", "-T", "client", "tcpdump", "-nn", "-r", "/evidence/dns.pcap"], env=env
        )
        (run_dir / "packets.txt").write_text(packets)
        for role in ("root", "authority"):
            if not re.search(
                re.escape(addresses["resolver"]) + r"\.\d+ > " + re.escape(addresses[role]) + r"\.53:",
                packets,
            ):
                raise LabError(f"Capture does not show resolver queries to the {role}")
        summary["status"] = "completed"
    except (LabError, OSError, ValueError, KeyboardInterrupt) as exc:
        summary["status"] = "failed"
        summary["error"] = str(exc) or "Interrupted"
        error = exc
    finally:
        try:
            logs = _run(compose + ["logs", "--no-color"], env=env)
            (run_dir / "containers.log").write_text(logs.stdout + logs.stderr)
        except (LabError, OSError) as exc:
            summary["status"] = "failed"
            summary["logs_error"] = str(exc)
            if error is None:
                error = exc
        try:
            cleanup = _run(compose + ["down", "--volumes", "--remove-orphans", "--timeout", "5"], env=env)
            (run_dir / "cleanup.log").write_text(cleanup.stdout + cleanup.stderr)
            if cleanup.returncode:
                raise LabError("Compose cleanup failed")
            summary["cleanup"] = "completed"
        except (LabError, OSError) as exc:
            summary["cleanup"] = "failed"
            summary["status"] = "failed"
            summary["cleanup_error"] = str(exc)
            if error is None:
                error = exc
        summary["finished_at"] = datetime.now(UTC).isoformat()
        manifest.write_text(json.dumps(summary, indent=2) + "\n")
    if error:
        raise LabError(f"{error}; evidence preserved at {run_dir}") from error
    return run_dir
