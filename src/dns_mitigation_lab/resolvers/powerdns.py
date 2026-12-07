"""PowerDNS Recursor YAML configuration, native limits and cache reset evidence."""

from __future__ import annotations

import json
import re
from pathlib import Path

from dns_mitigation_lab.common.dnssec import write_anchor
from dns_mitigation_lab.config import ConfigError, ResolverConfig
from dns_mitigation_lab.resolvers.base import Execute
from dns_mitigation_lab.resolvers.cache import checked_cache

NATIVE_LIMITS = (
    "outgoing.max_qperq",
    "outgoing.max_bytesperq",
    "recursor.max_recursion_depth",
    "recursor.max_total_msec",
)


def integer_parameter(name: str, output: str) -> int:
    leaf = name.rsplit(".", 1)[-1]
    values = re.findall(rf"(?m)^\s*(?:{re.escape(name)}|{re.escape(leaf)})\s*[:=]\s*(\d+)\s*$", output)
    if len(values) != 1:
        raise ValueError(f"Cannot establish an unambiguous numeric PowerDNS parameter: {name}")
    return int(values[0])


def cached_benign_answer(output: str) -> bool:
    footer = re.search(
        r"(?m)^; main record cache size: \d+/\d+ shards: (\d+) min/max shard size: \d+/\d+\n"
        r"dumped \d+ records\s*\Z",
        output,
    )
    shards = re.findall(r"(?m)^; record cache shard (\d+); size \d+ bytes \d+$", output)
    if (
        not output.startswith("; main record cache dump follows\n")
        or footer is None
        or not shards
        or [int(shard) for shard in shards] != list(range(int(footer[1])))
    ):
        raise ValueError("PowerDNS cache dump is incomplete or unsupported")
    # The native dump writes original TTL first, then remaining TTL; only the latter proves liveness.
    values = re.findall(
        r"(?m)^firewall\.home\.lan\.\s+\d+\s+(-?\d+)\s+IN\s+A\s+127\.0\.0\.207(?:\s|$)",
        output,
    )
    if "firewall.home.lan." in output and "127.0.0.207" in output and not values:
        raise ValueError("PowerDNS cached-answer format is unsupported")
    return any(int(ttl) > 0 for ttl in values)


def cache_probe(output: str) -> tuple[bool, int]:
    probe = json.loads(output)
    if not isinstance(probe, dict) or not isinstance(probe.get("records"), str):
        raise ValueError("PowerDNS cache probe is incomplete")
    count = probe.get("packet_cache_entries")
    if type(count) is not int or count < 0:
        raise ValueError("PowerDNS packet-cache count is missing or invalid")
    return cached_benign_answer(probe["records"]), count


class PowerDNSAdapter:
    startup_command = ("pdns_recursor", "--config-dir=/lab/powerdns")
    version_command = ("rec_control", "--config-dir=/lab/powerdns", "version")
    cache_proof = "verified-by-native-record-expiry-empty-packet-cache-and-recursive-refill"

    def __init__(self, config: ResolverConfig, profile: str = "default", cache: dict | None = None):
        if profile not in config.profiles:
            raise ConfigError(f"Unknown PowerDNS profile: {profile}")
        self.config = config
        self.profile = profile
        self.dnssec_anchor = None
        self.cache = checked_cache(config.id, cache)

    @staticmethod
    def control_command(action: str) -> list[str]:
        operations = {
            "status": ["ping"],
            "records": ["dump-cache", "-", "r"],
            "packet-cache": ["get", "packetcache-entries"],
            "flush": ["wipe-cache", ".$"],
        }
        if action not in operations:
            raise ValueError(f"Unsupported PowerDNS control action: {action}")
        return ["rec_control", "--config-dir=/lab/powerdns", *operations[action]]

    @staticmethod
    def ready(status: str) -> bool:
        replies = [line.strip() for line in status.splitlines() if line.strip()]
        return sorted(replies) == ["pong", "pong task", "pong tcpworker"]

    def render(self, config_dir: Path, root_ip: str, *, dnssec_anchor: str | None = None) -> None:
        self.dnssec_anchor = write_anchor(config_dir, dnssec_anchor)
        (config_dir / "root.hints").write_text(
            f". 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A {root_ip}\n"
        )
        native = {
            "incoming": {"listen": ["0.0.0.0:53"], "allow_from": ["0.0.0.0/0"]},
            "outgoing": {"dont_query": [], "source_address": ["0.0.0.0"]},
            "dnssec": {"validation": "off"},
            "recursor": {
                "hint_file": "/lab/root.hints",
                "socket_dir": "/tmp",
                "threads": 1,
                "tcp_threads": 1,
                "daemon": False,
                "security_poll_suffix": "",
            },
            "logging": {"disable_syslog": True, "loglevel": 4},
        }
        if self.dnssec_anchor:
            native["dnssec"] = {
                "validation": "validate",
                "trustanchors": [{"name": ".", "dsrecords": [self.dnssec_anchor]}],
            }
        for name, value in self.config.profiles[self.profile].items():
            section, key = name.split(".")
            native[section][key] = value
        for name, value in (self.cache or {}).items():
            section, key = name.split(".")
            native.setdefault(section, {})[key] = value
        directory = config_dir / "powerdns"
        directory.mkdir()
        (directory / "recursor.yml").write_text(json.dumps(native, indent=2) + "\n")

    def inspect(self, version: str, running: dict[str, int], defaults: dict[str, int]) -> dict:
        if version.strip() != self.config.version:
            raise ValueError(f"Running PowerDNS does not match pinned version {self.config.version}")
        if set(running) != set(NATIVE_LIMITS) or set(defaults) != set(NATIVE_LIMITS):
            raise ValueError("PowerDNS native limit evidence is incomplete")
        observed = {}
        for name in NATIVE_LIMITS:
            wanted = self.config.profiles[self.profile].get(name, defaults[name])
            if running[name] != wanted:
                raise ValueError(f"PowerDNS {name} does not match the selected profile")
            observed[name] = {
                "value": running[name],
                "binary_default": defaults[name],
                "source": "explicit" if name in self.config.profiles[self.profile] else "binary-default",
            }
        knob = "outgoing.max_qperq"
        if (
            not self.config.profiles["tightened"][knob]
            < defaults[knob]
            < self.config.profiles["relaxed"][knob]
        ):
            raise ValueError("PowerDNS profiles do not bracket the observed default")
        return {
            "id": self.config.id,
            "version": version.strip(),
            "image": self.config.image,
            "platform": self.config.platform,
            "profile": self.profile,
            "native_limits": observed,
            "workers": 1,
            "tcp_workers": 1,
            "process_user": "pdns",
            "cpu_pinning": False,
            "dnssec": bool(self.dnssec_anchor),
            "lab_root_ds": self.dnssec_anchor,
            "configuration_evidence": "rec_control get-parameter and get-default-parameter",
        }

    def snapshot(self, execute: Execute, run_dir: Path) -> dict:
        version = execute(self.version_command)
        (run_dir / "resolver-version.txt").write_text(version)
        # This fixed command redirects only the binary's version/build diagnostics, which use stderr.
        build = execute(["sh", "-c", "exec pdns_recursor --version 2>&1"])
        (run_dir / "resolver-build.txt").write_text(build)
        check = execute(["pdns_recursor", "--config-dir=/lab/powerdns", "--config=check"])
        (run_dir / "resolver-validation.txt").write_text(check)
        running, defaults, evidence = {}, {}, {}
        for name in NATIVE_LIMITS:
            current = execute(["rec_control", "--config-dir=/lab/powerdns", "get-parameter", name])
            builtin = execute(["rec_control", "--config-dir=/lab/powerdns", "get-default-parameter", name])
            evidence[name] = {"running": current, "defaults": builtin}
            (run_dir / "resolver-native-options.json").write_text(json.dumps(evidence, indent=2) + "\n")
            running[name] = integer_parameter(name, current)
            defaults[name] = integer_parameter(name, builtin)
        result = self.inspect(version, running, defaults)
        if self.cache is not None:
            result["cache_setting"] = self.cache_evidence(execute)
        return result

    def cache_evidence(self, execute: Execute) -> dict:
        knobs = {}
        for name in ("recordcache.max_entries", "packetcache.max_entries"):
            current = integer_parameter(
                name, execute(["rec_control", "--config-dir=/lab/powerdns", "get-parameter", name])
            )
            builtin = integer_parameter(
                name, execute(["rec_control", "--config-dir=/lab/powerdns", "get-default-parameter", name])
            )
            requested = self.cache.get(name)
            if requested is not None and requested != current:
                raise ValueError("Running PowerDNS cache size differs from the requested value")
            if requested is None and current != builtin:
                raise ValueError("PowerDNS cache size is set although the native default was requested")
            knobs[name] = {"requested": requested, "running": current, "binary_default": builtin}
        return {"unit": "entries", "knobs": knobs, "native_floor_entries": None}

    def probe_cache(self, execute: Execute, client: Execute, resolver_ip: str) -> str:
        records = execute(self.control_command("records"))
        packets = execute(self.control_command("packet-cache")).strip()
        match = re.fullmatch(r"(?:packetcache-entries\s+)?(\d+)", packets)
        if not match:
            raise ValueError("Cannot read PowerDNS packet-cache entry count")
        return json.dumps({"records": records, "packet_cache_entries": int(match[1])}, indent=2)

    @staticmethod
    def cache_hit(output: str) -> bool:
        return cache_probe(output)[0]

    @staticmethod
    def cache_miss(output: str) -> bool:
        live, packets = cache_probe(output)
        return not live and packets == 0

    def reset_cache(self, execute: Execute) -> str:
        return execute(self.control_command("flush"))
