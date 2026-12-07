"""Unbound-native controls and evidence; limits retain their own semantics."""

from __future__ import annotations

import json
import re
from pathlib import Path

from dns_mitigation_lab.common.dnssec import write_anchor
from dns_mitigation_lab.config import ConfigError, ResolverConfig
from dns_mitigation_lab.resolvers.base import Execute
from dns_mitigation_lab.resolvers.cache import checked_cache

NATIVE_LIMITS = ("max-sent-count", "max-query-restarts", "max-global-quota", "num-queries-per-thread")


def cached_benign_answer(output: str) -> bool:
    """Reject incomplete dumps and consider only positive-TTL records in the RRset section."""
    markers = ("START_RRSET_CACHE", "END_RRSET_CACHE", "START_MSG_CACHE", "END_MSG_CACHE", "EOF")
    lines = output.splitlines()
    if any(lines.count(marker) != 1 for marker in markers):
        raise ValueError("Unbound cache dump is incomplete or unsupported")
    positions = [lines.index(marker) for marker in markers]
    if positions != sorted(positions):
        raise ValueError("Unbound cache dump sections are out of order")
    records = "\n".join(lines[positions[0] + 1 : positions[1]])
    return any(
        int(ttl) > 0
        for ttl in re.findall(r"(?m)^firewall\.home\.lan\.\s+(-?\d+)\s+IN\s+A\s+127\.0\.0\.207\s*$", records)
    )


class UnboundAdapter:
    startup_command = ("unbound", "-d", "-c", "/lab/unbound.conf")
    version_command = ("unbound", "-V")
    cache_proof = "verified-by-native-cache-expiry-and-recursive-refill"

    def __init__(self, config: ResolverConfig, profile: str = "default", cache: dict | None = None):
        if profile not in config.profiles:
            raise ConfigError(f"Unknown Unbound profile: {profile}")
        self.config = config
        self.profile = profile
        self.dnssec_anchor = None
        self.cache = checked_cache(config.id, cache)

    @staticmethod
    def ready(status: str) -> bool:
        return bool(re.search(r"(?m)^unbound \(pid \d+\) is running\.\.\.$", status))

    @staticmethod
    def control_command(action: str) -> list[str]:
        if action not in {"status", "dump_cache", "flush_zone", "flush_infra", "flush_negative"}:
            raise ValueError(f"Unsupported Unbound control action: {action}")
        command = ["unbound-control", "-c", "/lab/unbound.conf", action]
        if action == "flush_zone":
            command.append(".")
        elif action == "flush_infra":
            command.append("all")
        return command

    def render(self, config_dir: Path, root_ip: str, *, dnssec_anchor: str | None = None) -> None:
        self.dnssec_anchor = write_anchor(config_dir, dnssec_anchor)
        (config_dir / "root.hints").write_text(
            f". 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A {root_ip}\n"
        )
        (config_dir / "unbound.defaults.conf").write_text('server:\n  chroot: ""\n  username: ""\n')
        limits = "".join(f"  {name}: {value}\n" for name, value in self.config.profiles[self.profile].items())
        limits += "".join(f"  {name}: {value}\n" for name, value in (self.cache or {}).items())
        (config_dir / "unbound.conf").write_text(
            'server:\n  interface: 0.0.0.0\n  do-ip6: no\n  chroot: ""\n  username: ""\n'
            '  directory: "/var/unbound"\n  pidfile: "/var/unbound/unbound.pid"\n'
            '  use-syslog: no\n  logfile: ""\n  num-threads: 1\n'
            '  access-control: 0.0.0.0/0 allow\n  root-hints: "/lab/root.hints"\n'
            + (
                '  module-config: "validator iterator"\n  trust-anchor-file: "/lab/root.ta"\n'
                if self.dnssec_anchor
                else '  module-config: "iterator"\n'
            )
            + "  serve-expired: no\n  prefetch: no\n"
            + limits
            + "remote-control:\n  control-enable: yes\n"
            '  control-interface: "/var/unbound/control.sock"\n  control-use-cert: no\n'
        )

    def inspect(
        self, version: str, configured: dict[str, int], defaults: dict[str, int], running: dict[str, int]
    ) -> dict:
        match = re.search(r"(?m)^Version (\d+\.\d+\.\d+)\s*$", version)
        if not match or match[1] != self.config.version:
            raise ValueError(f"Running Unbound does not match pinned version {self.config.version}")
        if (
            set(configured) != set(NATIVE_LIMITS)
            or set(defaults) != set(NATIVE_LIMITS)
            or running != configured
        ):
            raise ValueError("Unbound configured, default and running native limits do not agree")
        observed = {}
        for name in NATIVE_LIMITS:
            expected = self.config.profiles[self.profile].get(name, defaults[name])
            if configured[name] != expected:
                raise ValueError(f"Unbound {name} does not match the selected profile")
            observed[name] = {
                "value": running[name],
                "binary_default": defaults[name],
                "source": "explicit" if name in self.config.profiles[self.profile] else "binary-default",
            }
        knob = "max-sent-count"
        if (
            not self.config.profiles["tightened"][knob]
            < defaults[knob]
            < self.config.profiles["relaxed"][knob]
        ):
            raise ValueError("Profiles do not bracket this binary's actual max-sent-count default")
        return {
            "id": self.config.id,
            "version": match[1],
            "image": self.config.image,
            "platform": self.config.platform,
            "profile": self.profile,
            "native_limits": observed,
            "workers": 1,
            "process_user": "root",
            "cpu_pinning": False,
            "dnssec": bool(self.dnssec_anchor),
            "lab_root_ds": self.dnssec_anchor,
            "configuration_evidence": "unbound-checkconf -o defaults/config plus unbound-control get_option",
        }

    def snapshot(self, execute: Execute, run_dir: Path) -> dict:
        version = execute(self.version_command)
        (run_dir / "resolver-version.txt").write_text(version)
        validation = execute(["unbound-checkconf", "/lab/unbound.conf"])
        (run_dir / "resolver-checkconf.txt").write_text(validation)
        defaults, configured, running = {}, {}, {}
        for name in NATIVE_LIMITS:
            for path, values in (("/lab/unbound.defaults.conf", defaults), ("/lab/unbound.conf", configured)):
                value = execute(["unbound-checkconf", "-o", name, path]).strip()
                if not value.isdecimal():
                    raise ValueError(f"Cannot establish a numeric Unbound setting for {name}")
                values[name] = int(value)
            value = execute(["unbound-control", "-c", "/lab/unbound.conf", "get_option", name]).strip()
            match = re.fullmatch(rf"(?:{re.escape(name)}:\s*)?(\d+)", value)
            if not match:
                raise ValueError(f"Cannot read running Unbound setting {name}")
            running[name] = int(match[1])
        (run_dir / "resolver-native-options.json").write_text(
            json.dumps({"defaults": defaults, "configured": configured, "running": running}, indent=2) + "\n"
        )
        result = self.inspect(version, configured, defaults, running)
        if self.cache is not None:
            result["cache_setting"] = self.cache_evidence(execute)
        return result

    def cache_evidence(self, execute: Execute) -> dict:
        """Configured, binary-default and running sizes (bytes) for both cache knobs."""
        knobs = {}
        for name in ("msg-cache-size", "rrset-cache-size"):
            values = {}
            for key, path in (
                ("binary_default", "/lab/unbound.defaults.conf"),
                ("configured", "/lab/unbound.conf"),
            ):
                text = execute(["unbound-checkconf", "-o", name, path]).strip()
                if not text.isdecimal():
                    raise ValueError(f"Cannot establish a numeric Unbound setting for {name}")
                values[key] = int(text)
            running = execute(["unbound-control", "-c", "/lab/unbound.conf", "get_option", name]).strip()
            match = re.fullmatch(rf"(?:{re.escape(name)}:\s*)?(\d+)", running)
            if not match:
                raise ValueError(f"Cannot read running Unbound setting {name}")
            requested = self.cache.get(name)
            if int(match[1]) != values["configured"] or (
                requested is not None and requested != int(match[1])
            ):
                raise ValueError("Running Unbound cache size differs from the requested/configured value")
            if requested is None and values["configured"] != values["binary_default"]:
                raise ValueError("Unbound cache size is set although the native default was requested")
            knobs[name] = {"requested": requested, "running": int(match[1]), **values}
        return {"unit": "bytes", "knobs": knobs, "native_floor_bytes": None}

    def probe_cache(self, execute: Execute, client: Execute, resolver_ip: str) -> str:
        return execute(self.control_command("dump_cache"))

    @staticmethod
    def cache_hit(output: str) -> bool:
        return cached_benign_answer(output)

    @staticmethod
    def cache_miss(output: str) -> bool:
        return not cached_benign_answer(output)

    def reset_cache(self, execute: Execute) -> str:
        return "".join(
            execute(self.control_command(action))
            for action in ("flush_zone", "flush_negative", "flush_infra")
        )
