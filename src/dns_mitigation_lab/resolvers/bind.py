"""BIND-specific rendering and evidence interpretation for pinned 9.18/9.20 binaries."""

from __future__ import annotations

import base64
import re
import secrets
from pathlib import Path

from dns_mitigation_lab.common.dns import valid_answer
from dns_mitigation_lab.common.dnssec import write_anchor
from dns_mitigation_lab.config import ConfigError, ResolverConfig
from dns_mitigation_lab.resolvers.base import Execute
from dns_mitigation_lab.resolvers.cache import checked_cache, size_to_bytes


class BindAdapter:
    """Native BIND operations; the caller supplies the container lifecycle."""

    version_command = ("named", "-V")
    defaults_command = ("named", "-C")
    canonical_command = ("named-checkconf", "-p", "-x", "/lab/named.conf")
    startup_command = ("named", "-g", "-n", "1", "-c", "/lab/named.conf")
    cache_proof = "verified-by-cache-only-miss-and-recursive-refill"

    def __init__(self, config: ResolverConfig, profile: str = "default", cache: dict | None = None):
        if profile not in config.profiles:
            raise ConfigError(f"Unknown BIND profile: {profile}")
        self.config = config
        self.profile = profile
        self.dnssec_anchor = None
        self.cache = checked_cache(config.id, cache)

    @staticmethod
    def ready(status: str) -> bool:
        return "server is up and running" in status

    def snapshot(self, execute: Execute, run_dir: Path) -> dict:
        version = execute(self.version_command)
        canonical = execute(self.canonical_command)
        defaults = execute(self.defaults_command)
        (run_dir / "resolver-version.txt").write_text(version)
        (run_dir / "resolver-canonical.conf").write_text(canonical)
        (run_dir / "resolver-defaults.conf").write_text(defaults)
        result = self.inspect(version, canonical, defaults)
        if self.cache is not None:
            result["cache_setting"] = self.cache_evidence(canonical, defaults)
        return result

    def cache_evidence(self, canonical: str, defaults: str) -> dict:
        """Requested versus canonical value; the silent 2 MiB floor clamp is stated, not observed."""
        explicit = re.findall(r"(?m)^\s*max-cache-size\s+([^;]+);", canonical)
        builtin = re.findall(r"(?m)^\s*max-cache-size\s+([^;]+);", defaults)
        if not builtin or len(explicit) > 1:
            raise ValueError("Cannot establish an unambiguous BIND max-cache-size")
        requested = (self.cache or {}).get("max-cache-size")
        if requested is not None and size_to_bytes(explicit[0]) != requested:
            raise ValueError("Canonical BIND max-cache-size differs from the requested value")
        if requested is None and explicit:
            raise ValueError("BIND max-cache-size is set although the native default was requested")
        return {
            "unit": "bytes",
            "knobs": {
                "max-cache-size": {
                    "requested": requested,
                    "canonical": explicit[0] if explicit else None,
                    "binary_default": builtin[0],
                    "source": "explicit" if explicit else "binary-default",
                }
            },
            "native_floor_bytes": 2097152,
            "floor_note": "DNS_CACHE_MINSIZE clamp is silent (ADR 0044); a smaller request runs as 2 MiB",
        }

    def probe_cache(self, execute: Execute, client: Execute, resolver_ip: str) -> str:
        return client(
            ["dig", "@" + resolver_ip, "firewall.home.lan", "A", "+norecurse", "+time=1", "+tries=1"]
        )

    @staticmethod
    def cache_hit(output: str) -> bool:
        return valid_answer(output)

    @staticmethod
    def cache_miss(output: str) -> bool:
        return cache_miss(output)

    def reset_cache(self, execute: Execute) -> str:
        return execute(self.control_command("flush"))

    @staticmethod
    def control_command(action: str) -> list[str]:
        if action not in {"status", "flush", "recursing"}:
            raise ValueError(f"Unsupported BIND control action: {action}")
        return ["rndc", "-c", "/lab/rndc.conf", action]

    def render(self, config_dir: Path, root_ip: str, *, dnssec_anchor: str | None = None) -> None:
        """Keep the local control key out of logs and expose its listener only on loopback."""
        self.dnssec_anchor = write_anchor(config_dir, dnssec_anchor)
        secret = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        key = config_dir / "control.key"
        with key.open("x") as stream:
            key.chmod(0o640)
            stream.write(f'key "cmp656-control" {{ algorithm hmac-sha256; secret "{secret}"; }};\n')
        (config_dir / "rndc.conf").write_text(
            'include "/lab/control.key";\n'
            'options { default-server 127.0.0.1; default-port 953; default-key "cmp656-control"; };\n'
        )
        (config_dir / "root.hints").write_text(
            f". 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A {root_ip}\n"
        )
        limits = "".join(f"  {name} {value};\n" for name, value in self.config.profiles[self.profile].items())
        (config_dir / "named.conf").write_text(
            'include "/lab/control.key";\n'
            'options {\n  directory "/tmp";\n  listen-on { any; };\n  listen-on-v6 { none; };\n'
            "  recursion yes;\n  allow-query { any; };\n  allow-recursion { any; };\n"
            "  allow-query-cache { any; };\n"
            + ("  dnssec-validation yes;\n" if self.dnssec_anchor else "  dnssec-validation no;\n")
            + "  empty-zones-enable no;\n"
            '  session-keyfile "/tmp/session.key";\n'
            + limits
            + "".join(f"  {name} {value};\n" for name, value in (self.cache or {}).items())
            + "};\n"
            + (
                'trust-anchors { "." static-ds '
                + self.dnssec_anchor.rsplit(" ", 1)[0]
                + ' "'
                + self.dnssec_anchor.rsplit(" ", 1)[1]
                + '"; };\n'
                if self.dnssec_anchor
                else ""
            )
            + 'zone "." { type hint; file "/lab/root.hints"; };\n'
            'controls { inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "cmp656-control"; }; };\n'
        )

    def inspect(self, version: str, canonical: str, defaults: str) -> dict:
        """Combine canonical explicit config and binary defaults without claiming a full config dump."""
        match = re.search(r"^BIND (\d+\.\d+\.\d+)(?=\s|$)", version, re.M)
        if not match or match[1] != self.config.version:
            raise ValueError(f"Running BIND does not match pinned version {self.config.version}")
        observed = {}
        for name in ("max-recursion-queries", "max-query-count", "recursive-clients"):
            pattern = rf"(?m)^\s*{re.escape(name)}\s+(\d+)\s*;"
            builtin = re.findall(pattern, defaults)
            explicit = re.findall(pattern, canonical)
            if len(builtin) != 1 or len(explicit) > 1:
                raise ValueError(f"Cannot establish an unambiguous BIND default for {name}")
            observed[name] = {
                "value": int(explicit[0] if explicit else builtin[0]),
                "binary_default": int(builtin[0]),
                "source": "explicit" if explicit else "binary-default",
            }
        limit = observed["max-recursion-queries"]
        wanted = self.config.profiles[self.profile].get("max-recursion-queries", limit["binary_default"])
        if limit["value"] != wanted:
            raise ValueError("Canonical BIND limit does not match the selected profile")
        if not (
            self.config.profiles["tightened"]["max-recursion-queries"]
            < limit["binary_default"]
            < self.config.profiles["relaxed"]["max-recursion-queries"]
        ):
            raise ValueError("Profiles do not bracket this binary's actual recursion-query default")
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
            "configuration_evidence": "named-checkconf -p -x plus named -C; not a full running-state dump",
        }


def cache_miss(output: str) -> bool:
    """A valid nonrecursive NOERROR reply with no answer is a cache miss in this lab."""
    return bool(
        "status: NOERROR" in output
        and re.search(r"flags:[^;]*\bra\b", output)
        and re.search(r"\bANSWER:\s*0\b", output)
        and not re.search(r"flags:[^;]*\brd\b", output)
    )


# Explicit binary paths inside the pinned dnssim image: only 9.16.6 is installed (make install);
# 9.16.2 and 9.16.33 run from their build trees. Paths are version-proven, never trusted by name.
HISTORICAL_BINARIES = {
    "9.16.2": (
        "/env/bind9_16_2/bin/named/named",
        "/env/bind9_16_2/bin/rndc/rndc",
        "/env/bind9_16_2/bin/check/named-checkconf",
    ),
    "9.16.6": ("/usr/local/sbin/named", "/usr/local/sbin/rndc", "/usr/local/sbin/named-checkconf"),
    "9.16.33": (
        "/env/bind9_16_33/bin/named/named",
        "/env/bind9_16_33/bin/rndc/rndc",
        "/env/bind9_16_33/bin/check/named-checkconf",
    ),
}
# `named -C` (built-in defaults) is rejected by the 9.16.2 and 9.16.6 binaries (observed in the pinned image).
DEFAULTS_DUMP = {"9.16.2": False, "9.16.6": False, "9.16.33": True}
LIMIT_NAMES = ("max-recursion-queries", "max-query-count", "recursive-clients")


class HistoricalBindAdapter(BindAdapter):
    """Default-only BIND 9.16 controls with explicit binaries and limits that may not exist yet."""

    # A flooded historical resolver may stay busy after load; wait is explicit, bounded and logged.
    control_plane_wait_seconds = 60
    control_plane_probe = ("status", "recursing")

    def __init__(self, config: ResolverConfig, profile: str = "default"):
        if profile != "default" or set(config.profiles) != {"default"}:
            raise ConfigError("Historical BIND 9.16 controls support only the default profile")
        if config.version not in HISTORICAL_BINARIES:
            raise ConfigError(f"No pinned BIND 9.16 binary layout for {config.version}")
        super().__init__(config, profile)
        named, rndc, checkconf = HISTORICAL_BINARIES[config.version]
        self.rndc = rndc
        self.version_command = (named, "-V")
        self.defaults_command = (named, "-C")
        self.canonical_command = (checkconf, "-p", "-x", "/lab/named.conf")
        self.startup_command = (named, "-g", "-n", "1", "-c", "/lab/named.conf")

    def snapshot(self, execute: Execute, run_dir: Path) -> dict:
        if DEFAULTS_DUMP[self.config.version]:
            return super().snapshot(execute, run_dir)
        version = execute(self.version_command)
        canonical = execute(self.canonical_command)
        (run_dir / "resolver-version.txt").write_text(version)
        (run_dir / "resolver-canonical.conf").write_text(canonical)
        (run_dir / "resolver-defaults.conf").write_text("named -C is not supported by this binary\n")
        return self.inspect(version, canonical, "")

    def control_command(self, action: str) -> list[str]:
        if action not in {"status", "flush", "recursing"}:
            raise ValueError(f"Unsupported BIND control action: {action}")
        return [self.rndc, "-c", "/lab/rndc.conf", action]

    def inspect(self, version: str, canonical: str, defaults: str) -> dict:
        """Record observed limits; names a historical binary lacks stay explicit, never invented."""
        match = re.search(r"^BIND (\d+\.\d+\.\d+)(?=\s|$)", version, re.M)
        if not match or match[1] != self.config.version:
            raise ValueError(f"Running BIND does not match pinned version {self.config.version}")
        observed = {}
        for name in LIMIT_NAMES:
            pattern = rf"(?m)^\s*{re.escape(name)}\s+(\d+)\s*;"
            builtin = re.findall(pattern, defaults)
            explicit = re.findall(pattern, canonical)
            if len(builtin) > 1 or len(explicit) > 1 or (explicit and not builtin):
                raise ValueError(f"Cannot establish an unambiguous BIND default for {name}")
            if not builtin:
                source = (
                    "absent-in-binary" if DEFAULTS_DUMP[self.config.version] else "default-not-observable"
                )
                observed[name] = {"value": None, "binary_default": None, "source": source}
                continue
            observed[name] = {
                "value": int(explicit[0] if explicit else builtin[0]),
                "binary_default": int(builtin[0]),
                "source": "explicit" if explicit else "binary-default",
            }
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
            "historical_control": True,
            "binary_paths": list(HISTORICAL_BINARIES[self.config.version]),
            "configuration_evidence": "named-checkconf -p -x plus named -C; not a full running-state dump",
        }
