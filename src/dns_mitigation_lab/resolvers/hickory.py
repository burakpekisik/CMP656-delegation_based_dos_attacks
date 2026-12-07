"""Hickory DNS recursor: TOML config, source-variant identity and process-restart cache reset.

The pinned 0.26.4 binary has no cache flush/inspect control and no metrics endpoint (ADR 0039).
A supervised restart is therefore the only cache reset; it also clears the name-server and
connection caches, unlike the other adapters' flushes. Native activity gauges do not exist.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path

import dns.dnssec
import dns.name
import dns.rdatatype
import dns.zone

from dns_mitigation_lab.common.dns import valid_answer
from dns_mitigation_lab.common.dnssec import write_anchor
from dns_mitigation_lab.config import ConfigError, ResolverConfig
from dns_mitigation_lab.resolvers.base import Execute
from dns_mitigation_lab.resolvers.cache import checked_cache

PID_FILE = "/tmp/hickory.pid"
START_LOG = "/tmp/hickory-starts.log"
PROVENANCE = "/usr/share/hickory-lab-provenance/"
SOURCE_COMMIT = "12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa"
AUTHORITATIVE_TTL = 86400
# Compile-time constants in crates/resolver/src/recursor/handle.rs (v0.26.4: lines 1142 and 1145).
SOURCE_DEFAULTS = {"MAX_GLUELESS_FOLLOW": 5, "MAX_QUERIES_PER_REQUEST": 200}
VARIANT_LIMITS = {"default": 5, "tightened": 2, "relaxed": 20}

# Supervisor: lets the cache-reset restart the daemon without ending the container, which would
# destroy the network namespace shared with the capture container. Every exit is logged.
SUPERVISOR = f"""#!/bin/sh
trap 'kill "$pid" 2>/dev/null; exit 0' TERM INT
while :; do
  hickory-dns -q --workers 1 -c /lab/hickory.toml &
  pid=$!
  echo "$pid" > {PID_FILE}.tmp && mv {PID_FILE}.tmp {PID_FILE}
  echo "start pid=$pid epoch=$(date +%s)" >> {START_LOG}
  wait "$pid"
  echo "exit pid=$pid status=$? epoch=$(date +%s)" >> {START_LOG}
done
"""

STATUS = (
    f"pid=$(cat {PID_FILE} 2>/dev/null) && [ -d /proc/$pid ] && {{ echo pid=$pid; "
    "echo threads=$(ls /proc/$pid/task | wc -l); "
    "echo cmdline=$(tr '\\0' ' ' < /proc/$pid/cmdline); "
    "echo udp53=$(awk 'NR>1 && $2 ~ /:0035$/ && $4==\"07\"' /proc/net/udp | wc -l); "
    "echo tcp53=$(awk 'NR>1 && $2 ~ /:0035$/ && $4==\"0A\"' /proc/net/tcp | wc -l); }"
)


def parse_status(text: str) -> dict:
    values = dict(re.findall(r"(?m)^(pid|threads|udp53|tcp53)=(\d+)$", text))
    cmdline = re.findall(r"(?m)^cmdline=(.*)$", text)
    if set(values) != {"pid", "threads", "udp53", "tcp53"} or len(cmdline) != 1:
        raise ValueError("Incomplete Hickory process status")
    result = {key: int(value) for key, value in values.items()}
    result["cmdline"] = cmdline[0].strip()
    return result


def udp_counters(snmp: str) -> dict[str, int]:
    """Kernel UDP datagram counters of the resolver network namespace (/proc/net/snmp)."""
    lines = [line.split() for line in snmp.splitlines() if line.startswith("Udp:")]
    if len(lines) != 2 or len(lines[0]) != len(lines[1]):
        raise ValueError("Malformed /proc/net/snmp UDP table")
    table = dict(zip(lines[0][1:], (int(v) for v in lines[1][1:]), strict=True))
    if not {"InDatagrams", "OutDatagrams"} <= table.keys():
        raise ValueError("UDP datagram counters are missing")
    return {"in": table["InDatagrams"], "out": table["OutDatagrams"]}


def answer_ttl(output: str) -> int:
    values = re.findall(r"(?m)^firewall\.home\.lan\.\s+(\d+)\s+IN\s+A\s+127\.0\.0\.207\s*$", output)
    if len(values) != 1:
        raise ValueError("Cache probe lacks exactly one benign A record")
    return int(values[0])


def classify_probe(output: str) -> dict:
    """Interpret one probe: a hit has no upstream datagrams and a decremented TTL."""
    probe = json.loads(output)
    needed = {"status", "before", "after", "answer"}
    if not isinstance(probe, dict) or not needed <= probe.keys():
        raise ValueError("Hickory cache probe is incomplete")
    delta = {key: probe["after"][key] - probe["before"][key] for key in ("in", "out")}
    if min(delta.values()) < 0:
        raise ValueError("Kernel UDP counters moved backwards")
    # The client query is one inbound datagram and the reply one outbound datagram.
    upstream = {"queries": delta["out"] - 1, "replies": delta["in"] - 1}
    ttl = answer_ttl(probe["answer"]) if valid_answer(probe["answer"]) else None
    return {"probe": probe, "upstream": upstream, "ttl": ttl}


def derive_dnskey_anchor(config_dir: Path, ds: str) -> str:
    """Owned KSK DNSKEY line from the signed root zone; it must reproduce the owned DS."""
    zone = dns.zone.from_file(str(config_dir / "root.zone"), origin=".", relativize=False)
    keys = [k for k in zone.get_rdataset(dns.name.root, "DNSKEY") if k.flags == 257]
    matching = [k for k in keys if dns.dnssec.make_ds(dns.name.root, k, "SHA256").to_text() == ds]
    if len(keys) != 1 or matching != keys:
        raise ValueError("Signed root zone lacks exactly one KSK matching the owned DS anchor")
    key = keys[0]
    body = base64.b64encode(key.key).decode()
    return f". IN DNSKEY {key.flags} {key.protocol} {int(key.algorithm)} {body}\n"


class HickoryAdapter:
    startup_command = ("/bin/sh", "/lab/hickory-run.sh")
    version_command = ("hickory-dns", "--version")
    cache_proof = "verified-by-process-restart-fresh-pid-kernel-udp-counters-and-ttl-decrement"

    def __init__(self, config: ResolverConfig, profile: str = "default", cache: dict | None = None):
        self.cache = checked_cache(config.id, cache)
        self.source_variant = config.id == "hickory-src"
        if profile not in config.profiles or (profile != "default" and not self.source_variant):
            raise ConfigError("The official Hickory image supports only default: its limits are constants")
        if self.source_variant:
            config = replace(config, image=config.profiles[profile]["image"])
        self.config = config
        self.profile = profile
        self.dnssec_anchor = None
        self._warm_pid = None
        self._reset_pid = None
        self._sleep = time.sleep

    @staticmethod
    def control_command(action: str) -> list[str]:
        operations = {
            "status": ["sh", "-c", STATUS],
            "counters": ["cat", "/proc/net/snmp"],
            "restart": ["sh", "-c", f"kill -TERM $(cat {PID_FILE})"],
            "starts": ["sh", "-c", f"cat {START_LOG}"],
        }
        if action not in operations:
            raise ValueError(f"Unsupported Hickory control action: {action}")
        return operations[action]

    @staticmethod
    def ready(status: str) -> bool:
        try:
            state = parse_status(status)
        except ValueError:
            return False
        return state["udp53"] >= 1 and state["tcp53"] >= 1

    def render(self, config_dir: Path, root_ip: str, *, dnssec_anchor: str | None = None) -> None:
        self.dnssec_anchor = write_anchor(config_dir, dnssec_anchor)
        root = ip_address(root_ip)
        # Lab convention (smoke._render, target_policy): root offset 2, authority 3, sink 6.
        allowed = [str(root), str(root + 1), str(root + 4)]
        (config_dir / "root.hints").write_text(
            f". 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A {root_ip}\n"
        )
        policy = ""
        if self.dnssec_anchor:
            (config_dir / "root.key").write_text(derive_dnskey_anchor(config_dir, self.dnssec_anchor))
            policy = 'dnssec_policy.ValidateWithStaticKey.path = "/lab/root.key"\n'
        (config_dir / "hickory.toml").write_text(
            'listen_addrs_ipv4 = ["0.0.0.0"]\n\n[[zones]]\nzone = "."\nzone_type = "External"\n\n'
            '[zones.stores]\ntype = "recursor"\nroots = "/lab/root.hints"\n'
            "allow_server = ["
            + ", ".join(f'"{a}/32"' for a in allowed)
            + "]\n"
            + "".join(f"{name} = {value}\n" for name, value in (self.cache or {}).items())
            + policy
        )
        (config_dir / "hickory-run.sh").write_text(SUPERVISOR)

    def process(self, execute: Execute) -> dict:
        state = parse_status(execute(self.control_command("status")))
        if not state["cmdline"].startswith("hickory-dns -q --workers 1 -c /lab/hickory.toml"):
            raise ValueError("Hickory process command line differs from the rendered supervisor")
        return state

    def snapshot(self, execute: Execute, run_dir: Path) -> dict:
        version = execute(self.version_command)
        if version.strip() != f"Hickory DNS named server {self.config.version}":
            raise ValueError("Hickory version does not match the pinned build")
        (run_dir / "resolver-version.txt").write_text(version)
        validation = execute(["hickory-dns", "--validate", "-c", "/lab/hickory.toml"])
        if "configuration files are validated" not in validation:
            raise ValueError("Hickory did not validate the rendered configuration")
        (run_dir / "resolver-validation.txt").write_text(validation)
        binary = execute(["sha256sum", "/usr/bin/hickory-dns"]).split()[0]
        (run_dir / "resolver-binary-sha256.txt").write_text(binary + "\n")
        state = self.process(execute)
        (run_dir / "resolver-process.json").write_text(json.dumps(state, indent=2) + "\n")
        variant = self.variant_evidence(execute, run_dir, binary) if self.source_variant else None
        limit = variant["limit"] if variant else SOURCE_DEFAULTS["MAX_GLUELESS_FOLLOW"]
        cache_setting = None
        if self.cache is not None:
            requested = self.cache.get("response_cache_size")
            rendered = (run_dir / "config/hickory.toml").read_text()
            found = re.findall(r"(?m)^response_cache_size = (\d+)$", rendered)
            if (requested is None) != (not found) or (requested is not None and found != [str(requested)]):
                raise ValueError("Rendered Hickory response_cache_size differs from the requested value")
            cache_setting = {
                "unit": "responses",
                "knobs": {
                    "response_cache_size": {
                        "requested": requested,
                        "rendered": int(found[0]) if found else None,
                        "binary_default": 1048576,
                        "source": "explicit" if found else "v0.26.4 source default (recursor/mod.rs:647)",
                    },
                    "ns_cache_size": {"requested": None, "binary_default": 1024, "source": "binary-default"},
                },
                "evidence": "rendered TOML plus hickory-dns --validate; not a running-state dump",
            }
        return {
            **({"cache_setting": cache_setting} if cache_setting else {}),
            "id": self.config.id,
            "version": self.config.version,
            "source_variant": variant,
            "image": self.config.image,
            "platform": self.config.platform,
            "profile": self.profile,
            "binary_sha256": binary,
            "native_limits": {
                "MAX_GLUELESS_FOLLOW": {
                    "value": limit,
                    "binary_default": SOURCE_DEFAULTS["MAX_GLUELESS_FOLLOW"],
                    "source": "lab-source-build-constant" if variant else "v0.26.4 handle.rs:1142 constant",
                },
                "MAX_QUERIES_PER_REQUEST": {
                    "value": SOURCE_DEFAULTS["MAX_QUERIES_PER_REQUEST"],
                    "binary_default": SOURCE_DEFAULTS["MAX_QUERIES_PER_REQUEST"],
                    "source": "v0.26.4 handle.rs:1145 constant",
                },
            },
            "native_runtime_defaults": {
                "recursion_limit": 24,
                "ns_recursion_limit": 24,
                "qname_minimization": "Strict",
                "deny_server": "native default (127/8, RFC1918 and others)",
                "allow_server": "lab root/authority/sink /32 addresses",
            },
            "workers": 1,
            "threads_observed": state["threads"],
            "process_user": "root",
            "cpu_pinning": False,
            "supported_profiles": ["default", "tightened", "relaxed"] if self.source_variant else ["default"],
            "query_budget_sweep": "lab-source-build" if self.source_variant else "constants-not-configurable",
            "dnssec": bool(self.dnssec_anchor),
            "lab_root_ds": self.dnssec_anchor,
            "native_activity_gauges": "unavailable",
            "configuration_evidence": "rendered TOML plus hickory-dns --validate (not a running-state dump)",
        }

    def variant_evidence(self, execute: Execute, run_dir: Path, binary: str) -> dict:
        profile = self.config.profiles[self.profile]
        manifest = execute(
            ["sh", "-c", f"cd {PROVENANCE} && sha256sum -c MANIFEST.sha256 >/dev/null && cat MANIFEST.sha256"]
        )
        define = execute(["cat", PROVENANCE + "limit-defines.txt"]).strip()
        commit = execute(["cat", PROVENANCE + "source-commit.txt"]).strip()
        features = execute(["cat", PROVENANCE + "features.txt"]).strip()
        shipped = execute(["cat", PROVENANCE + "binary-sha256.txt"]).split()[0]
        expected = VARIANT_LIMITS[self.profile]
        lines = define.splitlines()
        if (
            binary != profile["hickory-sha256"]
            or shipped != binary
            or commit != SOURCE_COMMIT
            or lines[0] != f"const MAX_GLUELESS_FOLLOW: usize = {expected};"
            or not re.fullmatch(r"const MAX_QUERIES_PER_REQUEST: u8 = 200;", lines[1])
            or (self.profile != "default" and expected != profile["hickory-glueless-follow"])
        ):
            raise ValueError(
                "Hickory source-variant binary or provenance does not match the pinned lab build"
            )
        (run_dir / "resolver-source-variant.txt").write_text(
            f"{binary}\n{commit}\n{define}\n{features}\n{manifest}"
        )
        return {
            "binary_sha256": binary,
            "source_commit": commit,
            "limit_name": "MAX_GLUELESS_FOLLOW",
            "limit_knob": "hickory-glueless-follow",
            "limit": expected,
            "binary_default": VARIANT_LIMITS["default"],
            "define": define,
            "features": features,
            "provenance_manifest_sha256": hashlib.sha256(manifest.encode()).hexdigest(),
            "lab_build": True,
        }

    def probe_cache(self, execute: Execute, client: Execute, resolver_ip: str) -> str:
        # Wait past one TTL tick so a cached answer shows a decremented TTL. No DNS traffic may be
        # generated inside the resolver namespace while the kernel counters are bracketed.
        self._sleep(1.1)
        status = self.process(execute)
        before = udp_counters(execute(self.control_command("counters")))
        answer = client(["dig", "@" + resolver_ip, "firewall.home.lan", "A", "+time=2", "+tries=1"])
        after = udp_counters(execute(self.control_command("counters")))
        return json.dumps({"status": status, "before": before, "after": after, "answer": answer}, indent=2)

    def cache_hit(self, output: str) -> bool:
        result = classify_probe(output)
        hit = bool(
            result["ttl"] is not None
            and result["ttl"] < AUTHORITATIVE_TTL
            and result["upstream"] == {"queries": 0, "replies": 0}
        )
        if hit:
            self._warm_pid = result["probe"]["status"]["pid"]
        return hit

    def cache_miss(self, output: str) -> bool:
        result = classify_probe(output)
        pid = result["probe"]["status"]["pid"]
        fresh = self._reset_pid is not None and pid == self._reset_pid and pid != self._warm_pid
        return bool(
            fresh
            and result["ttl"] == AUTHORITATIVE_TTL
            and result["upstream"]["queries"] >= 2
            and result["upstream"]["replies"] >= 2
        )

    def reset_cache(self, execute: Execute) -> str:
        old = parse_status(execute(self.control_command("status")))
        execute(self.control_command("restart"))
        for _ in range(100):
            try:
                new = parse_status(execute(self.control_command("status")))
            except Exception:  # noqa: BLE001 - the daemon is mid-restart; retry within the bound
                new = None
            if new and new["pid"] != old["pid"] and self.ready(execute(self.control_command("status"))):
                break
            self._sleep(0.1)
        else:
            raise ValueError("Hickory did not restart with a fresh PID and listening sockets")
        self._reset_pid = new["pid"]
        starts = execute(self.control_command("starts"))
        return json.dumps({"old": old, "new": new, "supervisor_log": starts.splitlines()}, indent=2)
