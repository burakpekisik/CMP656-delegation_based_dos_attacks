"""Knot Resolver 6 manager controls, honest capabilities and observable cache behavior."""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import replace
from pathlib import Path

from dns_mitigation_lab.common.dns import valid_answer
from dns_mitigation_lab.common.dnssec import write_anchor
from dns_mitigation_lab.config import ConfigError, ResolverConfig
from dns_mitigation_lab.resolvers.base import Execute
from dns_mitigation_lab.resolvers.cache import checked_cache


def answer_counters(output: str) -> tuple[int, int]:
    """Require one worker and valid native counters before interpreting a cache probe."""
    metrics = json.loads(output)
    if not isinstance(metrics, dict):
        raise ValueError("Knot metrics must be a JSON object")
    workers = [value for name, value in metrics.items() if name.startswith("kresd:")]
    if len(workers) != 1 or not isinstance(workers[0], dict):
        raise ValueError("Knot cache proof requires exactly one observable worker")
    answer = workers[0].get("answer", {})
    if not isinstance(answer, dict):
        raise ValueError("Knot answer counters must be a JSON object")
    total, cached = answer.get("total"), answer.get("cached")
    if type(total) is not int or type(cached) is not int or not 0 <= cached <= total:
        raise ValueError("Knot answer counters are missing or inconsistent")
    return total, cached


def probe_is_cached(output: str, expected_delta: int) -> bool:
    probe = json.loads(output)
    if not isinstance(probe, dict) or not {"before", "after", "answer"} <= probe.keys():
        raise ValueError("Knot cache probe is incomplete")
    if not isinstance(probe["answer"], str):
        raise ValueError("Knot cache probe has no DNS reply text")
    before = answer_counters(json.dumps(probe["before"]))
    after = answer_counters(json.dumps(probe["after"]))
    if probe.get("dnssec_validating") is True:
        requests = []
        for snapshot, answers in ((probe["before"], before), (probe["after"], after)):
            worker = next(value for key, value in snapshot.items() if key.startswith("kresd:"))
            req = worker.get("request", {})
            keys = ("total", "total4", "total6", "internal")
            if any(type(req.get(k)) is not int or req[k] < 0 for k in keys):
                raise ValueError("Signed Knot cache proof lacks native external/internal request counters")
            if req["total"] != req["total4"] + req["total6"] + req["internal"] or req["total"] != answers[0]:
                return False  # Pending/dropped work cannot establish a closed response bracket.
            requests.append(req)
        a, b = requests
        external = b["total4"] - a["total4"]
        internal = b["internal"] - a["internal"]
        delta = after[0] - before[0]
        if external != 1 or b["total6"] != a["total6"] or internal < 0 or delta != 1 + internal:
            return False
        # Zero cached answers across ALL completed work proves the known client was uncached too.
        # A warm proof still needs exactly one answer: mixed cached internal work is ambiguous.
        return bool(
            valid_answer(probe["answer"])
            and after[1] - before[1] == expected_delta
            and (expected_delta == 0 or delta == 1)
        )
    return bool(
        valid_answer(probe["answer"]) and after[0] - before[0] == 1 and after[1] - before[1] == expected_delta
    )


def clear_completed(output: str) -> bool:
    result = json.loads(output)
    if not isinstance(result, dict) or type(result.get("count")) is not int or result["count"] < 0:
        raise ValueError("Knot cache clear did not return a valid count")
    if type(result.get("chunk_limit", False)) is not bool:
        raise ValueError("Knot cache clear returned an invalid asynchronous completion flag")
    return not result.get("chunk_limit", False)


VARIANTS = {
    "knot-6-iter": {
        "name": "KR_ITER_LIMIT",
        "knob": "kr-iter-limit",
        "define": "iter-limit-define.txt",
        "compare": "iter-compare.txt",
        "register": "%dx",
        "limits": {"default": 100, "tightened": 50, "relaxed": 400},
    },
    "knot-6-src": {
        "name": "KR_COUNT_NO_NSADDR_LIMIT",
        "knob": "kr-nsaddr-limit",
        "define": "nsaddr-limit-define.txt",
        "compare": "nsaddr-compare.txt",
        "register": "%eax",
        "limits": {"default": 5, "tightened": 2, "relaxed": 20},
    },
}


class KnotAdapter:
    startup_command = ("/usr/bin/knot-resolver", "-c", "/lab/knot.json")
    version_command = ("kresd", "-V")
    cache_proof = "verified-by-native-cached-counter-and-uncached-recursive-probe"

    def __init__(self, config: ResolverConfig, profile: str = "default", cache: dict | None = None):
        self.cache = checked_cache(config.id, cache)
        self.source_variant = config.id in VARIANTS
        if profile not in config.profiles or (profile != "default" and not self.source_variant):
            raise ConfigError("Knot supports only default: no adjustable query-budget profile is verified")
        if self.source_variant:
            config = replace(config, image=config.profiles[profile]["image"])
        self.config = config
        self.profile = profile
        self.dnssec_anchor = None

    @staticmethod
    def control_command(action: str) -> list[str]:
        operations = {
            "status": ["config", "get", "--json"],
            "metrics": ["metrics"],
            "flush": ["cache", "clear", "--json"],
        }
        if action not in operations:
            raise ValueError(f"Unsupported Knot control action: {action}")
        return ["kresctl", "--config", "/lab/knot.json", *operations[action]]

    @staticmethod
    def ready(status: str) -> bool:
        config = json.loads(status)
        return isinstance(config, dict) and config.get("workers") == 1

    def render(self, config_dir: Path, root_ip: str, *, dnssec_anchor: str | None = None) -> None:
        self.dnssec_anchor = write_anchor(config_dir, dnssec_anchor)
        (config_dir / "root.hints").write_text(
            f". 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A {root_ip}\n"
        )
        config = {
            "workers": 1,
            "management": {"unix-socket": "/run/knot-resolver/kres-api.sock"},
            "network": {"do-ipv6": False, "listen": [{"interface": "0.0.0.0", "port": 53, "kind": "dns"}]},
            "dnssec": {"enable": False},
            "lua": {"script": "modules.load('hints')\nhints.root_file('/lab/root.hints')"},
        }
        if (self.cache or {}).get("cache.size-max"):
            # Bytes with the explicit B suffix of the manager schema pattern, never an ambiguous K/M.
            config["cache"] = {"size-max": f"{self.cache['cache.size-max']}B"}
        if self.dnssec_anchor:
            config["dnssec"] = {
                "enable": True,
                "trust-anchors-files": [{"file": "/lab/root.ta", "read-only": True}],
            }
            config["lua"]["script"] += (
                "\ntrust_anchors.remove('.')\ntrust_anchors.add_file('/lab/root.ta', true)"
            )
        (config_dir / "knot.json").write_text(json.dumps(config, indent=2) + "\n")

    def snapshot(self, execute: Execute, run_dir: Path) -> dict:
        version = execute(self.version_command)
        manager_version = execute(["kresctl", "--version"]).strip()
        expected_manager = re.match(r"6\.\d+\.\d+", self.config.version)[0]
        if (
            version.strip() != f"Knot Resolver, version {self.config.version}"
            or manager_version != expected_manager
        ):
            raise ValueError("Knot worker or manager version does not match the pinned build")
        variant = self.variant_evidence(execute, run_dir) if self.source_variant else None
        (run_dir / "resolver-version.txt").write_text(version)
        (run_dir / "resolver-manager-version.txt").write_text(manager_version + "\n")
        validation = execute(["kresctl", "validate", "/lab/knot.json"])
        generated = execute(["kresctl", "convert", "/lab/knot.json"])
        schema_text = execute(["kresctl", "schema"])
        live_text = execute(self.control_command("status"))
        (run_dir / "resolver-validation.txt").write_text(validation)
        (run_dir / "resolver-generated.lua").write_text(generated)
        (run_dir / "resolver-schema.json").write_text(schema_text)
        (run_dir / "resolver-live-config.json").write_text(live_text)
        live = json.loads(live_text)
        expected = json.loads((run_dir / "config/knot.json").read_text())
        if live != expected:
            raise ValueError("Knot running manager configuration differs from the rendered file")
        schema = json.loads(schema_text)["properties"]
        native = {}
        for group, name in (("rate-limiting", "enable"), ("defer", "enable"), ("network", "tcp-pipeline")):
            default = schema[group]["properties"][name]["default"]
            native[f"{group}/{name}"] = {
                "value": live.get(group, {}).get(name, default),
                "binary_default": default,
                "source": "manager-schema-default",
            }
        if variant:
            native[variant["limit_knob"]] = {
                "value": variant["limit"],
                "binary_default": variant["binary_default"],
                "source": "lab-source-build-compare-immediate",
            }
        cache_setting = self.cache_evidence(execute, live, schema) if self.cache is not None else None
        return {
            "id": self.config.id,
            "version": self.config.version,
            "source_variant": variant,
            **({"cache_setting": cache_setting} if cache_setting else {}),
            "manager_version": manager_version,
            "image": self.config.image,
            "platform": self.config.platform,
            "profile": self.profile,
            "native_limits": native,
            "workers": 1,
            "process_user": "root",
            "cpu_pinning": False,
            "supported_profiles": ["default", "tightened", "relaxed"] if self.source_variant else ["default"],
            "query_budget_sweep": "lab-source-build" if self.source_variant else "not-verified",
            "dnssec": bool(self.dnssec_anchor),
            "lab_root_ds": self.dnssec_anchor,
            "configuration_evidence": "manager live config, schema and generated worker Lua",
        }

    def cache_evidence(self, execute: Execute, live: dict, schema: dict) -> dict:
        """Requested/live size-max plus the LMDB data file size actually allocated (a lower bound note)."""
        default = schema["cache"]["properties"]["size-max"]["default"]
        requested = self.cache.get("cache.size-max")
        live_value = live.get("cache", {}).get("size-max")
        if requested is not None and live_value != f"{requested}B":
            raise ValueError("Live Knot cache.size-max differs from the requested value")
        if requested is None and live_value not in (None, default):
            raise ValueError("Knot cache.size-max is set although the native default was requested")
        try:
            data_file = int(execute(["stat", "-c", "%s", "/var/cache/knot-resolver/data.mdb"]).strip())
        except Exception:  # noqa: BLE001 - supplementary evidence only; absence is recorded, not guessed
            data_file = None
        return {
            "unit": "bytes",
            "knobs": {
                "cache.size-max": {
                    "requested": requested,
                    "live": live_value,
                    "binary_default": default,
                    "source": "explicit" if requested is not None else "manager-schema-default",
                }
            },
            "native_floor_bytes": 8192,
            "lmdb_data_file_bytes": data_file,
        }

    def variant_evidence(self, execute: Execute, run_dir: Path) -> dict:
        """Prove the running image is the pinned lab build for this profile, not a stock worker."""
        spec = VARIANTS[self.config.id]
        profile = self.config.profiles[self.profile]
        provenance = "/usr/share/knot-resolver-lab-provenance/"
        sha = execute(["sha256sum", "/usr/sbin/kresd"]).split()[0]
        libkres = execute(["sha256sum", "/usr/lib/libkres.so.9"]).split()[0]
        manifest = execute(
            ["sh", "-c", f"cd {provenance} && sha256sum -c MANIFEST.sha256 >/dev/null && cat MANIFEST.sha256"]
        )
        compare = execute(["cat", provenance + spec["compare"]])
        define = execute(["cat", provenance + spec["define"]]).strip()
        commit = execute(["cat", provenance + "source-commit.txt"]).strip()
        immediates = re.findall(r"cmp\s+\$(0x[0-9a-f]+)," + spec["register"], compare)
        expected = spec["limits"][self.profile]
        if (
            sha != profile["kresd-sha256"]
            or libkres != profile["libkres-sha256"]
            or commit != "dc7030fd6bf93e22feb52f8956477f8c55626441"
            or not define.startswith(f"#define {spec['name']} {expected}")
            or hex(expected) not in immediates
            or (self.profile != "default" and expected != profile[spec["knob"]])
        ):
            raise ValueError("Knot source-variant binary or provenance does not match the pinned lab build")
        (run_dir / "resolver-source-variant.txt").write_text(
            f"{sha}\n{libkres}\n{commit}\n{define}\n{compare}\n{manifest}"
        )
        return {
            "kresd_sha256": sha,
            "libkres_sha256": libkres,
            "source_commit": commit,
            "limit_name": spec["name"],
            "limit_knob": spec["knob"],
            "limit": expected,
            "binary_default": spec["limits"]["default"],
            "define": define,
            "compare_immediates": immediates,
            "provenance_manifest_sha256": hashlib.sha256(manifest.encode()).hexdigest(),
            "lab_build": True,
        }

    def probe_cache(self, execute: Execute, client: Execute, resolver_ip: str) -> str:
        before = execute(self.control_command("metrics"))
        start = answer_counters(before)
        answer = client(["dig", "@" + resolver_ip, "firewall.home.lan", "A", "+time=1", "+tries=1"])
        for _ in range(30):
            after = execute(self.control_command("metrics"))
            end = answer_counters(after)
            if self.dnssec_anchor:
                evidence = json.dumps(
                    {
                        "before": json.loads(before),
                        "after": json.loads(after),
                        "answer": answer,
                        "dnssec_validating": True,
                    },
                    indent=2,
                )
                if probe_is_cached(evidence, 0) or probe_is_cached(evidence, 1):
                    return evidence
            if not self.dnssec_anchor and end[0] - start[0] == 1 and 0 <= end[1] - start[1] <= 1:
                return json.dumps(
                    {"before": json.loads(before), "after": json.loads(after), "answer": answer}, indent=2
                )
            if end[0] < start[0] or end[0] - start[0] > 1:
                evidence = json.dumps({"before_raw": before, "after_raw": after, "answer": answer})
                raise ValueError("Knot cache probe counters reset or include additional answers: " + evidence)
            time.sleep(0.1)
        raise ValueError("Knot cache probe metrics did not observe exactly one answer")

    @staticmethod
    def cache_hit(output: str) -> bool:
        return probe_is_cached(output, 1)

    @staticmethod
    def cache_miss(output: str) -> bool:
        return probe_is_cached(output, 0)

    def reset_cache(self, execute: Execute) -> str:
        attempts = []
        for _ in range(30):
            output = execute(self.control_command("flush"))
            attempts.append(json.loads(output))
            if clear_completed(output):
                return json.dumps(attempts, indent=2)
            time.sleep(0.1)
        raise ValueError("Knot cache clear still reports asynchronous work; reset is not verified")
