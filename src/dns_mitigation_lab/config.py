"""Load explicit project configuration without starting services or creating output."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from ipaddress import IPv4Network, ip_network
from pathlib import Path
from typing import Any

from dns_mitigation_lab.models import ArtifactPaths, Stage


class ConfigError(ValueError):
    """A missing, malformed or unsupported project configuration."""


_RESOLVERS = {
    "bind-9.18": ("bind", r"9\.18\.\d+", "internetsystemsconsortium/bind9", "max-recursion-queries"),
    "bind-9.20": ("bind", r"9\.20\.\d+", "internetsystemsconsortium/bind9", "max-recursion-queries"),
    "unbound": ("unbound", r"1\.\d+\.\d+", "klutchell/unbound", "max-sent-count"),
    "knot-6": ("knot", r"6\.\d+\.\d+(?:\.dev\d+\+[0-9a-f]+)?", "cznic/knot-resolver", None),
    "powerdns": ("powerdns", r"5\.4\.\d+", "powerdns/pdns-recursor-54", "outgoing.max_qperq"),
}
STUDY_RESOLVERS = tuple(_RESOLVERS)
# Extension arms stay outside the frozen five-resolver study matrix (ADR 0033).
_EXTENSION_RESOLVERS = {
    "knot-6-src": ("knot", r"6\.\d+\.\d+", "cmp656/knot-ns-default", "kr-nsaddr-limit"),
}
# Preserved pilot-only KR_ITER_LIMIT variants (not binding; never collected).
_PILOT_ONLY_RESOLVERS = {
    "knot-6-iter": ("knot", r"6\.\d+\.\d+", "cmp656/knot-src-default", "kr-iter-limit"),
}
# Optional Hickory DNS extension (ADR 0039): the official image is default-only; hickory-src
# varies one compile-time constant. Kept apart from EXTENSION_RESOLVERS so existing arms are unchanged.
_HICKORY_RESOLVERS = {
    "hickory": ("hickory", r"0\.26\.\d+", "hickorydns/hickory-dns", None),
    "hickory-src": ("hickory", r"0\.26\.\d+", "cmp656/hickory-src-default", "hickory-glueless-follow"),
}
_SOURCE_LIMITS = {
    "knot-6-src": {"default": 5, "tightened": 2, "relaxed": 20},
    "knot-6-iter": {"default": 100, "tightened": 50, "relaxed": 400},
    "hickory-src": {"default": 5, "tightened": 2, "relaxed": 20},
}
# Historical dnssim BIND 9.16 reproduction controls: default configuration only (ADR 0034).
_HISTORICAL_RESOLVERS = {
    f"bind-{version}": ("bind", re.escape(version), "shanist/dnssim", None)
    for version in ("9.16.2", "9.16.6", "9.16.33")
}
_RESOLVERS.update(_HISTORICAL_RESOLVERS)
_RESOLVERS.update(_EXTENSION_RESOLVERS)
_RESOLVERS.update(_HICKORY_RESOLVERS)
_RESOLVERS.update(_PILOT_ONLY_RESOLVERS)
SUPPORTED_RESOLVERS = tuple(_RESOLVERS)
EXTENSION_RESOLVERS = tuple(_EXTENSION_RESOLVERS)
HICKORY_RESOLVERS = tuple(_HICKORY_RESOLVERS)
HISTORICAL_RESOLVERS = tuple(_HISTORICAL_RESOLVERS)
SOURCE_VARIANT_RESOLVERS = tuple(_SOURCE_LIMITS)
TARGET_MODES = ("original-loopback", "isolated-sink")
DNSSEC_MODES = ("unsigned", "owned-signed")
ORIGINAL_SCENARIO = "nrdelegation-reproduction"
# CacheFlush extension arm (ADR 0044): the cache setting is part of the scenario identity, so the two
# cache settings of one resolver stay distinct cells in plans, schedules and aggregates.
CACHEFLUSH_SCENARIOS = ("cacheflush-default-cache", "cacheflush-calibrated-cache", "cacheflush-calibration")
SCENARIOS = (ORIGINAL_SCENARIO, *CACHEFLUSH_SCENARIOS)
CACHEFLUSH_NS_PER_DELEGATION = 90
CACHEFLUSH_TTL_SECONDS = 86400
# Native cache knobs per resolver (ADR 0044 evidence table); units are the resolver's own.
CACHE_KNOBS = {
    "bind-9.18": ("max-cache-size",),
    "bind-9.20": ("max-cache-size",),
    "unbound": ("msg-cache-size", "rrset-cache-size"),
    "knot-6": ("cache.size-max",),
    "powerdns": ("recordcache.max_entries", "packetcache.max_entries"),
    "hickory": ("response_cache_size",),
}


@dataclass(frozen=True)
class StudyConfig:
    id: str
    seed: int
    repetitions: int


@dataclass(frozen=True)
class LabConfig:
    subnet: IPv4Network
    internal: bool


@dataclass(frozen=True)
class ResolverConfig:
    id: str
    family: str
    version: str
    image: str
    platform: str
    profiles: dict[str, dict[str, int]]


@dataclass(frozen=True)
class ExperimentConfig:
    id: str
    stage: Stage
    resolvers: tuple[str, ...]
    profiles: tuple[str, ...]
    scenario: str
    attack_qps: tuple[int, ...]
    benign_qps: int | None
    duration_seconds: int | None
    target_mode: str = "original-loopback"
    dnssec_mode: str = "unsigned"
    passes: int = 1
    # CacheFlush arm only: {"values": {resolver: {native knob: integer}}}; None for every other arm.
    cache: dict | None = None


@dataclass(frozen=True)
class ProjectConfig:
    root: Path
    study: StudyConfig
    lab: LabConfig
    data_dir: Path
    reports_dir: Path

    def paths_for(self, stage: Stage | str) -> ArtifactPaths:
        """Return stage paths without creating them; reject unknown stages."""
        stage = Stage(stage)
        return ArtifactPaths(
            raw=self.data_dir / stage / "raw",
            processed=self.data_dir / stage / "processed",
            reports=self.reports_dir / stage / "generated",
        )


def _table(value: Any, keys: set[str], name: str, *, optional: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{name}: expected a TOML table")
    if missing := keys - value.keys():
        raise ConfigError(f"{name}: missing keys: {', '.join(sorted(missing))}")
    if unknown := value.keys() - keys - (optional or set()):
        raise ConfigError(f"{name}: unknown keys: {', '.join(sorted(unknown))}")
    return value


def _read(path: Path, keys: set[str], *, optional: set[str] | None = None) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    data = _table(data, keys | {"schema_version"}, path.name, optional=optional)
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ConfigError(f"{path.name}: schema_version must be 1")
    return data


def _integer(value: Any, minimum: int, name: str) -> int:
    if type(value) is not int or value < minimum:
        raise ConfigError(f"{name}: expected an integer >= {minimum}")
    return value


def _output_path(root: Path, value: Any, name: str) -> Path:
    if not isinstance(value, str) or not value.strip() or Path(value).is_absolute():
        raise ConfigError(f"{name}: expected a relative directory inside the project")
    path = (root / value).resolve()
    if path == root or not path.is_relative_to(root):
        raise ConfigError(f"{name}: must stay inside the project and cannot be the project root")
    return path


def load_config(root: Path | str) -> ProjectConfig:
    """Load and strictly validate configs/study.toml and configs/lab.toml."""
    root = Path(root).resolve()
    study_doc = _read(root / "configs/study.toml", {"study", "artifacts"})
    study = _table(study_doc["study"], {"id", "seed", "repetitions"}, "study")
    if not isinstance(study["id"], str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", study["id"]):
        raise ConfigError("study.id: expected a lowercase, hyphenated identifier")
    study_config = StudyConfig(
        id=study["id"],
        seed=_integer(study["seed"], 0, "study.seed"),
        repetitions=_integer(study["repetitions"], 5, "study.repetitions"),
    )
    artifacts = _table(study_doc["artifacts"], {"data_dir", "reports_dir"}, "artifacts")
    data_dir = _output_path(root, artifacts["data_dir"], "artifacts.data_dir")
    reports_dir = _output_path(root, artifacts["reports_dir"], "artifacts.reports_dir")
    if data_dir.is_relative_to(reports_dir) or reports_dir.is_relative_to(data_dir):
        raise ConfigError("artifacts: data_dir and reports_dir must not overlap")

    lab_doc = _read(root / "configs/lab.toml", {"network"})
    network = _table(lab_doc["network"], {"subnet", "internal"}, "network")
    if network["internal"] is not True:
        raise ConfigError("network.internal: must be true for the isolated lab")
    if not isinstance(network["subnet"], str):
        raise ConfigError("network.subnet: expected an RFC1918 IPv4 CIDR string")
    try:
        subnet = ip_network(network["subnet"], strict=True)
    except ValueError as exc:
        raise ConfigError(f"network.subnet: {exc}") from exc
    private_ranges = [IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if not isinstance(subnet, IPv4Network) or not any(subnet.subnet_of(net) for net in private_ranges):
        raise ConfigError("network.subnet: must be entirely within an RFC1918 IPv4 range")
    if subnet.num_addresses < 16:
        raise ConfigError("network.subnet: at least 16 addresses are required for lab services")
    return ProjectConfig(root, study_config, LabConfig(subnet, True), data_dir, reports_dir)


def load_upstream_config(project: ProjectConfig) -> dict[str, str]:
    """Validate the original lab's source and immutable image pins."""
    doc = _read(project.root / "configs/upstream.toml", {"dnssim"})
    pins = _table(doc["dnssim"], {"repository", "revision", "image"}, "dnssim")
    if pins["repository"] != "https://github.com/ShaniBenAtya/dnssim.git":
        raise ConfigError("dnssim.repository: expected the proposal's upstream repository")
    if not isinstance(pins["revision"], str) or not re.fullmatch(r"[0-9a-f]{40}", pins["revision"]):
        raise ConfigError("dnssim.revision: expected a complete commit hash")
    if not isinstance(pins["image"], str) or not re.fullmatch(
        r"shanist/dnssim@sha256:[0-9a-f]{64}", pins["image"]
    ):
        raise ConfigError("dnssim.image: expected a digest-pinned published dnssim image")
    return pins


def load_resolver_config(project: ProjectConfig, resolver_id: str) -> ResolverConfig:
    """Load a named, pinned resolver and its native limit profiles."""
    if resolver_id not in SUPPORTED_RESOLVERS:
        raise ConfigError(f"resolver: supported IDs are {', '.join(SUPPORTED_RESOLVERS)}")
    doc = _read(project.root / "configs/resolvers" / f"{resolver_id}.toml", {"resolver", "profiles"})
    resolver = _table(doc["resolver"], {"id", "family", "version", "image", "platform"}, "resolver")
    family, version_pattern, repository, knob = _RESOLVERS[resolver_id]
    if resolver["id"] != resolver_id or resolver["family"] != family:
        raise ConfigError("resolver: ID and family must match the selected configuration")
    if not isinstance(resolver["version"], str) or not re.fullmatch(version_pattern, resolver["version"]):
        raise ConfigError("resolver.version: expected an exact patch version in the selected resolver branch")
    if not isinstance(resolver["image"], str) or not re.fullmatch(
        re.escape(repository) + r"@sha256:[0-9a-f]{64}", resolver["image"]
    ):
        raise ConfigError(f"resolver.image: expected a digest-pinned {repository} image")
    if resolver["platform"] != "linux/amd64":
        raise ConfigError("resolver.platform: only linux/amd64 has been validated")
    profile_names = {"default", "tightened", "relaxed"} if knob else {"default"}
    profiles = _table(doc["profiles"], profile_names, "profiles")
    if resolver_id in _SOURCE_LIMITS:
        return _source_variant_config(resolver, profiles, repository, knob, _SOURCE_LIMITS[resolver_id])
    _table(profiles["default"], set(), "profiles.default")
    if knob is None:
        return ResolverConfig(**resolver, profiles=profiles)
    for name in ("tightened", "relaxed"):
        profile = _table(profiles[name], {knob}, f"profiles.{name}")
        _integer(profile[knob], 1, f"profiles.{name}.{knob}")
    if profiles["tightened"][knob] >= profiles["relaxed"][knob]:
        raise ConfigError("profiles: tightened must be below relaxed; compare to binary default at runtime")
    return ResolverConfig(**resolver, profiles=profiles)


def _source_variant_config(
    resolver: dict, profiles: dict, repository: str, knob: str, limits: dict
) -> ResolverConfig:
    """Validate lab-built variants: one local digest-pinned image and kresd hash per profile."""
    repository = repository.removesuffix("-default")
    for name, limit in limits.items():
        hashes = {"hickory-sha256"} if resolver["family"] == "hickory" else {"kresd-sha256", "libkres-sha256"}
        keys = {"image"} | hashes | ({knob} if name != "default" else set())
        profile = _table(profiles[name], keys, f"profiles.{name}")
        if not isinstance(profile["image"], str) or not re.fullmatch(
            re.escape(repository) + r"-" + name + r"@sha256:[0-9a-f]{64}", profile["image"]
        ):
            raise ConfigError(f"profiles.{name}.image: expected a pinned {repository}-{name} lab image")
        for hash_key in ("hickory-sha256",) if resolver["family"] == "hickory" else ("kresd-sha256",):
            if not isinstance(profile[hash_key], str) or not re.fullmatch(r"[0-9a-f]{64}", profile[hash_key]):
                raise ConfigError(f"profiles.{name}.{hash_key}: expected a SHA-256 digest")
        if name != "default":
            _integer(profile[knob], 1, f"profiles.{name}.{knob}")
            if profile[knob] != limit:
                raise ConfigError(f"profiles.{name}.{knob}: expected the documented ratio value {limit}")
    if resolver["image"] != profiles["default"]["image"]:
        raise ConfigError("resolver.image: must equal the source-default profile image")
    return ResolverConfig(**resolver, profiles=profiles)


def _selection(value: Any, allowed: tuple[str, ...], name: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) or item not in allowed for item in value)
        or len(value) != len(set(value))
    ):
        raise ConfigError(f"{name}: expected a nonempty unique selection from {', '.join(allowed)}")
    return tuple(value)


def load_experiment_config(project: ProjectConfig, experiment_id: str) -> ExperimentConfig:
    """Load a draft campaign selection; missing calibration stays explicitly unknown."""
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", experiment_id):
        raise ConfigError("experiment: expected a lowercase hyphenated ID")
    doc = _read(
        project.root / "configs/experiments" / f"{experiment_id}.toml",
        {"experiment", "workload"},
        optional={"cache"},
    )
    exp = _table(
        doc["experiment"],
        {"id", "stage", "resolvers", "profiles", "scenario"},
        "experiment",
        optional={"target_mode", "dnssec_mode"},
    )
    mode = exp.get("target_mode", "original-loopback")
    target_policy(project, mode)
    dnssec = exp.get("dnssec_mode", "unsigned")
    dnssec_policy(dnssec)
    if exp["id"] != experiment_id:
        raise ConfigError("experiment.id: must match the selected configuration")
    if exp["stage"] not in ("pilot", "study"):
        raise ConfigError("experiment.stage: expected pilot or study; smoke is not a campaign")
    if exp["scenario"] not in SCENARIOS:
        raise ConfigError(f"experiment.scenario: expected one of {', '.join(SCENARIOS)}")
    workload = doc["workload"]
    if not isinstance(workload, dict):
        raise ConfigError("workload: expected a TOML table")
    if unknown := workload.keys() - {"attack_qps", "benign_qps", "duration_seconds", "passes"}:
        raise ConfigError(f"workload: unknown keys: {', '.join(sorted(unknown))}")
    attack = workload.get("attack_qps", [])
    if not isinstance(attack, list) or ("attack_qps" in workload and not attack):
        raise ConfigError("workload.attack_qps: expected a nonempty list when supplied")
    for rate in attack:
        _integer(rate, 1, "workload.attack_qps")
    if len(attack) != len(set(attack)):
        raise ConfigError("workload.attack_qps: rates must be unique")
    benign = workload.get("benign_qps")
    duration = workload.get("duration_seconds")
    if benign is not None:
        _integer(benign, 1, "workload.benign_qps")
        if any(rate <= benign for rate in attack):
            raise ConfigError("workload: every attack rate must exceed the benign rate")
    if duration is not None:
        _integer(duration, 1, "workload.duration_seconds")
    passes = workload.get("passes", 1)
    _integer(passes, 1, "workload.passes")
    if passes > 6 or (passes > 1 and duration is None):
        raise ConfigError("workload.passes: expected 1..6 and an explicit duration for multi-pass runs")
    cache = _cache_section(doc.get("cache"), exp)
    return ExperimentConfig(
        experiment_id,
        Stage(exp["stage"]),
        _selection(exp["resolvers"], SUPPORTED_RESOLVERS, "experiment.resolvers"),
        _selection(exp["profiles"], ("default", "tightened", "relaxed"), "experiment.profiles"),
        exp["scenario"],
        tuple(attack),
        benign,
        duration,
        mode,
        dnssec,
        passes,
        cache,
    )


def _cache_section(section: Any, exp: dict) -> dict | None:
    """CacheFlush arm: validate the declared per-resolver native cache values against the scenario."""
    scenario = exp["scenario"]
    if scenario == ORIGINAL_SCENARIO:
        if section is not None:
            raise ConfigError("cache: only the CacheFlush scenarios declare a cache section")
        return None
    if exp.get("dnssec_mode", "unsigned") != "unsigned":
        raise ConfigError("cache: the CacheFlush arm is unsigned only (ADR 0044)")
    if scenario in ("cacheflush-default-cache", "cacheflush-calibration"):
        # Calibration runs receive their candidate sizes from the control-only search driver.
        if section is not None:
            raise ConfigError("cache: this scenario must leave every cache knob unset in the recipe")
        return {"values": {}}
    table = _table(section, {"values"}, "cache")
    values = table["values"]
    if not isinstance(values, dict) or not values:
        raise ConfigError("cache.values: expected one table of native knob values per resolver")
    if scenario == "cacheflush-calibrated-cache" and set(values) != set(exp["resolvers"]):
        raise ConfigError("cache.values: every resolver of a calibrated recipe needs its own native values")
    for resolver, knobs in values.items():
        if resolver not in CACHE_KNOBS:
            raise ConfigError(f"cache.values.{resolver}: no native cache knob is defined for this resolver")
        knobs = _table(knobs, set(CACHE_KNOBS[resolver]), f"cache.values.{resolver}")
        for knob, value in knobs.items():
            _integer(value, 1, f"cache.values.{resolver}.{knob}")
    return {"values": {r: dict(k) for r, k in values.items()}}


def dnssec_policy(mode: str) -> dict:
    if mode not in DNSSEC_MODES:
        raise ConfigError("experiment.dnssec_mode: expected unsigned or owned-signed")
    return {"mode": mode}


def target_policy(project: ProjectConfig, mode: str) -> dict:
    """Keep the historical target default; the opt-in sink is a fixed lab-owned address."""
    if mode not in TARGET_MODES:
        raise ConfigError(f"experiment.target_mode: expected one of {', '.join(TARGET_MODES)}")
    sink = str(project.lab.subnet[6]) if mode == "isolated-sink" else None
    return {
        "mode": mode,
        "original_address": "127.0.0.89",
        "effective_address": sink or "127.0.0.89",
        "sink_address": sink,
    }
