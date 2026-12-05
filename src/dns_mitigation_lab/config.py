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


def _table(value: Any, keys: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{name}: expected a TOML table")
    if missing := keys - value.keys():
        raise ConfigError(f"{name}: missing keys: {', '.join(sorted(missing))}")
    if unknown := value.keys() - keys:
        raise ConfigError(f"{name}: unknown keys: {', '.join(sorted(unknown))}")
    return value


def _read(path: Path, keys: set[str]) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    data = _table(data, keys | {"schema_version"}, path.name)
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
    if not re.fullmatch(r"bind-9\.(18|20)", resolver_id):
        raise ConfigError("resolver: supported IDs are bind-9.18 and bind-9.20")
    doc = _read(project.root / "configs/resolvers" / f"{resolver_id}.toml", {"resolver", "profiles"})
    resolver = _table(doc["resolver"], {"id", "family", "version", "image", "platform"}, "resolver")
    if resolver["id"] != resolver_id or resolver["family"] != "bind":
        raise ConfigError("resolver: ID and family must match the selected BIND configuration")
    if not isinstance(resolver["version"], str) or not re.fullmatch(
        re.escape(resolver_id.removeprefix("bind-")) + r"\.\d+", resolver["version"]
    ):
        raise ConfigError("resolver.version: expected an exact patch version in the selected BIND branch")
    if not isinstance(resolver["image"], str) or not re.fullmatch(
        r"internetsystemsconsortium/bind9@sha256:[0-9a-f]{64}", resolver["image"]
    ):
        raise ConfigError("resolver.image: expected a digest-pinned ISC BIND image")
    if resolver["platform"] != "linux/amd64":
        raise ConfigError("resolver.platform: only linux/amd64 has been validated")
    profiles = _table(doc["profiles"], {"default", "tightened", "relaxed"}, "profiles")
    _table(profiles["default"], set(), "profiles.default")
    for name in ("tightened", "relaxed"):
        profile = _table(profiles[name], {"max-recursion-queries"}, f"profiles.{name}")
        _integer(profile["max-recursion-queries"], 1, f"profiles.{name}.max-recursion-queries")
    if profiles["tightened"]["max-recursion-queries"] >= profiles["relaxed"]["max-recursion-queries"]:
        raise ConfigError("profiles: tightened must be below relaxed; compare to binary default at runtime")
    return ResolverConfig(**resolver, profiles=profiles)
