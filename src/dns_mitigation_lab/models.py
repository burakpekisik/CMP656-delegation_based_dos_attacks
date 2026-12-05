"""Shared stage identifiers and artifact locations; no filesystem side effects."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class Stage(StrEnum):
    SMOKE = "smoke"
    PILOT = "pilot"
    STUDY = "study"


@dataclass(frozen=True)
class ArtifactPaths:
    raw: Path
    processed: Path
    reports: Path
