"""Retain source identity before package submodules load into a long-lived interpreter."""

import hashlib
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_SOURCE_AT_IMPORT: dict[str, str] | None = None


def source_inventory() -> dict[str, str]:
    inventory = {}
    for path in sorted(_ROOT.rglob("*.py")):
        with path.open("rb") as file:
            inventory[str(path.relative_to(_ROOT))] = hashlib.file_digest(file, "sha256").hexdigest()
    return inventory


def initialize() -> None:
    """Called once by package initialization, before the analysis/measurement imports."""
    global _SOURCE_AT_IMPORT
    if _SOURCE_AT_IMPORT is None:
        _SOURCE_AT_IMPORT = source_inventory()


def checked_source_inventory() -> dict[str, str]:
    current = source_inventory()
    if _SOURCE_AT_IMPORT is None or current != _SOURCE_AT_IMPORT:
        raise ValueError(
            "Parser sources changed since package import; restart with a fresh Python interpreter"
        )
    return current
