"""Verify immutable prepared workload bytes without depending on the live lab lifecycle."""

import hashlib
import json
from pathlib import Path


def verify_bundle(bundle: Path) -> dict:
    manifest = json.loads((bundle / "manifest.json").read_text())
    if manifest.get("status") != "materialized" or set(manifest.get("files_sha256", {})) != {
        "benign.txt",
        "attack.txt",
        "root.zone",
        "authority.zone",
    }:
        raise ValueError("Materialized bundle is incomplete")
    for name, expected in manifest["files_sha256"].items():
        if hashlib.sha256((bundle / name).read_bytes()).hexdigest() != expected:
            raise ValueError("Materialized bundle hash mismatch")
    return manifest
