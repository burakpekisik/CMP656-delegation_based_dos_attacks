"""Diagnostic corruption and failed cleanup cannot be reused as a measured signed derivation."""

import json

import pytest

from dns_mitigation_lab.workloads.dnssec import verify_signed_zones


@pytest.mark.parametrize("change", ["diagnostic", "bogus", "failed", "cleanup", "image"])
def test_measured_signing_rejects_diagnostic_or_incomplete_derivation_before_loading_keys(tmp_path, change):
    state = {
        "status": "completed",
        "tool_container_cleanup": "completed",
        "diagnostic_control": False,
        "bogus_control": None,
        "image": "fixture@sha256:original",
    }
    if change == "diagnostic":
        state["diagnostic_control"] = True
    elif change == "bogus":
        state["bogus_control"] = "additional corrupted owner"
    elif change == "failed":
        state["status"] = "failed"
    elif change == "cleanup":
        state["tool_container_cleanup"] = "failed"
    elif change == "image":
        state["image"] = "unrelated:latest"
    (tmp_path / "signing-manifest.json").write_text(json.dumps(state))
    with pytest.raises(ValueError, match="uncorrupted"):
        verify_signed_zones(tmp_path, {"upstream": {"image": "fixture@sha256:original"}})
