"""Temporary project configuration shared by behavior tests."""

from pathlib import Path
from shutil import copytree

import pytest


@pytest.fixture
def project(tmp_path: Path) -> Path:
    copytree(Path(__file__).resolve().parents[1] / "configs", tmp_path / "configs")
    return tmp_path


@pytest.fixture
def synthetic_metric_phase():
    """Small invented inputs for summary tests, never published as measured lab results."""

    def build(name="loaded", *, sent=50, latencies=None):
        latencies = [0.001] * sent if latencies is None else latencies
        valid = len(latencies)
        return {
            "phase": name,
            "client": {
                "sent": sent,
                "valid_expected_answers": valid,
                "valid_answer_success_rate": valid / sent,
                "samples": [{"client_latency_seconds": v} for v in latencies],
                "failures": {"timeout": sent - valid},
            },
            "resources": {
                "roles": {
                    "resolver": {
                        "observation_cpu_seconds": 2.0,
                        "observation_seconds": 12.0,
                        "sampled_max_memory_usage_bytes": 1000,
                    }
                }
            },
            "calibration": {
                "roles": {
                    "resolver": {
                        "cpu_seconds": 1.0,
                        "cpu_fraction": 0.1,
                        "coverage_fraction": 0.9,
                        "sampled_max_memory_usage_bytes": 900,
                    }
                }
            },
            "amplification": {
                "incoming": {"attack": {"queries": 0 if name == "idle-baseline" else 10000}},
                "expansion": {
                    "tagged_upstream_dns_queries_per_attack_input": None if name == "idle-baseline" else 2.0
                },
                "coverage": {"issues": []},
            },
            "native": {"native_limits": {"synthetic-budget": {"value": 50}}},
        }

    return build
