"""Explicit multi-pass bounds never broaden the single-pass limits."""

import pytest

from dns_mitigation_lab.measurements.amplification import namespace
from dns_mitigation_lab.workloads.pacing import stream_limit


def test_sixty_second_window_requires_the_explicit_passes_parameter():
    with pytest.raises(ValueError):
        stream_limit("attack", 1000, 60, calibration=True)
    assert stream_limit("attack", 1000, 60, calibration=True, passes=6) == 4000
    assert stream_limit("benign", 5, 60, calibration=True, passes=6) == 64
    with pytest.raises(ValueError):
        stream_limit("attack", 1000, 60, calibration=True, passes=5)
    with pytest.raises(ValueError):
        stream_limit("attack", 1000, 61, calibration=True, passes=6)
    assert stream_limit("attack", 1000, 10, calibration=True) == 4000


def test_pass_suffixed_namespaces_are_tagged_and_other_names_stay_untagged():
    assert namespace("attack3.a-run-p4.home.lan.", "b-run", "a-run") == "attack"
    assert namespace("ns0.fake0.fake1-a-run-p5.", "b-run", "a-run") == "attack"
    assert namespace("b7.b-run-p2.home.lan.", "b-run", "a-run") == "benign"
    assert namespace("a-run-p2-other.", "b-run", "a-run") == "untagged"
