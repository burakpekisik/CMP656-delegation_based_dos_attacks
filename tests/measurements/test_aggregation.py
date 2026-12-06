"""Run-level inference preserves failed clients, missing tails and scientific repetition counts."""

import copy
import csv
import io

import pytest

from dns_mitigation_lab.experiments.aggregation import csv_pairs
from dns_mitigation_lab.measurements.aggregation import (
    aggregate_cells,
    paired_metrics,
    percentile,
    phase_metrics,
)


def test_all_failed_clients_have_zero_success_and_missing_conditional_latency(synthetic_metric_phase):
    metrics = phase_metrics(synthetic_metric_phase(latencies=[]))
    assert metrics["benign_success_rate"] == 0 and metrics["benign_failed"] == 50
    assert metrics["valid_latency_p50_seconds"] is None and metrics["valid_latency_p95_seconds"] is None


@pytest.mark.parametrize("count", [19, 20])
def test_descriptive_p95_requires_twenty_successes(synthetic_metric_phase, count):
    phase = synthetic_metric_phase(latencies=[i / 1000 for i in range(1, count + 1)])
    metrics = phase_metrics(phase)
    assert metrics["valid_latency_p95_seconds"] == (0.019 if count == 20 else None)
    assert metrics["benign_failed"] == 50 - count
    assert percentile([1.0, 2.0, 3.0, 4.0], 0.5) == 2.0


def test_inconsistent_failure_denominators_are_rejected(synthetic_metric_phase):
    phase = synthetic_metric_phase()
    phase["client"]["failures"]["timeout"] = 1
    with pytest.raises(ValueError, match="denominators"):
        phase_metrics(phase)


def pair(factory, repetition=1):
    unit = {
        "sequence": repetition - 1,
        "mode": "unsigned",
        "resolver": "synthetic",
        "profile": "default",
        "repetition": repetition,
        "pair_id": "synthetic-" + str(repetition),
    }
    return paired_metrics(
        {"raw_run_id": unit["pair_id"], "phases": [factory("idle-baseline"), factory("loaded")]}, unit
    )


def test_cell_summary_uses_equal_run_weight_instead_of_pooling_queries(synthetic_metric_phase):
    first, second = pair(synthetic_metric_phase), pair(synthetic_metric_phase, 2)
    first["loaded"]["benign_success_rate"] = 0.1
    second["loaded"]["benign_success_rate"] = 0.9
    first["loaded"]["benign_sent"], second["loaded"]["benign_sent"] = 10, 1000
    cell = {"mode": "unsigned", "resolver": "synthetic", "profile": "default"}
    result = aggregate_cells([first, second], [cell], 5)[0]
    assert result["summaries"]["loaded"]["benign_success_rate"]["median"] == 0.5
    assert result["missing_repetitions"] == [3, 4, 5] and result["status"] == "incomplete"


def test_duplicate_repetitions_cannot_complete_a_cell(synthetic_metric_phase):
    row = pair(synthetic_metric_phase)
    cell = {"mode": "unsigned", "resolver": "synthetic", "profile": "default"}
    with pytest.raises(ValueError, match="duplicate"):
        aggregate_cells([row, copy.deepcopy(row)], [cell], 5)


def test_five_distinct_runs_complete_a_cell_without_inventing_missing_latency(synthetic_metric_phase):
    rows = [pair(synthetic_metric_phase, repetition) for repetition in range(1, 6)]
    for row in rows:
        row["loaded"]["valid_latency_p95_seconds"] = None
    cell = {"mode": "unsigned", "resolver": "synthetic", "profile": "default"}
    result = aggregate_cells(rows, [cell], 5)[0]
    assert result["status"] == "complete" and result["missing_repetitions"] == []
    latency = result["summaries"]["loaded"]["valid_latency_p95_seconds"]
    assert latency["median"] is None and latency["runs_missing"] == 5


def test_paired_missing_latency_and_csv_zero_are_distinct(synthetic_metric_phase):
    row = pair(synthetic_metric_phase)
    row["loaded"]["valid_latency_p50_seconds"] = None
    row["loaded"]["benign_success_rate"] = 0
    records = list(csv.DictReader(io.StringIO(csv_pairs([row]))))
    assert records[1]["valid_latency_p50_seconds"] == "" and records[1]["benign_success_rate"] == "0"
    baseline = synthetic_metric_phase("idle-baseline", latencies=[])
    loaded = synthetic_metric_phase("loaded", latencies=[0.01] * 50)
    assert (
        paired_metrics({"raw_run_id": "synthetic", "phases": [baseline, loaded]}, row)[
            "loaded_minus_baseline"
        ]["valid_latency_p50_seconds"]
        is None
    )
