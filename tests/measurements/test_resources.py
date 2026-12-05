"""Cgroup counter units, role separation, discontinuities and sampler failure preservation."""

import json
import time

import pytest

from dns_mitigation_lab.lab.smoke import LabError
from dns_mitigation_lab.measurements.resources import Engine, ResourceSampler, summarize, values


def raw(stamp=1, cpu=500_000_000, memory=1024):
    return {
        "read": f"2026-12-05T00:00:{stamp:02d}Z",
        "cpu_stats": {"cpu_usage": {"total_usage": cpu}},
        "memory_stats": {"usage": memory},
    }


def write(path, rows):
    path.write_text("".join(json.dumps({"role": role, "raw": data}) + "\n" for role, data in rows))


def test_raw_cpu_nanoseconds_and_sampled_memory_remain_separate_per_role(tmp_path):
    path = tmp_path / "resources.jsonl"
    write(
        path,
        [
            ("resolver", raw()),
            ("attack-client", raw(cpu=0, memory=9999)),
            ("resolver", raw(3, 2_000_000_000, 2048)),
            ("attack-client", raw(3, 100_000_000, 9000)),
        ],
    )
    result = summarize(path, {"resolver", "attack-client"})
    assert result["resolver"]["observation_cpu_seconds"] == 1.5
    assert result["resolver"]["observation_seconds"] == 2
    assert result["resolver"]["sampled_max_memory_usage_bytes"] == 2048
    assert result["attack-client"]["observation_cpu_seconds"] == 0.1
    assert result["attack-client"]["sampled_max_memory_usage_bytes"] == 9999


@pytest.mark.parametrize("second", [raw(0), raw(2, 1), raw(1, 700_000_000), raw(1)])
def test_reset_clock_counter_and_empty_intervals_are_not_valid_measurements(tmp_path, second):
    path = tmp_path / "resources.jsonl"
    write(path, [("resolver", raw()), ("resolver", second)])
    with pytest.raises(LabError):
        summarize(path, {"resolver"})


def test_missing_or_invalid_resource_fields_are_not_zero():
    for data in ({}, raw(cpu=True), raw(memory=-1), {**raw(), "read": "2026-12-05T00:00:01"}):
        with pytest.raises(LabError):
            values(data)
    with pytest.raises(LabError, match="local Docker Unix"):
        Engine("tcp://remote:2375")
    with pytest.raises(LabError, match="complete inspected"):
        Engine("unix:///fixture.sock").sample("short-id")


class FakeEngine:
    def __init__(self):
        self.calls = {}
        self.fail = False

    def get(self, path, **kwargs):
        return {"Version": "fixture"}

    def sample(self, identifier):
        if self.fail:
            raise LabError("Simulated stats failure")
        self.calls[identifier] = self.calls.get(identifier, 0) + 1
        return raw(self.calls[identifier], self.calls[identifier] * 10_000_000)


def test_sampler_brackets_every_role_and_closes_raw_file(tmp_path):
    path = tmp_path / "resources.jsonl"
    sampler = ResourceSampler({"resolver": {"Id": "r"}, "client": {"Id": "c"}}, path, engine=FakeEngine())
    sampler.start()
    result = sampler.stop()
    assert set(result["roles"]) == {"resolver", "client"}
    assert all(r["samples"] == 2 for r in result["roles"].values())
    assert sampler.file.closed and not sampler.thread.is_alive()
    assert json.loads(path.with_suffix(".engine.json").read_text())["containers"]["resolver"] == "r"


def test_background_sample_failure_is_retained_and_never_summarized_as_zero(tmp_path):
    engine = FakeEngine()
    path = tmp_path / "resources.jsonl"
    sampler = ResourceSampler({"resolver": {"Id": "r"}}, path, engine=engine, interval=0.01)
    sampler.start()
    engine.fail = True
    deadline = time.monotonic() + 2
    while sampler.error is None:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    with pytest.raises(LabError, match="stats failure"):
        sampler.stop()
    assert sampler.file.closed
    assert any(json.loads(line).get("kind") == "sample-error" for line in path.read_text().splitlines())


def test_failed_metadata_setup_does_not_start_new_statistics_work_during_cleanup(tmp_path):
    class FailedMetadata(FakeEngine):
        def get(self, path, **kwargs):
            assert kwargs["timeout"] == 15
            raise LabError("Metadata unavailable before load")

    engine = FailedMetadata()
    sampler = ResourceSampler({"resolver": {"Id": "r"}}, tmp_path / "resources.jsonl", engine=engine)
    with pytest.raises(LabError, match="Metadata unavailable"):
        sampler.start()
    with pytest.raises(LabError, match="initial snapshot"):
        sampler.stop()
    assert engine.calls == {} and sampler.file is None
    assert not sampler.output.exists()


def test_metadata_preparation_is_once_only_and_starts_no_samples(tmp_path):
    class TracedEngine(FakeEngine):
        def __init__(self):
            super().__init__()
            self.requests = []

        def get(self, path, **kwargs):
            self.requests.append(path)
            return super().get(path, **kwargs)

    engine = TracedEngine()
    sampler = ResourceSampler({"resolver": {"Id": "r"}}, tmp_path / "resources.jsonl", engine=engine)
    sampler.prepare()
    original = sampler.output.with_suffix(".engine.json").read_bytes()
    assert sampler.file is None and sampler.thread is None and engine.calls == {}
    sampler.prepare()
    sampler.start()
    sampler.stop()
    assert engine.requests == ["/info", "/version"]
    assert sampler.output.with_suffix(".engine.json").read_bytes() == original
