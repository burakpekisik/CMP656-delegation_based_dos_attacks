"""Original workload structure, phase isolation, provenance and no-overwrite materialization."""

import json
import re
import subprocess
from pathlib import Path

import pytest

from dns_mitigation_lab.cli import main
from dns_mitigation_lab.config import load_config, load_experiment_config, load_upstream_config
from dns_mitigation_lab.experiments.planning import build_plan
from dns_mitigation_lab.workloads.dnssim import (
    INPUTS,
    WorkloadError,
    adapt_inputs,
    materialize,
    verified_inputs,
)


@pytest.fixture
def inputs() -> dict[str, bytes]:
    return dict(
        zip(
            INPUTS,
            [
                b"b0.home.lan. A\nb1.home.lan. A\nb0.home.lan. A\n",
                b"attack0.home.lan. A\nattack1.home.lan. A\nattack0.home.lan. A\n",
                (
                    b"$ORIGIN home.lan.\n$TTL 86400\n"
                    b"ns1 IN A 127.0.0.200\nfirewall IN A 127.0.0.207\n"
                    b"attack0 IN NS ns0.fake0.fake0.\nattack0 IN NS ns1.fake1.fake0.\n"
                    b"attack1 IN NS ns0.fake0.fake1.\nattack1 IN NS ns1.fake1.fake1.\n"
                    b"* IN A 127.0.0.212\n"
                ),
                b"a.root-servers.net. IN A 127.0.0.2\nns1.home.lan. IN A 127.0.0.200\n* IN A 127.0.0.89\n",
                b"# original query generator provenance\n",
                b"# original referral generator provenance\n",
            ],
            strict=True,
        )
    )


def phase(kind: str = "loaded", attempt: str = "a") -> dict:
    run_id = f"p{attempt * 32}-u000001-{'l' if kind == 'loaded' else 'b'}"
    return {
        "run_id": run_id,
        "phase": kind,
        "status": "planned",
        "benign_namespace": "b-" + run_id,
        "attack_namespace": "a-" + run_id if kind == "loaded" else None,
    }


def adapt(inputs, selected=None):
    return adapt_inputs(inputs, selected or phase(), "172.30.56.2", "172.30.56.3")


def test_query_sequence_and_multiplicity_survive_namespacing(inputs):
    selected = phase()
    files, metadata = adapt(inputs, selected)
    for filename, source, token in [
        ("benign.txt", INPUTS[0], selected["benign_namespace"]),
        ("attack.txt", INPUTS[1], selected["attack_namespace"]),
    ]:
        assert files[filename].replace(f".{token}.home.lan.", ".home.lan.") == inputs[source].decode()
    assert metadata["benign"] == {"queries": 3, "unique_names": 2, "expected_a": "127.0.0.212"}
    assert metadata["attack"] == {"queries": 3, "unique_names": 2}


def test_each_attack_query_has_same_fanout_and_namespaced_targets(inputs):
    selected = phase()
    files, metadata = adapt(inputs, selected)
    lines = [line.split() for line in files["authority.zone"].splitlines() if " IN NS " in line]
    owners = {row[0] for row in lines}
    assert owners == {row.split()[0] for row in files["attack.txt"].splitlines()}
    assert all(sum(row[0] == owner for row in lines) == 2 for owner in owners)
    assert all(row[-1].endswith(f"-{selected['attack_namespace']}.") for row in lines)
    assert metadata["referrals"]["records"] == 4
    assert metadata["referrals"]["per_owner"] == 2


def test_namespace_sets_do_not_overlap_across_streams_phases_or_attempts(inputs):
    previous = set()
    for selected in (phase(), phase("idle-baseline"), phase(attempt="b")):
        files, _ = adapt(inputs, selected)
        names = {row.split()[0] for name in ("benign.txt", "attack.txt") for row in files[name].splitlines()}
        targets = {row.split()[-1] for row in files["authority.zone"].splitlines() if " IN NS " in row}
        assert names.isdisjoint(targets)
        assert (names | targets).isdisjoint(previous)
        for name in names | targets:
            assert len(name) <= 253
            assert all(re.fullmatch(r"[a-z0-9-]{1,63}", label) for label in name.rstrip(".").split("."))
        previous |= names | targets


def test_idle_has_no_attack_queries_but_preserves_zone_fanout_and_benign_distribution(inputs):
    idle, idle_metadata = adapt(inputs, phase("idle-baseline"))
    loaded, loaded_metadata = adapt(inputs)
    assert idle["attack.txt"] == ""
    assert idle_metadata["attack"] == {"queries": 0, "unique_names": 0}
    assert idle_metadata["benign"] == loaded_metadata["benign"]
    assert idle_metadata["referrals"]["records"] == loaded_metadata["referrals"]["records"] == 4


def test_only_lab_server_addresses_are_remapped_and_benign_wildcard_is_scoped(inputs):
    files, _ = adapt(inputs)
    assert "ns1 IN A 172.30.56.3" in files["authority.zone"]
    assert "firewall IN A 127.0.0.207" in files["authority.zone"]
    assert f"*.{phase()['benign_namespace']} IN A 127.0.0.212" in files["authority.zone"]
    assert "\n* IN A" not in files["authority.zone"]
    assert "a.root-servers.net. IN A 172.30.56.2" in files["root.zone"]
    assert "* IN A 127.0.0.89" in files["root.zone"]


@pytest.mark.parametrize(
    "old,new",
    [
        ("$ORIGIN home.lan.", "$ORIGIN other.lan."),
        ("* IN A 127.0.0.212", ""),
        ("* IN A 127.0.0.212", "* IN A 127.0.0.212\n* IN A 127.0.0.213"),
        ("ns0.fake0.fake0.", "ns0.fake1.fake0."),
        ("ns1.fake1.fake0.", "ns0.fake0.fake0."),
        ("attack1 IN NS ns1.fake1.fake1.\n", ""),
        ("attack1", "attack9"),
    ],
)
def test_ambiguous_changed_or_inconsistent_zone_cannot_silently_become_a_workload(inputs, old, new):
    inputs[INPUTS[2]] = inputs[INPUTS[2]].replace(old.encode(), new.encode())
    with pytest.raises(WorkloadError):
        adapt(inputs)


@pytest.mark.parametrize("value", [b"", b"b0.home.lan. AAAA\n", b"b0.example. A\n", b"b0.home.lan. A\n\n"])
def test_unexpected_query_shape_fails_closed(inputs, value):
    inputs[INPUTS[0]] = value
    with pytest.raises(WorkloadError, match="query format"):
        adapt(inputs)


def test_modified_phase_namespace_is_rejected(inputs):
    selected = phase() | {"benign_namespace": "arbitrary"}
    with pytest.raises(WorkloadError, match="namespaces"):
        adapt(inputs, selected)


@pytest.fixture
def planned(project: Path, inputs, monkeypatch) -> tuple[dict, Path, str]:
    config = load_config(project)
    output = build_plan(config, load_experiment_config(config, "delegation-cost"))
    run_id = next(u["phases"][1]["run_id"] for u in output["schedule"] if u["profile_supported"])
    path = project / "plan.json"
    path.write_text(json.dumps(output))
    monkeypatch.setattr("dns_mitigation_lab.workloads.dnssim.verified_inputs", lambda _: inputs)
    return output, path, run_id


def test_materialization_is_hashed_and_never_overwrites_existing_bundle(project, planned):
    import hashlib

    output, path, run_id = planned
    bundle = materialize(load_config(project), path, run_id)
    manifest = json.loads((bundle / "manifest.json").read_text())
    assert manifest["status"] == "materialized"
    assert manifest["upstream"] == output["upstream"]
    assert not manifest["execution_ready"]
    assert manifest["validation"]["traffic"] == "not-generated"
    assert manifest["plan_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    for name, digest in manifest["files_sha256"].items():
        assert hashlib.sha256((bundle / name).read_bytes()).hexdigest() == digest
    before = {p.name: p.read_bytes() for p in bundle.iterdir()}
    with pytest.raises(WorkloadError):
        materialize(load_config(project), path, run_id)
    assert before == {p.name: p.read_bytes() for p in bundle.iterdir()}


def test_plan_input_drift_is_rejected_before_creating_bundle(project, planned):
    _, path, run_id = planned
    study = project / "configs/study.toml"
    study.write_text(study.read_text() + "\n# changed after planning\n")
    with pytest.raises(WorkloadError, match="changed"):
        materialize(load_config(project), path, run_id)
    assert not (project / ".tmp/workloads").exists()


def test_plan_cannot_claim_unsupported_native_profile_is_supported(project, planned):
    output, path, _ = planned
    unit = next(u for u in output["schedule"] if not u["profile_supported"])
    unit["profile_supported"] = True
    path.write_text(json.dumps(output))
    with pytest.raises(WorkloadError, match="native resolver/profile"):
        materialize(load_config(project), path, unit["phases"][1]["run_id"])


def test_wrong_upstream_pin_is_rejected(project, planned):
    output, path, run_id = planned
    output["upstream"]["revision"] = "0" * 40
    path.write_text(json.dumps(output))
    with pytest.raises(WorkloadError, match="upstream pin"):
        materialize(load_config(project), path, run_id)


def test_malformed_resolver_table_is_rejected_without_attribute_error(project, planned):
    output, path, run_id = planned
    output["resolvers"] = []
    path.write_text(json.dumps(output))
    with pytest.raises(WorkloadError, match="schema"):
        materialize(load_config(project), path, run_id)


def test_unknown_run_id_cannot_create_workload(project, planned):
    _, path, _ = planned
    with pytest.raises(WorkloadError, match="exactly one"):
        materialize(load_config(project), path, phase()["run_id"])


def test_output_cannot_escape_project(project, planned, tmp_path_factory):
    _, path, run_id = planned
    outside = tmp_path_factory.mktemp("outside") / "bundle"
    with pytest.raises(WorkloadError, match="inside the project"):
        materialize(load_config(project), path, run_id, outside)
    assert not outside.exists()


def test_interrupted_write_does_not_leave_a_completed_manifest(project, planned, monkeypatch):
    _, path, run_id = planned
    write = Path.write_text

    def failing_write(self, data, *args, **kwargs):
        if self.name == "authority.zone":
            raise OSError("simulated write failure")
        return write(self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", failing_write)
    with pytest.raises(WorkloadError, match="write failure"):
        materialize(load_config(project), path, run_id)
    assert not (project / ".tmp/workloads" / run_id / "manifest.json").exists()


@pytest.mark.parametrize("dirty,revision", [(" M changed", None), ("", "0" * 40)])
def test_checkout_verification_rejects_dirty_or_unpinned_source(project, monkeypatch, dirty, revision):
    pin = revision or load_upstream_config(load_config(project))["revision"]

    def run(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, pin if command[-1] == "HEAD" else dirty, "")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(WorkloadError, match="clean"):
        verified_inputs(load_config(project))


def test_cli_materializes_without_docker_or_dns_traffic(project, planned, monkeypatch, capsys):
    _, path, run_id = planned

    def forbidden(*args, **kwargs):
        pytest.fail("Materialization must not launch containers or traffic")

    monkeypatch.setattr(subprocess, "run", forbidden)
    assert (
        main(["workload", "materialize", "--root", str(project), "--plan", str(path), "--run-id", run_id])
        == 0
    )
    assert Path(json.loads(capsys.readouterr().out)["bundle"]).is_dir()


def test_malformed_plan_reports_error_without_traceback(project, capsys):
    path = project / "broken.json"
    path.write_text("{not JSON")
    assert (
        main(["workload", "materialize", "--root", str(project), "--plan", str(path), "--run-id", "bad"]) == 2
    )
    output = capsys.readouterr()
    assert "Workload error:" in output.err
    assert "Traceback" not in output.err
    assert not output.out


def test_multi_pass_replays_original_rows_in_disjoint_fresh_namespaces(inputs):
    selected = {**phase(), "passes": 3, "benign_qps": 1, "duration_seconds": 3}
    files, metadata = adapt(inputs, selected)
    base = selected["attack_namespace"]
    attack = files["attack.txt"].splitlines()
    assert len(attack) == 9 and metadata["attack"] == {"queries": 9, "unique_names": 6}
    for k in range(3):
        chunk = attack[3 * k : 3 * k + 3]
        assert all(f".{base}-p{k}.home.lan." in row for row in chunk)
        original = [row.replace(f".{base}-p{k}.home.lan.", ".home.lan.") for row in chunk]
        assert original == inputs[INPUTS[1]].decode().splitlines()
    targets = {row.split()[-1] for row in files["authority.zone"].splitlines() if " IN NS " in row}
    assert len(targets) == 12 and all(any(t.endswith(f"-{base}-p{k}.") for k in range(3)) for t in targets)
    benign = files["benign.txt"].splitlines()
    benign_base = selected["benign_namespace"]
    assert len(benign) == 3 and metadata["benign"]["queries"] == 3
    assert [f".{benign_base}-p{k}.home.lan." in row for k, row in enumerate(benign)] == [True] * 3
    wildcards = [r for r in files["authority.zone"].splitlines() if r.startswith("*.")]
    assert len(wildcards) == 3 and metadata["referrals"]["pass_namespaces"][2] == f"{base}-p2"
    assert metadata["referrals"]["records"] == 12  # served NS records across all passes


def test_single_pass_and_invalid_pass_counts(inputs):
    single, _ = adapt(inputs, phase())
    assert ".-p" not in single["attack.txt"] and "-p0" not in single["attack.txt"]
    with pytest.raises(WorkloadError):
        adapt(inputs, {**phase(), "passes": 7, "benign_qps": 1, "duration_seconds": 7})
    with pytest.raises(WorkloadError, match="evenly"):
        adapt(inputs, {**phase(), "passes": 2, "benign_qps": 1, "duration_seconds": 3})
