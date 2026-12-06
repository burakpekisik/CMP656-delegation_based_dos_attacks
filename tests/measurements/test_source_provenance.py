"""A long-lived imported parser cannot silently acquire the identity of later on-disk edits."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    "change", ["edit", "add", "remove", "during-analysis", "plan-edit", "fresh-interpreter"]
)
def test_actual_imported_source_identity_is_distinct_from_archived_experiment_inputs(
    pair_archive, tmp_path, change
):
    project, evidence = pair_archive()
    package = tmp_path / "parser/dns_mitigation_lab"
    shutil.copytree(
        Path(__file__).resolve().parents[2] / "src/dns_mitigation_lab",
        package,
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    script = r"""
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
source = Path(sys.argv[1]) / 'dns_mitigation_lab/measurements/delivery.py'
mode = sys.argv[4]
if mode == 'fresh-interpreter':
    source.write_text(source.read_text() + '\n# Source changed before package import.\n')
from dns_mitigation_lab.config import load_config
from dns_mitigation_lab.experiments import analysis
if mode in ('edit', 'plan-edit'):
    source.write_text(source.read_text() + '\n# Source changed after package import.\n')
elif mode == 'add':
    (source.parent / 'new_parser.py').write_text('# New source after package import.\n')
elif mode == 'remove':
    source.unlink()
elif mode == 'during-analysis':
    original = analysis.analyze_amplification
    def changed(*args):
        result = original(*args)
        source.write_text(source.read_text() + '\n# Changed during analysis.\n')
        return result
    analysis.analyze_amplification = changed
project = load_config(Path(sys.argv[2]))
if mode == 'plan-edit':
    from dns_mitigation_lab.experiments.plans import PlanError, validated_phase
    try:
        validated_phase(project, Path('unused-plan.json'), 'unused')
    except PlanError as exc:
        assert 'sources changed since package import' in str(exc)
    else:
        raise AssertionError('Changed imported producer reached plan IO')
    raise SystemExit(0)
try:
    output = analysis.analyze_pair(project, Path(sys.argv[3]))
except analysis.AnalysisError as exc:
    assert mode != 'fresh-interpreter'
    assert 'sources changed since package import' in str(exc)
    assert not project.paths_for('pilot').processed.exists()
else:
    assert mode == 'fresh-interpreter'
    manifest = json.loads((output / 'manifest.json').read_text())
    assert manifest['source_verification'].startswith('package-import snapshot')
    assert manifest['status'] == 'completed'
"""
    completed = subprocess.run(
        [sys.executable, "-c", script, str(package.parent), str(project.root), str(evidence), change],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert completed.returncode == 0, completed.stderr
