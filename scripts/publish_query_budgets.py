"""Verify immutable native diagnostic archives and export descriptive five-probe summaries."""

import argparse
import hashlib
import importlib.util
import json
import statistics
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summarize(rows):
    """Failed replies remain in the denominator; a timeout is distinct from SERVFAIL."""
    if len(rows) != 5 or len({r["repetition"] for r in rows}) != 5:
        raise ValueError("A diagnostic cell requires five distinct repetitions")
    return {
        "probes": 5,
        "expected_answers": sum(r["expected"] for r in rows),
        "servfail": sum(r["rcode"] == "SERVFAIL" for r in rows),
        "timeouts": sum(r.get("timed_out", False) for r in rows),
        "other_replies": sum(not r["expected"] and r["rcode"] not in (None, "SERVFAIL") for r in rows),
        "upstream_udp_queries": [r["upstream_udp_queries_during_probe"] for r in rows],
        "upstream_udp_queries_median": statistics.median(
            r["upstream_udp_queries_during_probe"] for r in rows
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("batches", nargs="+", type=Path)
    args = parser.parse_args()
    root = Path.cwd()
    source = root / "scripts/query_budget_diagnostic.py"
    spec = importlib.util.spec_from_file_location("budget_diagnostic", source)
    diagnostic = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(diagnostic)
    settings, identities = [], set()
    for batch in args.batches:
        batch = batch.resolve()
        producer = json.loads((batch / "producer.json").read_text())
        for path in sorted(batch.glob("*/summary.json")):
            directory = path.parent
            manifest = json.loads((directory / "manifest.json").read_text())
            for name, expected in manifest["files_sha256"].items():
                if digest(directory / name) != expected:
                    raise ValueError(f"Raw hash mismatch: {directory / name}")
            summary = json.loads(path.read_text())
            if summary["status"] != "completed-diagnostic" or summary["capture"]["kernel_drops"] != 0:
                raise ValueError("Failed or dropped archive cannot enter completed diagnostic summaries")
            recomputed = diagnostic.captured_probes(directory, summary)
            if recomputed != summary["probes"]:
                raise ValueError("Offline packet reconstruction differs from archived observations")
            identity = (summary["resolver"], summary["knob"], summary["requested"])
            if identity in identities:
                raise ValueError("Duplicate setting; do not select among repeated completed trials")
            identities.add(identity)
            settings.append(
                {
                    "resolver": summary["resolver"],
                    "knob": summary["knob"],
                    "requested": summary["requested"],
                    "native": summary["native"],
                    "raw": str(directory.relative_to(root)),
                    "raw_manifest_sha256": digest(directory / "manifest.json"),
                    "producer": producer,
                    "cells": [
                        {"links": links, **summarize([r for r in recomputed if r["links"] == links])}
                        for links in (0, 4, 8)
                    ],
                    "quota_exceeded_log_lines": sum(
                        "exceeded the maximum global quota" in line
                        for line in (directory / "containers.log").read_text().splitlines()
                    ),
                }
            )
    report = {
        "kind": "native-query-budget-binding-diagnostics",
        "settings": settings,
        "settings_count": len(settings),
        "probes": len(settings) * 15,
        "replication": "five fresh-name native UDP probes per setting/chain length; not study pairs",
        "scope": "unsigned low-rate probes; no attack, CPU, capacity or default-deployment harm claim",
        "adaptive_followup": "Unbound global quota 16 declared after first series; see ADR 0045",
        "analyzer_sha256": digest(source),
        "publisher_sha256": digest(Path(__file__)),
    }
    args.output.mkdir(parents=True, exist_ok=False)
    target = args.output / "diagnostics.json"
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (args.output / "manifest.json").write_text(
        json.dumps({"files_sha256": {target.name: digest(target)}, "kind": report["kind"]}, indent=2) + "\n"
    )
    print(f"Verified {len(settings)} settings and {report['probes']} probes; wrote {target}")


if __name__ == "__main__":
    main()
