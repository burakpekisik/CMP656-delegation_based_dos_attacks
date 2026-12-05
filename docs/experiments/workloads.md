# Per-phase dnssim workload preparation

This implements the query/zone preparation part of proposal sections 2/3. It adapts the pinned
dnssim reproduction inputs; it does not execute an attack or the measured-run engine.

```bash
make lab-prepare
mkdir -p .tmp
make plan > .tmp/delegation-cost-plan.json
uv run --locked dns-lab workload materialize \
  --plan .tmp/delegation-cost-plan.json --run-id <supported-phase-run-id>
```

Copy a supported phase's `run_id` from the saved plan. Default output is
`.tmp/workloads/<run-id>/`; `--output <new-directory>` selects another directory inside the project.
Supplied paths resolve from the caller's working directory; `--root` locates project configuration.
The output directory must not exist. A stale source/configuration hash requires a new plan. Invalid
plans/inputs return exit code 2 with a workload error. No preparation step starts Docker or DNS traffic.

## Original inputs and transformations

The materializer verifies the clean checkout matches `configs/upstream.toml`, then reads:

- `reproduction/benignNamesE2.txt`, `reproduction/attackerNamesE2.txt`;
- `reproduction/home.lan.forward`, `nsd_root/net.forward`;
- `reproduction/genNamesToCheck.py`, `reproduction/genAttackers.py` for provenance, without executing them.

Each query file originally has 10,000 A-query rows, 50 distinct names repeated 200 times. The
authority has 75,000 NS records: 50 `attackN` owners, each with 1,500 distinct targets. The adapter
preserves ordering, multiplicity, type and fan-out. It fails on unsupported/ambiguous formats,
unmatched referral owners, duplicate targets, nonuniform fan-out or invalid generated DNS names.

| Original | Materialized form |
| --- | --- |
| `b0.home.lan. A` | `b0.<benign-namespace>.home.lan. A` |
| `attack0.home.lan. A` | `attack0.<attack-namespace>.home.lan. A` |
| `attack0 IN NS ns0.fake0.fake0.` | Namespaced owner plus target `ns0.fake0.fake0-<attack-namespace>.` |
| `* IN A 127.0.0.212` in authority | `*.<benign-namespace> IN A 127.0.0.212` |

The target TLD changes too: changing only query owners would leave shared target/negative-cache keys
across runs. Query names and these external NS targets are disjoint across phases/attempts. Fixed
infrastructure names remain shared, and caches still need native resets before measurements.

Both phases receive the full referral zone. The idle baseline's `attack.txt` is empty; its preloaded
referrals are not queried. Benign repeats remain deliberate original behavior, not per-query cold-cache
uniqueness. Default TTLs, unrelated control records and answer addresses are retained. Only original
server addresses `127.0.0.2`/`.200` are mapped to the internal root/authority by default. The workload's benign
answer **127.0.0.212** differs from the fixed smoke control **127.0.0.207**.

## Bundle and execution boundary

Files are `benign.txt`, `attack.txt`, `authority.zone`, `root.zone` and `manifest.json`. The final
manifest records the selected planned unit/phase, plan-byte hash, upstream pins, six source-byte
hashes, output hashes and query/referral counts. `status=materialized` means files were prepared;
`execution_ready=false`, `native_zone_check=not-run` and `traffic=not-generated` describe preparation.
Independent later validations do not rewrite that creation manifest. Partial failures leave no valid
completed manifest, and subsequent calls refuse to overwrite the directory.

The root wildcard `127.0.0.89` remains unchanged in the default `original-loopback` mode. The explicit
`isolated-sink` treatment changes only this wildcard to a fixed private lab role, recorded in the
plan and creation manifest. It cannot be silently changed after planning; prepare a fresh plan for
the desired experiment config. See [target treatments](delegation-targets.md) and the alternate
`delegation-sink-pilot` spec. Native localhost protections remain enabled.

The [loopback audit](loopback-audit.md) establishes different incoming outcomes, while bounded
single-referral checks now verify the actual iterative sink path. Existing eth0-only smoke captures
still do not establish loopback coverage or complete attack amplification. Q04's full-load target/
capture validation and campaign freeze remain pending; retain the original control and disclosed
address/transport differences when interpreting results.

The executor must verify bundle hashes, run native zone checks, reset/drain resolver state, apply
CPU affinity, launch controlled concurrent dnsperf streams, and collect/validate packet, benign and
resource measurements. Signed DNSSEC baselines, Knot intervention and pilot calibration remain open.
An added query namespace label changes name depth and wire bytes; it can also add minimization work
on a cold cache. NS targets retain their original three-label depth. Preserve these disclosed changes
in pilot calibration and historical comparisons. No mitigation-cost result follows from preparation.

## Local validation on 2026-12-05

Unit tests cover structure preservation, disjoint namespaces, original wildcard semantics, idle/loaded
differences, strict plan/source checks, stale inputs, unsupported native profiles, partial writes,
no-overwrite behavior and traffic-free CLI preparation. Native `nsd-checkzone` checks both phases'
root and authority files in `--network none` containers. Direct NSD probes in that same isolation
verify benign A212, a complete 1,500-NS referral over TCP, root wildcard A89 and NXDOMAIN for an old
unscoped benign name. These probes have no recursive resolver and are not attack workload execution.

The local validation index `.tmp/workload-validation.json` records exact bundle paths and separate
native/probe evidence. A bounded internal-lab benign check additionally validates the new query through
the historical dnssim BIND and the existing A207 smoke control, with scoped cleanup. Raw files remain
local/ignored. See [ADR 0009](../decisions/0009-dnssim-phase-workloads.md) and the
[proposal compliance map](../planning/proposal-compliance.md).

Final bundles are `p3ec876252abb41cb8fe96e85c56f8b5a-u000001-b` and
`p3ec876252abb41cb8fe96e85c56f8b5a-u000001-l`. Their external `*-authority-probe` directories
retain direct responses; the loaded bundle's `*-recursive-probe` directory retains the internal
network, actual BIND 9.16.6 version, lookup attempts, successful answers and cleanup evidence.
The successful project `cmp656-workload-28aec6e553` has no remaining containers/network.
An early probe `cmp656-workload-973d207084` failed when its harness did not retry an initial dig
timeout; it was cleaned up and its failed summary/logs remain preserved. No bundle manifest was rewritten.
