# Draft experiment planning

The planner implements the scheduling part of proposal section 3. It does not start containers,
generate query files, collect measurements or create raw evidence directories.

```bash
make check
mkdir -p .tmp
make plan > .tmp/delegation-cost-plan.json
# Equivalent direct command, usable from another directory with --root:
uv run --locked dns-lab experiment plan --experiment delegation-cost
```

`make plan EXPERIMENT=<id>` selects `configs/experiments/<id>.toml`. IDs cannot contain paths.
The committed [draft](../../configs/experiments/delegation-cost.toml) covers the five required
resolver/version selections and default/tightened/relaxed profiles. It inherits repetitions (at least
five) and the ordering seed from `configs/study.toml`. The initial matrix has 75 planned pairs and
150 planned phases, including the ten Knot pairs whose non-default profiles remain unsupported.
No rate or duration has been calibrated, so this is one **unresolved rate condition**, not a zero-rate
attack or a frozen experiment matrix.

`target_mode` is an explicit experiment factor: the default remains `original-loopback`; the separate
`delegation-sink-pilot` draft selects `isolated-sink`. Plans record the original/effective target
addresses and fixed sink role. Keep modes separate during future analysis. See
[target treatments](delegation-targets.md); a materializer rejects a mode/address that differs from
the hashed experiment configuration.

## Schedule invariants

Each unit is resolver/version, native profile, scenario, attack-rate condition and repetition. It
contains an idle baseline followed by a loaded phase with identical benign QPS and duration settings.
Every attack rate receives a fresh matched baseline. Seeded SHA-256 ordering varies unit order;
baseline and loaded phases remain adjacent and in that order. The full emitted schedule is retained
for replay; sorting uses canonical JSON and is deterministic across supported Python versions.

Every new plan gets a UUID-based identity. Each phase gets a separate run ID and each stream a
distinct DNS-label-safe namespace token. The [materializer](workloads.md) now incorporates these into
matching dnssim query and zone files, including external NS targets. The planner itself still emits
tokens only. The original scripts reuse fixed `b*.home.lan`/`attack*.home.lan` names; consuming their
files unchanged would not meet per-run uniqueness. No alternative testbed or generator is introduced.

The planner records image/source pins, native profiles and hashes of its source/configuration inputs
and the lab Compose template when present.
These are planned inputs, not observed running versions or effective runtime settings. Unsupported
profiles are retained with `profile_supported=false`; they are never silently omitted or translated
into unrelated controls. A selected resolver/profile subset also reports missing proposal coverage.

## Calibration and readiness

The optional workload fields are absent in the committed draft:

- `attack_qps`: a nonempty list of distinct positive integer conditions when supplied.
- `benign_qps`: a positive integer below every supplied attack rate.
- `duration_seconds`: a positive integer shared by the baseline and loaded phase.

Absent values become JSON `null`, with explicit readiness gaps. The idle baseline's attack QPS is
zero by definition; a loaded phase's unknown attack QPS stays null. Supplying these fields only
describes proposed conditions; it does not calibrate them or make the plan executable.

`execution_ready` remains false even for a supported resolver with all workload fields supplied.
The [paired preflight](preflight.md) now verifies full bundle integration, observed physical-core
placement and native cache preparation. Outstanding items include Knot's intervention, the signed
DNSSEC baseline, concurrent dnsperf execution, outstanding-work drain, load-time affinity/headroom
checks, collectors and measured-run evidence/lifecycle. Original loopback wildcard targets and capture
coverage have a bounded functional sink treatment (Q04), but full-load target/capture validation and
the primary treatment freeze remain pending. See [open questions](../open-questions.md).

The output has `status=planned` throughout. It contains no successful-run claims or metrics.
Plans printed to stdout are draft schedules; immutable measured-run manifests remain future work.
The [compliance map](../planning/proposal-compliance.md) distinguishes these planning guarantees from
functional support and pending measurement requirements. [ADR 0008](../decisions/0008-paired-experiment-planning.md)
records the implementation decision.
