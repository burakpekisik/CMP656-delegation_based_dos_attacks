# Bounded concurrent dnsperf execution

`experiment exercise` extends the [paired preflight](preflight.md) with native dnsperf execution.
It is a short, isolated pilot plumbing check: one benign baseline, then simultaneous benign and
attack processes in separate containers. It does not establish valid scientific measurements.

```bash
make plan EXPERIMENT=delegation-exercise > .tmp/exercise-plan.json
# Choose a supported pair_id from this plan's schedule.
make experiment-exercise PLAN=.tmp/exercise-plan.json PAIR_ID=<pair-id>
# Equivalent CLI, including from another directory with --root:
uv run --locked dns-lab experiment exercise --plan .tmp/exercise-plan.json --pair-id <pair-id>
```

Prepare pinned images/source first with `lab prepare`. Eight distinct kernel-reported physical
cores are required. The original-loopback and general draft plans remain unchanged; exercise accepts
only `stage=pilot`, `target_mode=isolated-sink`, explicit integer rates/durations at most 10, and an
attack rate above the benign rate. Edited phase parameters must match their hashed configuration.
Unknown rates, unsupported profiles and study plans are rejected before execution preparation.

The committed `delegation-exercise` specification has only default profiles, attack QPS 2, benign
QPS 1 and a three-second send window. These are functional execution bounds, **not calibrated
campaign parameters** or a sustained high-rate attack. At least five repetitions remain in the
plan, but a command exercises only the selected pair; it does not claim campaign coverage.

## Native generator behavior

The pinned dnssim image contains **dnsperf 2.11.2**, audited using its own `-h` output. It does not
support `-V`; both stdout and stderr of `-h` are retained per phase. Commands explicitly set IPv4,
UDP, one client/thread, at most 64 outstanding queries, QPS cap, send duration and a two-second
query timeout, with verbose per-completion logs and one-second statistics. Full 10,000-row original
namespaced files are mounted read-only; only a short prefix is consumed at these exercise rates.
The native send window may be followed by waiting for outstanding client responses/timeouts.

Both phase zones retain all 75,000 original referral records. Native cache preparation and the
final reset precede workload start. The benign container and separate attack container use different
reserved cores/IPs. No DNS query from readiness/cache inspection follows the final reset.

Each container starts a small Python supervisor from the original image. It verifies its inherited
CPU mask and records the child's mask, announces readiness atomically, then waits for a common gate.
The coordinator atomically publishes a release file; each worker records a local 50-ms lead on
the Docker-host monotonic clock. This avoids a readiness-relative time already expiring during
coordinator delay or an assumption that API/daemon hosts share a clock. Both generators
must start within 100 ms of their locally scheduled release; their process lifetimes must overlap for at least 80% of the
configured send duration, with no more than 100 ms start skew. Native process overlap is recorded;
packet-level overlap and exact delivered rates require the subsequent capture implementation.

Cancellation, SIGTERM/SIGINT and hard worker deadlines terminate/reap child processes and preserve
terminal records. The outer lifecycle independently collects logs and tears down all project
containers/networks even after failure. Unit tests use harmless local subprocesses, never DNS load.

## Evidence and interpretation

Each invocation allocates fresh names without reordering the parent conditions. Both the exact
`parent-plan.json` bytes and a new `attempt-plan.json` are archived under
`data/pilot/raw/<UTC>-exercise-<attempt>/`; the parent file remains unchanged. Phase preparation
retains the same full zone/hash/native-settings/affinity/cache evidence as preflight. In addition,
`events/` contains `dnsperf-help.txt`, `gate.json`, and per-stream `command.json`, `ready.json`,
`stdout.txt`, `stderr.txt` and `result.json`. Failed/interrupted attempts are never overwritten.

`workload_executed=true` means the start gate was issued. It does not guarantee valid DNS answers or
successful delivery; [client validation](client-metrics.md) now checks expected content and native
application completions separately.
All exercise records retain `execution_ready=false` for the research campaign. `NOERROR` in dnsperf
logs alone does not prove the expected benign A212 answer. SERVFAIL attack completions are not
benign successes. The [observation stage](observations.md) now adds raw packet/resource collection. Amplification,
benign success denominators, valid-answer client latency and complete outstanding-work drain
still require independent parsing/validity work.
The [protocol draft](../planning/experiment-protocol-draft.md) retains these requirements.

See [ADR 0013](../decisions/0013-bounded-native-stream-exercise.md) and the
[proposal compliance map](../planning/proposal-compliance.md). Q01/Q02/Q03 and Q04's sustained-load
capacity/treatment freeze remain open.

## Local validation on 2026-12-05

265 tests pass on Python 3.11/3.13; lint, config validation, package builds and updated documentation
links pass. Five final default-selection pairs completed (ten phase executions, fifteen native
generator processes). Each baseline sent three benign queries; each loaded phase sent three benign
and six attack queries. Native sent/completed/lost totals reconcile, start-gate/overlap and CPU
checks pass, full served/bundle/source hashes matched the validation checkout, exact parent bytes
match their archived hash, and all project containers/networks were removed. These are generator
execution checks, not validated expected-answer or mitigation-effectiveness results.

| Resolver | Local evidence under `data/pilot/raw/` |
| --- | --- |
| bind-9.20 | `20261205T132353Z-exercise-6930bf0fbf` |
| unbound | `20261205T132503Z-exercise-65524aa058` |
| knot-6 | `20261205T132654Z-exercise-0bd7d34035` |
| powerdns | `20261205T132853Z-exercise-7d09936cd5` |
| bind-9.18 | `20261205T133113Z-exercise-a8662305e6` |
