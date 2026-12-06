# Instrumented runtime task placement

The separate `runtime-check` mode samples actual task masks during short native send windows:

```bash
make plan EXPERIMENT=delegation-runtime-check > .tmp/runtime-plan.json
make experiment-runtime-check PLAN=.tmp/runtime-plan.json PAIR_ID=<supported-pair-id>
make experiment-analyze EVIDENCE=<completed-runtime-pair-directory>
```

The explicit diagnostic configuration uses six seconds, 1-QPS benign and 2-QPS attack streams. Both
phases serve the original full 75,000-NS zones; the native query files, namespaces, cache proofs,
resolver guards and minimum five planned repetitions remain unchanged. These checks are individual
functional pairs, not repetitions of a scientific campaign. They retain the resource and captured
quiescence evidence of [quiescence-check](quiescence.md), under distinct kind `paired-runtime-check`.

## Cross-image observer and provenance

Pinned resolver images expose different utilities: the Unbound image has no shell, and the observed
BIND `date` command does not provide nanoseconds. A small C observer therefore reads `/proc/*/task/*/status`
and native real/monotonic clocks directly. It is compiled statically for Linux x86-64 in the pinned
original dnssim image, with the observed **GCC 7.5.0** toolchain. No native image package installation,
additional capability, PID-host namespace or new physical core is required.

The exact source, compiler flags, verbose compiler output, toolchain image inspection, static ELF
check and source/binary/image/log hashes are retained. The C source joins plan input hashes; changing
it makes a plan stale. Compilation caches verified completed builds without overwriting failed
attempts. Each phase copies its actual artifacts into `evidence/` and mounts the exact binary
read-only at `/opt/cmp656/task-affinity` in every role. Offline analysis verifies those mounts and
the archived toolchain/source/binary evidence rather than compiling or executing recorded code.
It also requires a completed collector terminal manifest with exact sample counts and every role
once in every contiguous round; valid samples alone do not establish successful collector shutdown.

The probe observes its caller's existing PID namespace. It records native PID/TID, name and kernel
`Cpus_allowed_list` for all observed tasks, plus its own PID/mask and CPU time. It excludes its own
PID from the native-task list. PID 1, unique task identities and valid singleton masks are required.
Read errors fail the assessment. Process/thread exits remain explicit as `vanished_tasks`; incomplete
censuses do not count toward the required complete in-window samples.

## Timing, coverage and overhead

All eight roles get a preparation census before capture/resource activation. Once generators are
ready, the coordinator starts the observer before publishing the common release gate. Parallel role
probes run with a requested 500-ms gap after each round. Actual native start/end clocks and RPC
brackets remain available; the requested gap is not asserted as an achieved sampling cadence.

Every observed task must retain its role's singleton mask. At least two complete censuses per role
must lie wholly inside the common nominal native send window; both active dnsperf child PIDs must
also appear in at least two of their own role's in-window censuses. Native generator and census
clock offsets must agree. Duplicate, reordered, missing, wrong-role or hash-inconsistent evidence
cannot be counted twice or silently become a passed check. Observers stop independently before
resource shutdown and before post-resource quiescence polling, including on workload failure.

These short exec probes run inside the measured role cgroups. Their overhead is included in each
role's CPU/memory totals. `observer_self_cpu_ns` records process CPU through the probe's final
metadata emission; it omits exec/supervisor/final-output work and is not a complete overhead estimate
or a value to subtract automatically. The initial Unbound diagnostic observed roughly 0.19–0.22 CPU
seconds of probe self time per role across each active phase. That is material beside low-rate DNS
work. This is explicitly instrumented placement evidence, not an uncontaminated resolver cost or
generator-headroom measurement. Ordinary exercise/quiescence modes do not run the probe.

The result establishes the recorded task masks at sampled times. It is not proof of continuous
affinity, exclusive bare-metal cores, sustained capacity or a calibrated high-rate campaign. The
kernel-reported physical-core/SMT placement from preflight remains the common topology evidence.
Longer load, host interference and observer-cost calibration remain separate work.

## Checks

Unit tests cover task/helper CPU masks, native task identities, clock/coverage errors, missing real
generator children, duplicated/out-of-window evidence, raw binary/source integrity, plan staleness
and independent cleanup. An optional Linux/GCC unit smoke compiles and runs the read-only observer
without Docker or DNS; the measurement binary is always built with the pinned Docker toolchain.

See [ADR 0020](../decisions/0020-instrumented-runtime-task-census.md) and
[proposal compliance](../planning/proposal-compliance.md). Missing runtime evidence in older archives
stays `not-recorded`; it is not inferred from startup affinity or successful packet delivery.

442 tests pass on Python 3.11/3.13 with lint/config/package checks. Five final default pairs complete
ten instrumented phases: 808 censuses contain 3,547 task rows, all eight roles retain at least nine
complete common-send-window censuses per phase, and the actual dnsperf children are observed.
Thirty complete zero-drop captures corroborate sixty expected benign application answers. All
source/config/C/dependency/build/binary/mount/clock/PID hashes and role masks are audited, alongside
all-role resource evidence and bounded quiescence. Raw files remain unchanged and scoped cleanup
is complete. These are instrumented functional checks, not five campaign repetitions.

| Selection | Completed raw pair under `data/pilot/raw/` |
| --- | --- |
| BIND 9.18 | `20261206T002546Z-runtime-check-1cd557d719` |
| Knot 6 | `20261206T002639Z-runtime-check-c67be8aacf` |
| Unbound | `20261206T002741Z-runtime-check-a6427f8896` |
| PowerDNS | `20261206T002835Z-runtime-check-aa5aa2b587` |
| BIND 9.20 | `20261206T002940Z-runtime-check-16f08a77f2` |
