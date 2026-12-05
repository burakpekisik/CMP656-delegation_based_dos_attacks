# Raw packet and resource observations

The bounded [exercise](streams.md) now brackets native streams with packet capture and per-role
resource sampling after the final native cache reset. This implements raw observation plumbing;
valid expected answers, client latency, full amplification and campaign validity remain separate work.

The command is unchanged: generate a `delegation-exercise` plan, then run
`make experiment-exercise PLAN=<json> PAIR_ID=<pair-id>`. Preflight still starts no collectors/load.
Only the isolated-sink pilot is currently accepted for execution.

## Capture boundaries and integrity

Current client validation adds a third [client-boundary capture](client-metrics.md); the two-point
validation results below precede that addition. The existing resolver observer shares the resolver's network namespace; the sink observer shares
the sink's. Both retain their own CPU cores and verify native tcpdump task affinity. Supervisors
start tcpdump on `any` with immediate mode, packet-buffered output, full snapshots, an explicit
65,536-KiB capture buffer for resolver/sink (8,192 KiB for the low-rate client endpoint) and the `ip` filter. Capturing all IPv4 preserves noninitial fragments and
TCP/ICMP/control packets rather than silently losing them to a port-only filter. It also means raw
packet totals are not DNS amplification counts. The two observation points are never added together.

Engine/version/accounting metadata and the API-host snapshot are prepared before capture starts.
Preparation is once per phase and creates no sample thread. Only after capture readiness does the
initial resource sample start the observation window. Metadata failure therefore precedes observer
activation and creates no spurious final sample. A ready log precedes the start gate. After generators finish, a fixed two-second post-generator
observation interval is retained. It is **not verified outstanding-work drain**; client completion
and timeout do not prove recursive work has ended. Resource final samples and capture shutdown
extend the raw observation boundary further; their own timestamps are retained.

Supervisors request SIGINT, wait for tcpdump to close, and retain ready/result/log files. Native
shutdown counters must be complete with zero kernel/interface drops; classic PCAP record cardinality
must equal the captured counter. Headers, endian/timestamp precision, snapshot/packet lengths,
record boundaries and complete payloads are checked. Files retain checksums after the native writer
has exited. Missing/truncated/dropped evidence fails the phase and is preserved with cleanup.

An empty **sink** capture is a possible result, including the benign baseline or a resolver rejecting
a referral before using the target. It requires a valid empty PCAP and complete zero-drop counters.
Resolver capture remains nonempty. Existing single-probe diagnostics retain their stricter nonempty
default. An empty sink alone does not establish a particular mitigation mechanism.

Observation files live in each phase's `evidence/`: `resolver.pcap`, `sink.pcap`, their native logs,
`*-ready.json`, `*-result.json`, and terminal `observations.json`. The current component validates
capture integrity, not DNS stream attribution, TCP reassembly, physical-wire/offload semantics or
high-rate collection capacity.

## Resource boundaries and accounting

A local Unix-socket client reads the [Docker Engine API](https://docs.docker.com/reference/api/engine/version/v1.54/)
stats endpoint with `stream=false&one-shot=true`. Engine host/cgroup metadata and a labeled API-host pressure snapshot supplement the actual engine
version and full inspected
container IDs are archived in `resources.engine.json`. Remote/TLS/SSH engines are not implemented
for this sampler. Each request uses a fresh bounded-time connection and checks the returned ID.

Every lab role is sampled separately into `resources.jsonl`, including the resolver, both generators,
root, authority and observer/sink roles. Concurrent independent requests record their own API-host
request monotonic interval and the complete native response. Requested cadence is 0.5 seconds;
actual daemon timestamps/gaps are retained rather than assuming perfectly periodic sampling.

CPU cost uses the difference of cumulative `cpu_stats.cpu_usage.total_usage` nanoseconds, converted
to CPU seconds. It does not integrate rounded Docker CLI percentages or normalize away CPU cores.
Memory is raw cgroup usage, including the engine's file/kernel accounting. Its maximum across samples
is a **sampled maximum**, not true instantaneous peak or process RSS. Record original fields for later
analysis rather than conflating these definitions.

Initial/final samples bracket the whole observation interval, including gate lead, client waits and
post-load observation. Reported `observation_cpu_seconds` is not an exact send-window CPU integral.
Clock/counter reversals, missing fields, failed requests and insufficient bracketing data fail
collection; absent evidence is never converted to zero. Collector shutdown is attempted independently
for packets/resources and the enclosing phase still tears down all project containers/networks.

These samples alone do not establish host exclusivity, continuous affinity, sustainable offered
rates or generator/authority headroom. In particular the current WSL host also runs unrelated
services; no calibrated resolver-comparison result is claimed. See [open questions](../open-questions.md).

## Validation and retained failures

289 tests pass on Python 3.11/3.13, covering counter units/role separation, failed background requests,
clock/counter discontinuities, independent cleanup, harmless native-supervisor stand-ins, PCAP
endian/precision/truncation and empty-sink/drop rules. Unit CI captures no real network traffic.
Lint, config validation, package builds and updated documentation links pass. Two final functional
pairs (BIND 9.20.31 and Unbound 1.26.2) completed four phase observations and eight pcaps. All PCAP
record counts/checksums match complete zero-drop counters, all eight roles have bracketing raw
resource samples with monotonic counters, and source/bundle hashes matched the validation checkout.
Every project container/network was removed. The earlier five-resolver native-stream matrix remains
separate execution evidence; it was run before the collectors existed.

The early baseline `20261205T133933Z-exercise-f0c9c83f6d` failed because the inherited diagnostic
helper rejected its valid empty sink capture; both the completed control evidence and scoped cleanup
are preserved. The rule is now explicit per observation role.

The subsequent `20261205T134336Z-exercise-9cbe93273c` has a completed baseline but rejected loaded
capture: eight kernel drops, 124 captured and 132 received-by-filter packets. Both projects cleaned
up. That evidence remains failed; the new explicit 64-MiB capture buffer is validated in fresh attempts.
Native BIND logs also report rejecting each full referral NS RRset because it exceeds 100 records.
This is additional native-limit evidence, not a trustworthy packet denominator from the dropped
capture, and not permission to remove a protection to force target traffic. See Q05.

[ADR 0014](../decisions/0014-raw-packet-and-resource-collectors.md) records the decision. The original
proposal remains unchanged; see the [compliance map](../planning/proposal-compliance.md).

Final local evidence under `data/pilot/raw/`:

- bind-9.20: `20261205T134939Z-exercise-3403ea2d92`.
- unbound: `20261205T135054Z-exercise-affe6b1c20`.

Metadata-order regression on 2026-12-05: full resource-enabled BIND 9.20.31 and Unbound 1.26.2
pairs completed four phases, twelve zero-drop pcaps, all eight roles' bracketing resource samples
and twelve expected application-confirmed benign answers. Engine metadata precedes capture, source/
input/PCAP hashes and resource summaries reconcile, and all project resources were removed. These
short checks establish integration behavior, not sustained capacity or campaign validity.

- bind-9.20: `20261205T171900Z-exercise-5c60fbc084`.
- unbound: `20261205T171939Z-exercise-eceff4e5e3`.
