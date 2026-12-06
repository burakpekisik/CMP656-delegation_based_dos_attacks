# Draft measurement protocol

Status: proposed definitions. Freeze numerical rates, durations, patch versions and thresholds after
the feasibility/pilot steps. This file does not claim that any experiment has run.

## Topology and reproducibility

Extend the published dnssim environment using separate resolver containers and lab-owned root and
authoritative services. Use an internal Docker network, no public DNS forwarding, no host networking
and no externally published DNS port. Replace loopback assumptions with explicit internal addresses
and root hints. Verify resolution paths and isolation before generating attack traffic.

Prepare/pull images before entering experiment execution. Freeze dnssim revision and image digest,
resolver image digest and binary version, architecture, thread/worker counts, CPU affinity and capture
tool versions. Record historical image build differences rather than attributing all differences to
resolver version. Avoid SMT sibling cores across load generators, authorities and resolver where possible.
Record host load and resource headroom; run measured configurations sequentially.

## Experimental unit and sequence

One unit is resolver/version × attack scenario × native mitigation profile × attack-rate condition
× explicit DNSSEC/target treatment × repetition. Required profiles: default, tightened and relaxed,
with default-only Knot as the disclosed [scope refinement](../decisions/0023-default-only-knot-intervention.md).
Run at least five repetitions per configuration. Schedule their order with a recorded seed to limit
ordering effects. Separate hashed experiment configurations currently represent DNSSEC arms;
[clean signed pilots](../experiments/signed-measurements.md) do not include diagnostic corruption.

For each unit: materialize config and run manifest; start services; verify topology/readiness; reset
and verify cache; measure a matched benign-only idle baseline; reset cache again with a fresh query
namespace; start capture and resource sampling; run controlled attack and low-rate benign streams
concurrently; stop load; allow a bounded drain interval; stop collectors; validate outputs; clean up.
Make the baseline and loaded workload distribution comparable. Explicitly decide whether cached
benign behavior needs a separate arm; do not mix cold and warm-cache observations silently.

The current [bounded quiescence component](../experiments/quiescence.md) closes the main CPU/memory
window before native control polling, retains capture, and validates consecutive native/kernel idle
samples with a guarded captured DNS-work endpoint. Empty TCP ACK/FIN bookkeeping remains separate.
This explicit interim observation boundary is not complete future/background drain or a frozen
campaign CPU integration interval; later control/drain cost is not silently included in main CPU.

Keep submitted rate and observed rate distinct. Record stream start/end times, sent/completed/timed
out counts and unexpected DNS responses. Preserve output on interruption; mark incomplete runs
invalid or failed. An absent result is not a zero. Reruns receive new identities and reference the
earlier attempt instead of overwriting evidence.

## Proposed metrics

| Metric | Definition and evidence |
| --- | --- |
| Upstream query expansion | Resolver-to-authority DNS queries attributable to the attack divided by observed attack queries delivered to the resolver. Keep retries and authority roles visible. |
| Packet amplification | Upstream attack-attributable DNS packet count divided by incoming attack DNS packet count, with directions, protocols, time window and packet inclusion rules stated. This is distinct from query expansion. |
| Byte amplification | Attack-attributable upstream DNS traffic bytes divided by incoming attack DNS traffic bytes, with a fixed byte layer such as IP length. Report separately from packet amplification. |
| Benign success | Valid expected benign answers received before the deadline divided by sent benign queries; dnsperf completion alone does not establish a valid answer. Report NOERROR/answer checks, SERVFAIL, REFUSED, other failures and timeouts separately. |
| Benign latency | Median and tail latency (target p95/p99) for valid successes, paired with success rate; compare with the matched idle baseline. Verify per-query timing or histogram support before promising quantiles. |
| Resource cost | Resolver-container CPU usage over time and integrated CPU time, plus memory usage/peak; record sampling cadence and cgroup/container accounting semantics. |
| Mitigation trade-off | Amplification and benign success/latency across native limit profiles, with repeat-level variation and baseline-relative results. |

The implemented [bounded offline analysis](../experiments/amplification.md) reports only a tagged
observation-window subset: UDP request attempts plus reconstructed TCP DNS messages, outgoing
capture records and IPv4 lengths. TCP data retransmissions are additional transport cost but not
additional DNS messages; SYN/ACK/FIN/RST are included only on fully attributable connections.
Shared TCP transport and untagged priming are retained separately. Capture-point packet counts have
no established physical-wire equivalence; native outstanding-work drain remains unverified. These
explicit interim definitions do not freeze campaign metrics or turn short pilot checks into results.

Report metrics per repetition first. Treat runs, rather than individual packets, as the primary
replication unit. Keep rate distributions and uncertainty visible. Define confidence intervals and
tail-latency minimum sample requirements after checking pilot sample sizes.

## Attribution and validity checks to resolve

- The simultaneous streams can trigger shared recursion. Use distinct names/zone roles and preserve
  capture directions so attack upstream traffic can be separated from benign traffic. If attribution
  cannot be established, report aggregate load and use an attack-only control rather than invent a split.
- Capture on a defined network observation point to avoid double-counting packets on multiple interfaces.
  Record capture drops, TCP fallback, retries, fragmentation and post-load drain handling.
- Distinguish an intentionally rejected attack from an invalid run. Mark a run invalid when evidence
  is missing, capture is incomplete, services fail or the load generator/authority saturates.
- Use actual effective defaults; changing a threading setting for comparability can invalidate a
  claim of full factory defaults. Separate those choices and disclose them in the manifest.
- Native knobs need a resolver/version capability table. BIND's `max-recursion-queries` in the proposal
  is an example to verify; do not map unrelated knobs to one artificial shared numeric scale.
- Audit the installed dnsperf/resperf behavior and logs. If successes, timeouts or tail latency cannot
  be reconstructed, add a small separate observation mechanism and document its measurement overhead.

See [the scope](project-brief.md) and [the proposed architecture](repository-layout.md).
