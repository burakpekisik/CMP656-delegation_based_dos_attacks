# Methodology rationale: what is measured, why, and where it is decided

Purpose: every measurement and phase of the CMP656 study with its reason and the record that fixes it. "Why" cites the
proposal section it serves or the validity threat it addresses; the original proposal PDF stays the source of truth
(`.tmp/N26120408_AliBurakPekisik.pdf`). Where a reason is not written in an ADR, the entry says so and the item appears in the
[gap list](#gap-audit). ADR links resolve inside `docs/decisions/`.

The proposal's central question (proposal section 3) is the cost of resolver mitigations to legitimate clients, measured
together with amplification and resolver resource use, relative to an idle baseline.

## 1. Phases and pairing

| Item | What is measured | Why | Decided in |
| --- | --- | --- | --- |
| Idle baseline ("before") | Benign low-rate stream alone: client success/latency and resolver CPU/memory with no attack | The cost of a mitigation is defined relative to the same resolver and profile at idle (proposal section 3); a bare success rate would not separate attack cost from normal cost | [0008](../decisions/0008-paired-experiment-planning.md), [0015](../decisions/0015-valid-client-observations.md), [0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md) |
| Loaded phase ("after") | The same benign stream concurrent with the controlled attack stream | The proposal requires concurrent controlled attack and benign streams | [0013](../decisions/0013-bounded-native-stream-exercise.md), [0021](../decisions/0021-explicit-rate-calibration.md) |
| Pairing and order | One adjacent idle then loaded pair per resolver/profile/rate/repetition; the seeded cell order is preserved | Pairing makes the difference matched. Baseline precedes load so attack after-effects cannot contaminate the reference phase; resets and bounded quiescence do not remove every after-effect (backlog, infrastructure caches, memory growth, connection state, CPU-frequency and scheduler state; seen directly in Hickory relaxed and BIND 9.16.2). Cost: the order is not counterbalanced, so order and time effects can bias delta, disclosed as the likely reason for the small negative delta p50. This reason was written retrospectively (2026-12-07), not in the original ADR | [0008](../decisions/0008-paired-experiment-planning.md) (amendment), [0012](../decisions/0012-paired-preflight-and-affinity.md) |
| Fresh namespaces | Per-phase unique query owners and external NS target TLDs; the benign wildcard is scoped to its own namespace | Fresh names stop cache hits across phases and runs (proposal sections 2/3: unique query names per run) | [0009](../decisions/0009-dnssim-phase-workloads.md), [0038](../decisions/0038-sixty-second-multi-pass-sensitivity-arm.md) for per-pass namespaces |
| Cache reset and proof | Native warm, reset, miss, refill and final reset per phase, with counters or dumps; Hickory has no flush so it uses a supervised restart plus kernel UDP counters | Fresh caches between matched measurements (proposal section 3); a reset acknowledgement alone is not proof | [0012](../decisions/0012-paired-preflight-and-affinity.md), [0004](../decisions/0004-native-bind-adapters.md), [0005](../decisions/0005-unbound-and-native-adapter-contract.md), [0006](../decisions/0006-knot-manager-and-capabilities.md), [0007](../decisions/0007-powerdns-native-evidence.md), [0039](../decisions/0039-hickory-dns-extension.md) |
| Quiescence after load | Repeated native and kernel samples plus guarded DNS silence on the captures after the resource window closes | One zero gauge does not show outstanding work ended; late work would contaminate cost windows and the next phase. Validity is a gate; it is not claimed as full drain | [0018](../decisions/0018-native-activity-snapshots.md), [0019](../decisions/0019-bounded-captured-quiescence.md), [0035](../decisions/0035-late-reply-icmp-and-historical-control-plane-wait.md), [0039](../decisions/0039-hickory-dns-extension.md) |
| Separate pinned cores | Singleton physical-core assignment per role, verified live; SMT siblings not counted as separate cores | The proposal requires separate CPU cores so generators and observers do not perturb the resolver | [0012](../decisions/0012-paired-preflight-and-affinity.md), [0020](../decisions/0020-instrumented-runtime-task-census.md) |
| Serialized execution | One native run at a time, foreign-container check first, builds and heavy tests kept away | Protects measurement validity on one shared VM and Docker engine | [0042](../decisions/0042-native-serialization-and-offline-parallelism.md), [0027](../decisions/0027-immutable-study-registration-and-checkpoints.md) |

## 2. Workload parameters

| Item | Why | Decided in |
| --- | --- | --- |
| 1,000 attack QPS, 5 benign QPS | The original files hold 10,000 attack rows, which is one 10 s pass at 1,000 QPS; the benign stream stays at or below 10 QPS so it measures a legitimate client, not load. Rates were calibrated by pilots so generators are not the bottleneck; they stay provisional candidates, not capacity claims | [0021](../decisions/0021-explicit-rate-calibration.md), [0025](../decisions/0025-evidence-bound-short-window-protocol.md), [0017](../decisions/0017-bounded-wire-delivery.md) |
| 10 s window | Keeps the original rows and multiplicity without recycling or replacing them; a bounded window, not sustained capacity | [0025](../decisions/0025-evidence-bound-short-window-protocol.md) |
| 60 s sensitivity arm | Tests whether the 10 s conclusions depend on window length, with six fresh-namespace passes of the unmodified rows; still bounded | [0038](../decisions/0038-sixty-second-multi-pass-sensitivity-arm.md), [0043](../decisions/0043-powerdns-sixty-second-pilot-rerun.md) |
| Wire pacing (not process overlap) | Delivered rate is judged from actual packet times, since average counts and process overlap can hide bursts | [0017](../decisions/0017-bounded-wire-delivery.md) |

## 3. Topology and DNSSEC arms

| Item | Why | Decided in |
| --- | --- | --- |
| Separate containers on an isolated internal lab | The proposal extends dnssim into independent containers with only lab-owned DNS servers | [0002](../decisions/0002-python-foundation.md), [0003](../decisions/0003-dnssim-smoke-topology.md) |
| Loopback audit | The original `127.0.0.89` wildcard targets do not give equivalent destinations after the split; listener behaviour and Unbound's localhost guard differ | [0010](../decisions/0010-bounded-loopback-audit.md), [0011](../decisions/0011-explicit-delegation-target-treatments.md) |
| Isolated sink (default) | A closed DNS sink gives common, observable targets for every resolver while native guards stay enabled | [0011](../decisions/0011-explicit-delegation-target-treatments.md), [0026](../decisions/0026-pre-stream-sink-kernel-observations.md) for the sink's ICMP defaults |
| Original-loopback arm | Tests how sensitive the sink-based conclusions are to substituting the sink (open question Q04); self-directed targets, guard behaviour is an outcome | [0037](../decisions/0037-original-loopback-topology-arm.md) |
| Unsigned arm | Baseline mechanism without validation | [0025](../decisions/0025-evidence-bound-short-window-protocol.md) |
| Owned-signed arm | The proposal discusses DNSSEC-validated aggressive caching; public-root trust cannot authenticate the owned root, so a diagnostic with an owned KSK must pass first | [0022](../decisions/0022-owned-dnssec-controls.md), [0024](../decisions/0024-clean-signed-rate-pilots.md) |

## 4. Resolvers, profiles and controls

| Item | Why | Decided in |
| --- | --- | --- |
| Native profiles (default, tightened, relaxed) | The proposal sweeps each resolver's native limit; names and units stay native, equal numbers do not mean equal protection | BIND [0004](../decisions/0004-native-bind-adapters.md), Unbound [0005](../decisions/0005-unbound-and-native-adapter-contract.md), PowerDNS [0007](../decisions/0007-powerdns-native-evidence.md) |
| Knot default only | The pinned manager exposes no verified adjustable outgoing-query budget; no limit is invented | [0006](../decisions/0006-knot-manager-and-capabilities.md), [0023](../decisions/0023-default-only-knot-intervention.md) |
| Lab-built Knot variants | The proposal requires three limits per resolver; compile-time `KR_COUNT_NO_NSADDR_LIMIT` variants of the stable tag, compared only within the build | [0033](../decisions/0033-source-built-knot-budget-variants.md) |
| Hickory DNS (official image and source-built variants) | Optional proposal extension; recursor limits are compile-time constants, so official is default only and variants change `MAX_GLUELESS_FOLLOW` only; never pooled | [0039](../decisions/0039-hickory-dns-extension.md) |
| Historical BIND 9.16 controls | The original dnssim variants are reproduction controls; default profile only because older builds may not know the newer setting | [0034](../decisions/0034-historical-bind-916-controls.md), [0035](../decisions/0035-late-reply-icmp-and-historical-control-plane-wait.md), [0036](../decisions/0036-bind-916-controls-arm-composition.md) |

## 5. Metrics

| Metric | What and why | Decided in |
| --- | --- | --- |
| Success, timeout, late-reply categories | A benign answer counts only with the expected content (A212) and a native completion before the deadline; failures keep their category. Late answers after the two-second deadline are client failures, not a reason to void the pair | [0015](../decisions/0015-valid-client-observations.md), [0035](../decisions/0035-late-reply-icmp-and-historical-control-plane-wait.md) |
| p50 latency | Median of successful answers; robust central view of client latency | [0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md) |
| p95 latency | Tail of successful answers, descriptive, only with at least 20 successes; the median alone hid Hickory's and BIND 9.16.6's tail cost | [0040](../decisions/0040-p95-tail-latency-reporting.md), [0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md) |
| CPU in the send window | Resolver CPU over complete clock-aligned intervals inside the common send window, so idle time before or after the load does not dilute cost; separate from the longer observation interval | [0021](../decisions/0021-explicit-rate-calibration.md), [0014](../decisions/0014-raw-packet-and-resource-collectors.md), [0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md) |
| Memory maxima | Sampled cgroup usage maxima; not RSS or true peaks | [0014](../decisions/0014-raw-packet-and-resource-collectors.md) |
| Capture factors (amplification) | Namespace-tagged UDP/TCP DNS messages, capture records and IPv4 bytes per observed attack input, kept separate; points are not summed | [0016](../decisions/0016-windowed-offline-amplification.md), [0014](../decisions/0014-raw-packet-and-resource-collectors.md) |
| Runtime task census | Instrumented placement audit, kept out of clean cost measurements | [0020](../decisions/0020-instrumented-runtime-task-census.md) |
| Tools named in the proposal but not used: valgrind (callgrind) and resperf | The proposal lists them as installed in the dnssim image. Resolver CPU was read from container (cgroup) statistics, as proposal section 2 states. dnssim uses valgrind to run `named` under callgrind for instruction profiles; instrumentation slows the resolver heavily, which would change the concurrent-load timing and benign latency this study measures, and it is BIND-specific. dnssim uses resperf to find maximum throughput (ramp-up) or send at a constant rate; both streams here use dnsperf at a fixed rate (`-Q`) with per-query verbose output (`-v`), which client validation joins with packets. Rationale written retrospectively (2026-12-08); no ADR recorded it | proposal section 2; `src/dns_mitigation_lab/experiments/streams.py`; [0013](../decisions/0013-bounded-native-stream-exercise.md), [0015](../decisions/0015-valid-client-observations.md) |

## 6. Replication, validity and exclusions

| Item | Why | Decided in |
| --- | --- | --- |
| At least five repetitions | Proposal requirement; the paired run is the unit of replication, not the query | [0008](../decisions/0008-paired-experiment-planning.md), [0025](../decisions/0025-evidence-bound-short-window-protocol.md), [0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md) |
| Frozen protocol bound to capacity evidence | Prevents mixed code or parameters; stale evidence leaves a draft | [0025](../decisions/0025-evidence-bound-short-window-protocol.md) |
| Immutable registration, checkpoints, recovery | Raw evidence stays immutable; failed and invalid attempts stay visible; three attempts per planned pair | [0027](../decisions/0027-immutable-study-registration-and-checkpoints.md), [0028](../decisions/0028-native-study-dispatch-and-archived-validity.md), [0029](../decisions/0029-scoped-interrupted-attempt-recovery.md) |
| Finite continuations | After a pair exhausted its attempts, finish the study with at most three native batches, identical frozen source and thresholds, never relabelling credit | [0032](../decisions/0032-finite-study-continuation-batches.md) |
| Aggregation and exports | Explicit missingness; standard figures from verified aggregates | [0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md), [0031](../decisions/0031-standard-scientific-exports-and-report-provenance.md) |
| Not-measurable declarations, uncredited extraction, selection bias | A cell that cannot satisfy the unchanged rules is declared, not forced; its failed attempts are described, never credited; the bias of excluding the strongest-effect cells is stated | [0036](../decisions/0036-bind-916-controls-arm-composition.md), [0039](../decisions/0039-hickory-dns-extension.md), [0041](../decisions/0041-uncredited-extraction-and-selection-bias.md) |
| Sink kernel observations | ICMP defaults can change retries and work, so they are archived per phase and compared | [0026](../decisions/0026-pre-stream-sink-kernel-observations.md) |
| Pilot re-run and selection among valid pilots | Infrastructure-gate re-runs and which valid pilot was bound are audited for every frozen protocol | [0043](../decisions/0043-powerdns-sixty-second-pilot-rerun.md), [audit](../results/pilot-selection-audit.md) |

## 7. Owner decisions recorded elsewhere

- No upstream submission of the lab extension (2026-12-07): [proposal compliance, owner decision](proposal-compliance.md#2026-12-07-owner-decision-no-upstream-submission). The proposal's planned contribution is deliberately not fulfilled.
- Repository files that were deleted in the working tree before the first session, decided by the owner on 2026-12-07:
  root `CLAUDE.md` stays deleted (its foundation-day status text, such as stopping after every milestone, is stale and
  would conflict with `.claude/CLAUDE.md`, which imports AGENTS.md); `README.md` was rewritten to match the current project;
  [ADR 0001](../decisions/0001-project-layout.md) was restored unchanged under a superseded-by-ADR-0002 header.
- Branch, commit and speak-Turkish conventions: [CONTRIBUTING.md](../../CONTRIBUTING.md) and AGENTS.md.

## ADR index (0001 to 0046)

0001 [project layout, superseded](../decisions/0001-project-layout.md); 0002 [Python foundation](../decisions/0002-python-foundation.md); 0003 [dnssim smoke topology](../decisions/0003-dnssim-smoke-topology.md);
0004 [BIND adapters](../decisions/0004-native-bind-adapters.md); 0005 [Unbound and adapter contract](../decisions/0005-unbound-and-native-adapter-contract.md);
0006 [Knot manager](../decisions/0006-knot-manager-and-capabilities.md); 0007 [PowerDNS evidence](../decisions/0007-powerdns-native-evidence.md);
0008 [paired planning](../decisions/0008-paired-experiment-planning.md); 0009 [phase workloads](../decisions/0009-dnssim-phase-workloads.md);
0010 [loopback audit](../decisions/0010-bounded-loopback-audit.md); 0011 [target treatments](../decisions/0011-explicit-delegation-target-treatments.md);
0012 [preflight and affinity](../decisions/0012-paired-preflight-and-affinity.md); 0013 [bounded stream exercise](../decisions/0013-bounded-native-stream-exercise.md);
0014 [raw collectors](../decisions/0014-raw-packet-and-resource-collectors.md); 0015 [valid client observations](../decisions/0015-valid-client-observations.md);
0016 [offline amplification](../decisions/0016-windowed-offline-amplification.md); 0017 [bounded wire delivery](../decisions/0017-bounded-wire-delivery.md);
0018 [activity snapshots](../decisions/0018-native-activity-snapshots.md); 0019 [captured quiescence](../decisions/0019-bounded-captured-quiescence.md);
0020 [task census](../decisions/0020-instrumented-runtime-task-census.md); 0021 [rate calibration](../decisions/0021-explicit-rate-calibration.md);
0022 [owned DNSSEC controls](../decisions/0022-owned-dnssec-controls.md); 0023 [Knot default only](../decisions/0023-default-only-knot-intervention.md);
0024 [signed pilots](../decisions/0024-clean-signed-rate-pilots.md); 0025 [short-window protocol](../decisions/0025-evidence-bound-short-window-protocol.md);
0026 [sink kernel observations](../decisions/0026-pre-stream-sink-kernel-observations.md); 0027 [registration and checkpoints](../decisions/0027-immutable-study-registration-and-checkpoints.md);
0028 [study dispatch](../decisions/0028-native-study-dispatch-and-archived-validity.md); 0029 [scoped recovery](../decisions/0029-scoped-interrupted-attempt-recovery.md);
0030 [aggregation and missingness](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md); 0031 [scientific exports](../decisions/0031-standard-scientific-exports-and-report-provenance.md);
0032 [continuation batches](../decisions/0032-finite-study-continuation-batches.md); 0033 [Knot source variants](../decisions/0033-source-built-knot-budget-variants.md);
0034 [BIND 9.16 controls](../decisions/0034-historical-bind-916-controls.md); 0035 [late-reply ICMP](../decisions/0035-late-reply-icmp-and-historical-control-plane-wait.md);
0036 [bind-916 arm](../decisions/0036-bind-916-controls-arm-composition.md); 0037 [original-loopback arm](../decisions/0037-original-loopback-topology-arm.md);
0038 [60 s arm](../decisions/0038-sixty-second-multi-pass-sensitivity-arm.md); 0039 [Hickory DNS](../decisions/0039-hickory-dns-extension.md);
0040 [p95 reporting](../decisions/0040-p95-tail-latency-reporting.md); 0041 [uncredited extraction](../decisions/0041-uncredited-extraction-and-selection-bias.md);
0042 [serialization and parallelism](../decisions/0042-native-serialization-and-offline-parallelism.md); 0043 [PowerDNS 60 s re-run](../decisions/0043-powerdns-sixty-second-pilot-rerun.md);
0044 [CacheFlush extension](../decisions/0044-cacheflush-extension.md) (cache-size calibration, warm-up deviation, miss rule, amendment 1);
0045 [query-budget binding diagnostics](../decisions/0045-query-budget-binding-diagnostics.md);
0046 [paired native budget mitigation cost](../decisions/0046-native-budget-mitigation-cost.md).

## Gap audit

[0046, joint native-budget cost](../decisions/0046-native-budget-mitigation-cost.md) adds a separate
30-pair follow-up: original attack inputs with an explicitly changed legitimate CNAME mix, native
PowerDNS query budget versus Unbound global quota, and separate idle restriction/extra attack cost.
Capacity admission, one study pacing rejection and frozen provenance remain explicit. This is a
setting intervention, not matched security-patch overhead. See [actual results](../results/native-budget-cost-2026-12-12.md).

Subsequent decision: [0045, native query-budget binding diagnostics](../decisions/0045-query-budget-binding-diagnostics.md)
separates low-rate PowerDNS/Unbound positive-chain probes from the completed attack studies.
It records the resetting Unbound counter, separate global-quota intervention, setup failures and
adaptive quota-16 follow-up. [Results](../results/query-budget-diagnostics-2026-12-12.md) do not
claim concurrent attack-cost evidence.

Gaps found when this document was written (2026-12-07) and what was done:

| # | Decision without a recorded rationale | Resolution |
| --- | --- | --- |
| G1 | Why baseline runs before the loaded phase | Reviewer decision recorded as a dated retrospective amendment in ADR 0008 (explicitly not written originally) and in section 1 |
| G2 | p95 tail-latency reporting | ADR 0040 |
| G3 | Uncredited-extraction policy and selection-bias statement (applied in ADR 0039 text only) | ADR 0041 |
| G4 | Native serialization versus build and offline parallelism (owner request 2026-12-07; was only in AGENTS.md style notes) | ADR 0042 |
| G5 | Owner decision not to submit upstream | Already in proposal compliance; linked in section 7, no ADR needed |
| G6 | Pilot re-run selection, first found for PowerDNS 60 s only | [Full audit of all frozen protocols](../results/pilot-selection-audit.md) (script `scripts/pilot_selection_audit.py`); ADR 0043 references it. Finding: 18 cells skipped an earlier valid pilot; the rule that chose the later one was not written down |
| G8 | Pre-existing deletions of root CLAUDE.md, README.md and ADR 0001 had no recorded owner decision | Recorded in section 7 and AGENTS.md; README rewritten, ADR 0001 restored as superseded, CLAUDE.md deletion committed |
| G9 | valgrind and resperf (named in proposal section 2) were not used and no record said why | Rationale added to section 5 (2026-12-08) |
| G10 | CacheFlush row attributed the PowerDNS exclusion to its 5 s cache pruning, contradicting ADR 0044 Amendments 7 and 8 | Row corrected (2026-12-08) |
| G7 | Rate rationale for 1,000/5 QPS and the 10 s window is spread over ADR 0021/0025 as "candidate, provisional" | Collected in section 2; no ADR claims calibrated capacity |

## CacheFlush extension decisions (ADR 0044)

| Decision | Reason |
| --- | --- |
| Miss = resolver outgoing query with the warm qname at or after client send time (minus 5 ms tolerance) | Independent capture evidence; answer TTL is secondary because TTL rewriting differs per resolver |
| Warm-up phase with its own pcap, different order from the window | A hit needs a prior fetch; the separate pcap proves every name was fetched without polluting window evidence; different order avoids order-dependent eviction artefacts. Deliberate deviation from the idle-baseline-only structure |
| Control-only per-resolver cache calibration (3 consecutive 100 percent hit runs, study size 2 x smallest) | Native defaults are far larger than a short window can fill; a smaller calibrated cache makes eviction observable without inventing resolver semantics |
| Two miss fractions (of answered and of warm set) | Keeps failures visible as a separate legitimate-client cost |
| PowerDNS search stop equals largest doubling not above 2 x default | Rule declared before computing the number; prose estimate corrected in amendment 1 |
| Knot results never called LRU | v6.5.1 can clear the whole LMDB cache; log markers recorded as secondary evidence |
| Native cache-open refusal counts as a failed size (amendment 2) | Deterministic property of the size, proven from the retained resolver log; identical infrastructure passes at larger sizes |
| Three consecutive warm-proof failures fail the size (amendment 3) | The pipeline's own native cache proof says nothing is retained; three runs guard against a one-off fluke |
| Calibrated sizes may be search-bound limited (amendment 4) | BIND, Unbound and PowerDNS passed at their declared start; reported as an upper bound, not a measured knee |
| Study scoped to four resolvers (amendments 6 to 8) | PowerDNS and Hickory failed three pilot attempts per cell inside the quiescence stage (PowerDNS: half-closed resolver-to-authority TCP sockets past the deadline; Hickory: upstream DNS still draining into the quiescence interval); declared not measurable, attempts retained. PowerDNS's 5 s record-cache pruning is a calibration observation, not the exclusion reason |
| Continuation after the host crash as an annotated 40-pair combination plus 38-pair sensitivity (amendments 10 to 13) | The reboot changed only host MemTotal, which the protocol identity gate binds; a fresh frozen protocol identical in every other bound field and an identical seeded order let the two missing pairs complete without mixing sources; both the combination and the original-only line are shown so the reader can see no cell conclusion depends on the two pairs |
| Pilot plans regenerated from unchanged source; one pilot re-run only after an amendment citing the failed pacing gate (amendment 12) | Plan input hashes bind protocol.py; the first-pass-selection rule needs a declared reason before any re-run |
| One continuation attempt per invocation (`scripts/continue_cacheflush.py`) | An earlier runner started a further attempt before the previous outcome was read and consumed budget; reading each outcome first is enforced structurally |
| Uncredited offline extraction of the 12 failed PowerDNS/Hickory pilot attempts, no new runs (amendment 15) | ADR 0041 covers failed attempts of not-measurable cells; new attempts would fail the same unchanged quiescence gate and add nothing beyond the raw evidence; rows are labelled, never pooled, and the selection bias is stated |
