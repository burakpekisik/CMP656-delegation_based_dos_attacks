# Proposal compliance and development checkpoints

Source of truth: the owner's original `.tmp/N26120408_AliBurakPekisik.pdf`, three pages, reviewed
directly on 2026-12-05. SHA-256:
`08b5d5561ff10c8c8140b44ae6ee55599ec88f23380d34eb2af44bc4a0a3254d`.
The PDF is local/ignored; this map records its requirements without replacing or modifying it.
Section references below use the proposal's numbered sections, not repository document headings.

## Current status against the proposal (2026-12-08)

Rechecked against `.tmp/proposal-extracted.txt`. This table supersedes the status columns of the dated sections below, which are kept
as the development history (for example the requirement table under "Registered native study dispatch" still says no campaign had run).

| Proposal requirement (section) | Current status | Evidence |
| --- | --- | --- |
| Mitigation cost to legitimate clients at default, tightened and relaxed limits (1, 3; main contribution) | Done for BIND 9.18/9.20, Unbound and PowerDNS, unsigned and owned-signed; Knot official image default-only, tightened/relaxed only as lab-built source variants | [final results](../results/study-2026-12-06.md), [extension results](../results/extension-arms-2026-12-07.md), ADR 0023, ADR 0033 |
| Cross-version and cross-implementation measurement (3) | Done: BIND 9.18 and 9.20, Unbound, Knot 6, PowerDNS; BIND 9.16.6/9.16.33 historical controls (9.16.2 not measurable) | same; ADR 0034 to 0036 |
| Extend dnssim, use its published image (2) | Done; original query/referral files adapted, never replaced | [workloads](../experiments/workloads.md), ADR 0002, ADR 0009 |
| Isolated Docker lab, loopback addresses, no third-party resolver (1) | Done; isolated sink primary, original-loopback collected as a separate arm | ADR 0011, ADR 0025, ADR 0037 |
| Separate pinned cores (3) | Done for startup and sampled runtime placement; continuous affinity and host exclusivity not established (VM) | ADR 0012, ADR 0020 |
| Concurrent attack and low-rate benign dnsperf streams, idle baseline (3) | Done; 1,000 attack QPS and 5 benign QPS, 10 s windows, plus a 60 s six-pass sensitivity arm | ADR 0021, ADR 0025, ADR 0038 |
| Amplification from tcpdump; CPU and memory from container statistics (2, 3) | Done as namespace-tagged observation-window factors (not physical-wire amplification of one trigger) and send-window cgroup CPU | ADR 0014, ADR 0016, ADR 0030 |
| Unique names per run, caches flushed, at least five repetitions (3) | Done: 130 of 130 valid pairs in 26 cells; every extension arm five per measurable cell | ADR 0027, ADR 0032 |
| Plot amplification against benign success while sweeping limits (3) | Done (`mitigation-cost` figure); benign success is 1 in every cell of the 130-pair study, so the trade-off is flat there (the historical BIND 9.16.6 control and CacheFlush show costs) | [portable report](../results/published/report.md) |
| Tools: tcpdump, dnsperf used; valgrind, resperf not used (2) | Deviation with a recorded reason | [methodology rationale, section 5](methodology-rationale.md#5-metrics) |
| Extended lab offered upstream (3) | Not done by owner decision (2026-12-07); material kept in `contrib/dnssim-extension` | section below |
| Optional: Hickory DNS (2) | Done: 15 of 15 measurable unsigned pairs; source-built relaxed and owned-signed not measurable | ADR 0039 |
| Optional: CacheFlush (3) | Done: 40 of 40 valid pairs for four resolvers; PowerDNS and Hickory not measurable, their 12 failed pilots shown as uncredited rows | ADR 0044, [CacheFlush results](../results/cacheflush-extension-2026-12-07.md) |

Open for delivery, not for measurement: one consolidated final report in the course's required format (owner to supply the format).

## Native query-budget diagnostics (2026-12-12)

Completed follow-up for original proposal section 3: [ADR 0046](../decisions/0046-native-budget-mitigation-cost.md)
and [joint native-budget cost results](../results/native-budget-cost-2026-12-12.md) add 30 valid
paired observations, five per setting, combining concurrent original attack traffic with a new
explicit positive-chain legitimate mix. PowerDNS low budget trades lower tagged upstream work
for direct user loss; Unbound low global quota loses users without a lower median attack factor.
Idle/load comparison separates restriction cost already present at idle from extra attack harm.
One pacing rejection and all capacity/setup attempts stay separate; source/config/lock stayed
frozen. This is an exploratory, unsigned, short-window two-resolver intervention, not full
official-profile coverage, a representative traffic estimate or isolated security-patch overhead.

Follow-up: [ADR 0045](../decisions/0045-query-budget-binding-diagnostics.md)
and [query-budget results](../results/query-budget-diagnostics-2026-12-12.md) add separate native
PowerDNS/Unbound binding diagnostics for proposal section 3's mitigation-cost question. Five
fresh-name probes per setting/path establish repeatable direct response differences at low
budgets and an Unbound global-quota log reason. They do not add original-workload repetitions,
concurrent attack/resource-cost evidence or a complete causal trade-off. The altered positive
CNAME paths and adaptive quota-16 check are explicitly labelled; previous studies remain unchanged.

## Native timeout/feedback correction (2026-12-06)

The unchanged original PDF section3 requires retaining legitimate failures and observed input
denominators. The native2.11.2 timeout format is now separate from completions/latency; observed
timeout rows reconcile with reported loss, and benign questions join unanswered client packets.
Matched ICMP type3/code3 feedback quoting captured resolver UDP packets remains transport evidence
outside DNS input counts. Unknown/foreign/truncated feedback stays rejected; quiescence still
blocks post-candidate ICMP. Missing historical timeout detail stays missing.

592tests pass on Python3.11/3.13 with lint/config/package checks in the profile worktree. Fresh
analysis of the unchanged signed Knot1000QPS pair71b84eee33 accepts108native timeouts and6matched
feedback records alongside10000attackinputs/100expectedbenignanswers; delivery/headroom pass,
335rawfiles stay unchanged and the earlier rejected analysis is retained. This does not establish
campaign repetitions or mitigation causality. See [native records](../experiments/native-timeouts.md).

## Coverage

### Completed bounded study and final publication (2026-12-06)

Original PDF sections 1–3 were reread after actual collection. The combined study now contains 130
distinct valid baseline/load pairs: five repetitions in each of 26 supported native/profile/DNSSEC
cells. It observes 13,000/13,000 expected benign answers and 1,300,000 attack inputs; 20 invalid and 10
failed attempts remain separate. Native measurement source/config/lock stayed unchanged, all
three registrations remain individually incomplete, and the finite operational continuation
amendment is explicit. The 53 pre-restart valid pairs were preserved; native environment and cleanup
were revalidated before the remaining 77. Manifests trace 38,900 raw files and 780 captures.

Actual per-run JSON/CSV, paired descriptive latency/resource results, native limits and standalone
PDF/SVG/PNG figures are published. The 724 tests pass on Python 3.11/3.13 with lint/config/build checks;
publication bytes and supported-cell repetition counts are independently verified. Read
[final findings and evidence](../results/study-2026-12-06.md). The central result is no observed
benign-answer loss under these short controlled conditions, alongside increased resolver CPU
and substantial unsigned Knot variability. This is not general attack immunity or a causal
mechanism result. Default-only Knot, 20 unavailable planned observations, short windows, sampled
placement/quiescence, conditional latency, shared VM host and windowed capture-factor limits
remain explicit. Historical controls are retained; optional Hickory/CacheFlush and an upstream
contribution are not claimed as completed by this study.

### Explicit finite continuation amendment (2026-12-06)

Original PDF section3 requires actual paired observations with at least five repetitions, alongside
controlled loads and legitimate-client costs. The first main registration contains44 valid pairs,
9 invalid and3 failed attempts. Three infrastructure rejections exhausted one planned pair.
The prospective operational amendment preserves all44 valid observations and completes only
the86 missing scientific pairs in separately registered finite batches. Measurement package,
protocol, workload settings, admission thresholds and source fingerprints remain unchanged.
At most three registrations (nine cumulative attempts per scientific condition) are permitted;
this amended retry planning is explicitly disclosed. No incomplete native registration is relabelled
complete. Final combined coverage still requires130 distinct valid pairs, five per supported cell.
Actual continuation collection remains pending; see
[ADR0032](../decisions/0032-finite-study-continuation-batches.md).

### Frozen capacity protocol and actual native study validation (2026-12-06)

Original PDF sections1–3 were reread after full native validation. All26 supported capacity cells
now pass fresh analyses from one frozen source identity. The frozen protocol requires130 actual
study pairs and retains20 unavailable planned Knot observations. A separate actual setup-interruption
diagnostic verified scoped Docker cleanup, preserved20 partial raw files, fresh same-condition
retry and one complete paired study observation. Both phases passed delivery, infrastructure
headroom, treatment and bounded-quiescence checks;100/100 benign inputs returned expected
answers and10,000 attack inputs were observed. Native JSON/CSV and12 standalone figure exports
were produced with immutable input/output provenance. This diagnostic is excluded from the
main study and establishes no five-repetition mitigation-cost result. Actual main campaign
collection and final interpretation remain pending; see
[native study validation](../experiments/native-study-validation.md).

The subsequent development registration `campaign-20261206T113516Z-ecb8d0e1889b` is excluded
in full after an external housekeeping overlap was identified in its first baseline. Its original
native classifications and bytes remain preserved; no metric threshold was changed. Final main
collection starts from a new registration after housekeeping, and receives no credit from either
control registration.

### Scientific exports and readable campaign reports (2026-12-06)

Original PDF section3 explicitly calls for amplification versus benign-success plots while sweeping
native limits, relative client latency and resolver resource comparisons. The offline renderer now
exports separate DNSSEC/resolver/profile observations, paired latency/resource differences and
distinct capture factors as standard PDF/SVG/PNG figures plus a sourced English report. Incomplete
counts, missing latency, native settings and short-window limitations remain explicit. Synthetic
publication tests and visual checks exercise export integrity without inventing native results.
The 26 native capacity cells now have positive evidence, with earlier rejected attempts preserved;
fresh final-parser analyses, protocol freezing, native interruption validation and 130 actual valid
study pairs remain pending. See
[ADR0031](../decisions/0031-standard-scientific-exports-and-report-provenance.md).

### Paired-run aggregation and CSV (2026-12-06)

Original PDF section3 defines the main mitigation-cost outcome: legitimate success/latency against
idle baseline, alongside amplification and resolver CPU/memory, with at least five repetitions.
The offline aggregator now verifies credited study evidence and publishes per-run paired JSON/CSV,
equal-weight cell summaries, failure denominators, missing conditional latency and explicit
unsupported/missing repetitions. It estimates no p99 and preserves observation/send resource
windows and capture-factor semantics. Synthetic tests cover missingness, run weighting, repetition
counts and immutable evidence joins. Native campaign observations and final plots remain pending;
pilot capacity checks are not scientific repetitions. See
[ADR0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md).

### Scoped interrupted-attempt recovery (2026-12-06)

Original PDF sections2–3 require an isolated dnssim extension, preserved observations and fresh
names/cache preparation between actual repetitions. Explicit recovery now inspects only a
registered attempt's Docker ownership, closes its native/helper objects, preserves partial raw
evidence and publishes new hashed processed diagnostics. Failed cleanup blocks dispatch; retries
receive fresh namespaces. Synthetic tests verify ownership, incomplete evidence, preserved
invalidity and cleanup-proof integrity. Native interruption validation and repeated measurements
are still pending. See [ADR0029](../decisions/0029-scoped-interrupted-attempt-recovery.md).

### Registered native study dispatch (2026-12-06)

Original PDF sections1–3 were reread from the unchanged source PDF. The registered study path now
uses the existing paired native engine, full reproduction records, clean optional signed zones,
cache preparation, concurrent streams and independent raw observations. Explicit study identities,
frozen protocol copies and per-campaign actual sink settings are checked before valid journal
credit. Legitimate failures remain measurements; invalid infrastructure conditions remain invalid.
Synthetic tests cover archived classification, setup failures, fresh registered identities, stop
boundaries and cleanup guards. Native capacity remains in progress; no study repetitions are
claimed. Scoped interrupted-attempt recovery, final current-source capacity reanalysis, frozen
protocol publication, five actual pairs per supported cell and aggregate mitigation-cost plots
remain pending. See [ADR0028](../decisions/0028-native-study-dispatch-and-archived-validity.md).

| Proposal requirement | Current evidence | Status and remaining work |
| --- | --- | --- |
| Sections 1/3: mitigation cost to legitimate clients is the main contribution. | [Protocol draft](experiment-protocol-draft.md), paired baseline/load plan and validated bounded expected-answer/client-latency observations. | Research objective preserved; calibrated repeated mitigation-cost inference remains pending. |
| Sections 2/3: extend original dnssim and use its published image. | [Lab smoke](../lab-smoke.md), source/image pins and [original-file materializer](../experiments/workloads.md). | Functional topology, namespaced full query/referral inputs and bounded native execution verified; calibrated campaign pending. |
| Sections 2/3: BIND 9.18/9.20, Knot 6, Unbound, PowerDNS. | [BIND](../resolvers/bind.md), [Knot](../resolvers/knot.md), [Unbound](../resolvers/unbound.md), [PowerDNS](../resolvers/powerdns.md). | All five required selections have verified default functional support; patch/build freeze remains pending. |
| Section 3: default/tightened/relaxed native limits. | BIND/Unbound/PowerDNS profiles and explicit unsupported Knot cells in the plan. | Partial. Knot intervention Q01 is unresolved; no unrelated limit is substituted. |
| Sections 1/3: contain attack amplification and CPU cost with current protections. | Native settings, bounded raw resources and tagged windowed query counts; [open questions](../open-questions.md). | No calibrated efficacy comparison. The signed [functional diagnostic](../experiments/dnssec.md) now establishes native validation and bounded NSEC reuse, while attack protection/signed campaign integration remain pending (Q02); full native referral guards remain intact (Q05). |
| Sections 1/3: isolated Docker, separate resolver containers on a shared network. | Internal network, no published ports, explicit lab root/authority evidence and opt-in closed-DNS sink. | Functional isolation and bounded target path verified. Internal RFC1918 topology and optional wildcard remap are disclosed refinements; original-loopback remains the control/default ([ADR 0003](../decisions/0003-dnssim-smoke-topology.md), [ADR 0011](../decisions/0011-explicit-delegation-target-treatments.md)). |
| Section 3: containers pinned to separate CPU cores. | [Paired preflight](../experiments/preflight.md) and [runtime task audit](../experiments/runtime-affinity.md): distinct physical cores and native task masks sampled during send windows. | Startup and sampled runtime placement verified; continuous affinity, host exclusivity and calibrated generator/authority headroom remain unestablished. |
| Section 3: concurrent controlled attack and low-rate benign dnsperf streams. | [Bounded exercise](../experiments/streams.md) and [wire delivery](../experiments/delivery.md) join native dnsperf clocks/commands with packet input counts, pacing and common windows. | Low-rate bounded delivery verified. The separate [rate pilot](../experiments/calibration.md) verifies candidate delivery and sampled infrastructure headroom; final rates/profile calibration and sustained campaign validity remain pending. |
| Section 3: success/latency relative to an idle baseline. | [Client validation](../experiments/client-metrics.md) joins client packets with native completions and expected A212 content in both matched phases. | Bounded input/answer/client-latency validation verified for five default selections. Tail protocol, calibrated rates, repeated comparisons and mitigation-cost inference remain pending. |
| Section 3: unique query names per run, caches flushed between runs. | Actual namespaces/full bundles, fresh retry identities, native cache lifecycle and [activity snapshots](../experiments/native-activity.md) before/after observation. | Preparation and native sampled state verified. Complete outstanding-work drain remains pending; reset acknowledgement or zero snapshots alone are insufficient. |
| Section 3: each configuration repeated at least five times. | Config rejects fewer than five; planner preserves all cells/repetitions. | Scheduling verified; no repeated research campaign has run. |
| Sections 2/3: amplification from tcpdump; CPU/memory from container statistics. | [Raw observations](../experiments/observations.md), [client validation](../experiments/client-metrics.md) and [offline analysis](../experiments/amplification.md). | Raw accounting, expected client answers/latency and tagged UDP/TCP windowed query/capture factors verified. Full amplification/drain, physical-wire interpretation, sustained capacity and calibrated comparisons remain pending. |
| Section 3: extended lab offered upstream; optional Hickory/CacheFlush. | Local committed reusable adapters and planner. | Upstream delivery pending. Optional extensions remain outside the required first campaign. |

## Per-step review rule

For every meaningful development step:

1. Read the relevant original PDF section and identify the requirement before editing.
2. Compare the resulting code/configuration with that requirement after the step.
3. Check observable behavior with appropriate tests or local evidence, and record what is still absent.
4. Update this map when coverage changes, append local evidence to `.tmp/proposal-checks.jsonl`,
   and preserve the next-step context in `.tmp/SESSION.md`.

Unit tests establish their specific invariants, not semantic equivalence of resolver protections or
completion of the scientific methodology. Functional smoke runs are not campaign repetitions.
Recheck the original PDF if its hash changes; do not carry this review forward silently.

## Earlier development review: paired planner

Compared against section 3's planned technique: minimum five repetitions, matched idle baseline,
fresh run names and the full required resolver/profile selection. The default draft emits 75 planned
pairs/150 phases, including unsupported Knot cells, with explicit uncalibrated workload fields and
`execution_ready=false`. The [scheduling tests](../../tests/experiments/test_planning.py) cover pairing,
seeded order, uniqueness, unknown values, capability
gaps, strict configuration and absence of lab execution. This advances scheduling only; the table's
measurement, DNSSEC, workload and affinity gaps remain open.

Local validation: 146 tests pass on Python 3.11/3.13; both CLI runtimes produce the same seeded
condition order with fresh plan identities. Lint, configuration validation, package build and modified
documentation links pass. The PDF hash above was rechecked after implementation and validation.

## Earlier development review: namespaced dnssim workloads

Compared against sections 2/3: consume original pinned reproduction data, preserve its order and
fan-out, generate distinct names per phase, and keep baseline/load distributions matched. Loaded
files preserve 10,000 queries per stream, 50 distinct names repeated 200 times and 75,000 NS records
(1,500 per owner). The baseline has identical referral fan-out and an empty attack query file.
Both owner and target names are adapted; the original benign wildcard A212 is scoped to its stream.

175 tests pass on Python 3.11/3.13. Four offline native zone checks and two direct authoritative probes
pass, including complete 1,500-record referrals and old-name rejection. A bounded internal-lab BIND
check resolves the new benign name and the existing A207 control, then cleans up. One early
validation-harness timeout is preserved as failed/cleaned evidence; its retry handling was corrected.
The original PDF was rechecked at preparation, implementation and validation checkpoints.

This is prepared input and functional evidence, not recursive attack/benign load execution or a
mitigation-cost result. The original root wildcard's loopback target creates a real unresolved
comparability/capture question Q04. Other methodology and executor gaps in the table remain open.

## Earlier development review: loopback audit

Compared against sections 1/3: isolation, identical comparison conditions and capture-based
amplification. Six default-selection audits use network-none resolver containers, inspected shared
diagnostic/capture namespaces and four unique no-RD probes each. Socket/client/wire evidence confirms
the original .89 target has different transport behavior across implementations. Unbound's configured
and running localhost-query guard is also retained and observed. Timeouts are distinguished from
wire replies rejected for the wrong source; all final captures include each UDP query once and
corroborate TCP attempts, with zero reported kernel drops and successful scoped cleanup.

This establishes a comparison hazard rather than mitigation efficacy. No authorities, delegation
workload, parallel dnsperf streams or performance experiment are run by the audit. Incoming no-RD
responses are not proof of actual outgoing iterative attempts; those and a controlled target
treatment remain required. The full campaign is still not ready. See the
[audit report](../experiments/loopback-audit.md) and [ADR 0010](../decisions/0010-bounded-loopback-audit.md).

Validation: 206 tests pass on Python 3.11/3.13; six final pinned-image audits complete with matching
socket/client/wire/version evidence and cleanup. Version collection retains stderr as well as stdout.
The original PDF hash is unchanged and the relevant sections were rechecked after implementation
and validation. Native settings and the original wildcard target were not changed by this audit.

## Earlier development review: explicit target treatment and iterative path

Compared against sections 1/2/3: continue extending original dnssim, preserve an explicit historical
control, use the isolated shared Docker network and establish the real resolver-to-target path.
Original-loopback remains the experiment default. An opt-in sink arm remaps only the root wildcard
to a fixed lab-owned RFC1918 role. The full materializer keeps original query/fan-out structure;
the distinct functional verifier serves one original NS record and sends one recursive probe.

All six pinned default selections reach the controlled sink with matching UDP observations at the
resolver and sink, preserved retries, and ICMP port-unreachable evidence. The sink's closed UDP/TCP
ports and native Unbound localhost guard are verified without disabling protections. Original mode
is also retained/tested; its bounded observations are not an amplification denominator or evidence
of identical protection semantics. This is a disclosed network/address refinement, not an exact
historical workload reproduction or a frozen primary study arm.

227 tests pass on Python 3.11/3.13. Twelve final mode/resolver combinations complete with cleanup;
a historical original-mode capture with seven kernel drops is rejected and preserved, with a fresh
successful rerun linked to it. Earlier parser-detail/readiness failures are preserved too. The PDF
was rechecked after implementation and validation. No full attack stream, five-repeat comparison,
CPU/latency campaign or complete outstanding-work drain is claimed. Q01/Q02/Q03 and Q04's
full-fan-out/high-rate treatment validation remain pending.

## Earlier development review: paired preflight, full inputs and CPU placement

Compared against sections 2/3: integrate complete original dnssim workloads with the shared Docker
lab and native resolvers, use separate CPU cores, allocate fresh names and flush caches between
phases. The new [preflight](../experiments/preflight.md) serves hashed full 75,000-NS zones in both
phases, mounts matching read-only original query bundles in distinct idle generator containers,
and prepares baseline then loaded with new attempt identities. It preserves condition order and
the parent plan. Neither phase executes its intended dnsperf workload.

Placement uses Docker-host package/core IDs and disjoint SMT sibling sets, followed by singleton
Docker cpuset checks and snapshots of every live native task. On this WSL2 host, the kernel exposes
16 logical CPUs and eight physical-core identities. This is observed virtualized placement, not
proof of exclusive bare-metal cores or headroom under load. Short-lived inspection helpers have
no network access and are removed; observer roles remain idle.

Native cache proofs are followed by a final reset after all observing queries. Its acknowledgement
is retained without claiming complete outstanding-work drain. Failed baseline preparation blocks
loaded preparation; logging failures do not skip teardown and leftover networks/containers fail
cleanup. [ADR 0012](../decisions/0012-paired-preflight-and-affinity.md) records the implementation.

251 tests pass on Python 3.11/3.13. Seven final native/profile/mode pairs complete (14 phase
preparations, 108 role-affinity snapshots). Source/configuration/served-byte hashes, selected native
limits, task cpusets and scoped cleanup are independently audited. A deliberate earlier Unbound
SIGINT remains failed with cleaned resources; no raw evidence is overwritten. The original PDF hash
is unchanged and sections 2/3 were rechecked after implementation, cleanup review and final validation. No mitigation-cost
result, amplification measurement, completed campaign repetition, concurrent stream or active
collector is claimed. Q01/Q02/Q03 and Q04's full-load capacity/treatment freeze remain unresolved.

## Earlier development review: bounded native concurrent streams

Compared against sections 2/3: use original dnssim inputs and native dnsperf, separate physical-core
containers, a matched idle baseline and simultaneous controlled attack/benign streams. The new
[exercise](../experiments/streams.md) consumes short prefixes of the full original query bundles
and serves all 75,000 referral records. The explicit pilot-only 2/1-QPS three-second condition is a
functional bound, not calibrated high-rate research. Exact parent bytes and fresh attempt plans
are retained; workload parameters must match their hashed configuration.

Supervisors verify CPU masks, honor a shared Docker-host monotonic gate, record process start/end
and terminate/reap on cancellation/deadline. Minimum process overlap and start bounds are checked.
265 unit tests pass on Python 3.11/3.13, including harmless real child cancellation, timeout and
nonzero exit, strict phase inputs and forbidden/unknown conditions. Native wire timing and expected
benign answers still need independent packet evidence; NOERROR alone is insufficient. No packet
or resource collector, verified outstanding-work drain or valid campaign result is claimed here.

All five required default selections completed final bounded pairs: ten phase executions and
fifteen native generator processes, each baseline with three benign sends and each loaded phase
with three benign/six attack sends. Exact parent/source/bundle hashes, native CPU masks, shared
gates, process overlap and scoped cleanup were audited. The original PDF was freshly re-extracted
and its hash/section 3 requirements rechecked after validation. Q01/Q02/Q03 and sustained-load Q04
remain open. Packet/resource collection and correct-answer/wire attribution are the next steps.

## Earlier development review: raw packet and resource observations

Compared against proposal sections 2/3: native tcpdump captures and container CPU/memory evidence
must accompany the concurrent streams. The bounded exercise now records separate resolver/sink
pcaps and independent Engine API raw cumulative CPU/memory samples for every lab role. Observed
CPU deltas cover explicit bracketing windows; sampled raw-cgroup memory maxima are not true peak/RSS.
Exact daemon timestamps, request gaps, identities and original values remain available.

Complete native shutdown/drop counters and classic-PCAP header/record/cardinality/checksum checks
are required. An empty sink can be valid; dropped, missing or truncated data cannot. The initial
empty-baseline rejection and subsequent eight-drop loaded attempt remain failed with cleaned
resources. An explicit 64-MiB capture buffer is retained in commands. Two final BIND/Unbound pairs
(four observations/eight pcaps) pass zero-drop, complete-record, all-role resource and scoped cleanup
audits. 289 tests pass Python 3.11/3.13; lint/config/build/docs links pass. The original PDF was
freshly re-extracted and sections 2/3 rechecked after implementation and final validation.

Native BIND logs/defaults independently show a 100-record RRset ceiling rejecting the original
1,500-NS referral. Q05 records its intervention implications; native protections and the full original
workload remain intact. Raw collection is not parsed amplification or correct-answer/client-latency
validity, a completed drain or a mitigation-cost campaign. Q01/Q02/Q03/Q04/Q05 remain visible.

## Latest development review: expected client answers and native latency

Compared against section 3's main contribution: count valid expected benign answers and their client
latency while preserving adjacent matched baseline/load conditions. A third low-rate capture in the
existing benign container supplies the client observation boundary; its CPU/memory overhead is
explicitly part of that role. Locked dnspython parses wire messages; the original native dnsperf
generator is retained. Plans now hash dependency configuration/lock as well as source/config/Compose.

Tuple/ID/full-question/deadline/native-completion reconciliation separates wrong NOERROR content,
RCODE failures, duplicates, malformed/late/unmatched packets and missing/ambiguous evidence. Valid
samples retain both application and client-wire timing. No valid sample means null latency; tail
quantiles and campaign validity remain unset/false. A delayed coordinator regression replaces stale
readiness-relative start timestamps with one atomic release and per-worker local lead.

315 tests pass on Python 3.11/3.13. Five final distinctly labeled client-only pairs complete ten phase
validations, thirty zero-drop pcaps and thirty expected application-confirmed answers from thirty
benign sends. Client/resolver datagrams, source/dependency/packet hashes, full workloads, native gates
and cleanup are audited. Resource omission is explicitly not-requested, never zero. Retained full
exercise startup/metadata failures remain failures; they are not interpreted as resolver protection.
The PDF was freshly extracted and sections 2/3 rechecked after implementation and final validation.

This is validated bounded client-observation plumbing, not a calibrated resource-enabled campaign
or evidence that a protection has no legitimate-client cost. Full DNS amplification, healthy-host
resource integration/drain, tails and Q01/Q02/Q03/Q04/Q05 remain unresolved. Metadata collection
before collector activation and complete upstream attribution are the next implementation steps.

## Follow-up review: metadata setup before capture

Compared with sections 2/3's reproducible capture/resource measurements, metadata setup now runs
once before any observer is activated. Sampling still starts after capture readiness and brackets
actual workload observation. Failed setup starts no raw sample thread or teardown sample. This
removes setup API work from the active collection period without weakening zero-drop, counter,
answer or deadline checks.

316 tests pass on Python 3.11/3.13. Two full resource-enabled BIND/Unbound pairs complete four
phases, twelve pcaps, all eight roles' samples and twelve expected client answers. Source/input/
packet hashes, native summaries and cleanup were audited; the original PDF was re-extracted and
its unchanged sections 2/3 rechecked. Remaining full amplification/drain/capacity/calibration and
Q01/Q02/Q03/Q04/Q05 are unchanged. Short integration success is not campaign validity.

## Latest development review: immutable windowed UDP/TCP analysis

Compared directly with sections 2/3: compute amplification from native tcpdump evidence while keeping
benign success/latency and native resources beside it. The offline analyzer uses actual attack input
counts, namespace/role attribution, reconstructed TCP DNS messages and independent sink UDP
corroboration. Retransmission messages, outgoing transport packets and IPv4 bytes have distinct
definitions. Shared/unknown transport stays separate, empty valid sinks stay zero, missing
corroboration stays missing, and baseline attack factors stay null.

346 tests pass on Python 3.11/3.13 with lint/config/build checks. Seven existing pairs are analyzed
without DNS or Docker: fourteen phases, forty-two zero-drop pcaps, forty-two valid benign answers,
six attack inputs in each loaded phase. Raw inventories are unchanged; historical source/config
provenance is retained independently of actual analysis source/runtime hashes and new derived
output digests. Resources remain explicitly omitted for five client-only pairs and available for
the two full exercise pairs. New processed destinations and completion-manifest-last publication
prevent overwriting raw evidence. The original PDF was re-extracted and its hash/sections rechecked.

These are tagged observation-window subsets. Outstanding native drain, untagged work, shared-flow
transport and physical-wire/offload equivalence remain limits. No mitigation-cost/profile comparison,
high-rate capacity, tail estimate or five-repeat research campaign is inferred. Q01/Q02/Q03/Q04/Q05
stay open; the proposal's central contribution remains the campaign's primary target.

## Latest follow-up: bounded packet delivery validity

Compared directly with section 3's controlled concurrent dnsperf requirement, offline reports now
check actual resolver-boundary input timestamps against archived native commands, clocks and send
windows. Process reply waits, observed packet spans and nominal send duration have distinct
meanings. One-second bins, interarrival gaps, index pacing and common-window/first-query conditions
separate regular input from an equal-average burst. Invalid pacing remains distinct from completed
analysis and campaign validity; inconsistent native time bases cannot establish a valid window.

363 tests pass on Python 3.11/3.13 with lint/config/build/docs checks. Seven existing pairs pass all
bounded pacing checks (14 phases/42 pcaps); actual benign bins are 1/1/1 and loaded attack bins 2/2/2.
991 raw files remain unchanged, source/output hashes match and previous amplification/client/resource
values are identical. Cross-runtime reports agree. The original PDF was freshly extracted and its
unchanged sections 2/3 checked. Provisional low-rate thresholds do not freeze high-rate calibration,
prove sustained affinity/headroom or native drain, or resolve Q01/Q02/Q03/Q04/Q05.

## Latest follow-up: native activity before and after observation

Compared directly with sections 2/3's isolated reusable resolver lab and cache-separated paired
measurements, native control snapshots now record actual client/fetch/request/task gauges after
the final observing reset and after collectors stop. Native version/field semantics remain explicit;
BIND views are covered separately and Knot worker identity uses its actual control socket and peer
PID. Control overhead stays outside capture/resource windows. Missing evidence fails preparation
or the phase with raw attempted commands and enclosing cleanup retained.

383 tests pass on Python 3.11/3.13 with lint/config/build/docs checks. Five new default client-only
pairs complete ten phases, twenty native snapshots, forty-four commands, thirty zero-drop pcaps and
thirty expected benign answers. Current source/input/served hashes, raw native reparsing, snapshot
command digests, pre/post collector ordering, Knot PID association and cleanup are audited. Packet
analysis also passes bounded pacing; resources are explicitly not requested. Earlier socket/view
preparation failures are preserved with cleaned resources and unstarted loaded phases. The original
PDF was freshly rechecked and its hash/sections 2/3 remain unchanged.

All sampled gauges are zero, but complete outstanding-work drain remains unverified. A stable state
interval, queued/background work coverage and capture endpoint proof are still needed. Reference
source tags do not establish an exact source match for Knot's suffixed worker binary. Sustained
placement/headroom, high-rate calibration, physical-wire semantics, mitigation-cost comparisons and
Q01/Q02/Q03/Q04/Q05 remain open. These component checks are not campaign repetitions.

## Latest follow-up: bounded quiescence and capture endpoint

Compared directly with sections 2/3's reproducible packet/resource observations and cache-separated
paired conditions, a distinct resource-enabled check now combines consecutive native/kernel idle
samples, a conservative span and fresh guard sample, plus an independently validated capture endpoint.
Main resource collection closes before control polling while all three captures remain active.
Coordinator monotonic time proves the resource cutoff; native Docker clocks anchor packet endpoints.
The main CPU interval is not relabeled as total cost through the later capture end.

The first BIND strict-transport attempt remains failed and cleaned. Three empty FIN/ACK/ACK records
occurred despite zero gauges/queues; the refined rule records closure bookkeeping separately from
blocking DNS data, new connections/reset activity, ICMP and fragments. Unknown or missing evidence
still fails. This distinguishes DNS work from connection teardown without declaring complete drain.

420 tests pass on Python 3.11/3.13 with lint/config/build/docs checks. Five full resource-enabled
default pairs complete ten phases, 68 polling rounds, 146 native polling commands, thirty zero-drop
pcaps and thirty valid expected benign answers. All eight roles retain main resource samples before
polling. Original full 75,000-NS served bytes, current source/config/lock pins, raw/native/kernel
reconstruction, collector/clock/namespace/CPU/PID boundaries, processed output hashes and cleanup
are audited. The PowerDNS baseline's actual nonzero concurrent-query sample resets its candidate.
Python 3.11/3.13 derived results agree; raw evidence remains unchanged. The original PDF was freshly
rechecked and its unchanged sections 2/3 compared after implementation and final validation.

This establishes bounded sampled quiescence and a DNS-work capture endpoint. Continuous internal
idleness, future/background timers and complete physical transport cost remain outside that claim.
Full campaign cost/profile/tail comparisons, sustained affinity/headroom, high-rate calibration and
Q01/Q02/Q03/Q04/Q05 remain pending; these checks are not repeated scientific campaign runs.

## Follow-up: native RPC coverage within sampled intervals

Compared with sections 2/3's reproducible observation requirement, native control RPC timestamps
now must lie within their own polling round and remain ordered without overlap. This closes an
interval-association gap without changing the sampled quiescence definition. 423 tests pass on
Python 3.11/3.13 with lint/config/build checks. Five immutable archived pairs yield identical derived
results under the stricter check. The PDF was freshly reread and its hash/sections remain unchanged.
No campaign, capacity or complete-drain claim is added.

## Latest follow-up: sampled native task placement during traffic

Compared directly with section 3's separate-core requirement, the instrumented runtime check now
observes every role's native PID/TID CPU masks during common send windows, including real dnsperf
children. A read-only static C helper built with the pinned dnssim GCC 7.5.0 toolchain works across
the minimal resolver images. Source/build/compiler/image/binary provenance and read-only mounts
are retained. No resolver package or protection setting is changed; all original referral/query
inputs remain. The C source is hashed in plans and changed observers make plans stale.

442 tests pass on Python 3.11/3.13 with lint/config/build/docs checks. Five final default pairs
complete ten phases, 808 native censuses/3,547 task rows, thirty zero-drop pcaps and sixty expected
benign answers. Every role has at least nine complete censuses within each phase's common send
window. Build/source/config/lock hashes, native clocks/children/masks, all-eight-role resources,
bounded quiescence and scoped cleanup are audited; 2,908 raw files stay unchanged. The original
PDF is freshly rechecked and its hash/sections 2/3 remain unchanged.

Observer CPU is material and explicitly included in role totals; reported process self time is
only partial overhead and is not silently subtracted. This is placement instrumentation, not clean
mitigation-cost or headroom calibration, continuous affinity or exclusive bare-metal proof. The
campaign, rates/profile/tail comparisons and Q01/Q02/Q03/Q04/Q05 still require their own validation.

## Follow-up: terminal runtime collector integrity

Freshly compared with original PDF sections 2/3's traceable container/packet observations, offline
runtime analysis now requires the collector's completed terminal manifest and exact record/round
cardinality, including every role once in every contiguous round. Missing, failed or contradictory
shutdown evidence cannot be promoted into a completed analysis merely because some samples pass.
450 tests pass on Python 3.11/3.13 with lint/config/package checks. All five immutable runtime pairs
produce byte-identical reports under the stricter check; all 2,908 raw files remain unchanged. No
new DNS traffic or campaign validity claim is introduced. High-rate calibration and Q01–Q05 remain.

## Latest follow-up: explicit rate delivery and sampled infrastructure headroom

The unchanged original PDF sections 2/3 were freshly reread before implementation and after final
checks. The separate pilot command now accepts an explicit 25/100/500/1,000-QPS candidate ladder,
with low-rate benign streams, matched baseline/load phases, independent cores/captures/resources
and bounded quiescence. Original 10,000-row input files and all 75,000 referral records remain;
a native one-pass limit and explicit outstanding-query budget avoid silent input recycling and
the old generator queue ceiling. Benign <=10 QPS keeps fifty-name recurrence beyond its 2s timeout.

The pilot records its first-ingress send epoch separately from the pre-Popen wrapper clock and
independently bounds startup and wire schedule error. Raw daemon/API/native clock brackets align
complete CPU intervals inside common send windows. All eight roles need explicit coverage;
provisional infrastructure criteria exclude resolver saturation as an infrastructure failure.
Task-census probes are omitted, while generator/supervisor/capture overhead remains disclosed.

474 tests pass on Python 3.11/3.13 with lint/config/package checks. A fresh-process source-before-
import/after audit reconstructs fourteen completed candidate pairs: twenty-eight phases, eighty-four
zero-drop pcaps, 1,400 expected benign answers and 40,250 observed attack inputs. All 3,162 raw
files remain unchanged. All five defaults pass 25 QPS, Knot/PowerDNS also pass 100/500/1,000 QPS, BIND 9.20
passes 100 QPS and Unbound passes 100/500 QPS under the explicit ingress policy. These are diagnostic cells,
not five repetitions per configuration. Three overlapping orchestration attempts were rejected
before traffic and remain failed. The initial combined-clock BIND 100-QPS invalid report is retained.

The initial in-process Unbound 500-QPS derived artifact is excluded from accepted provenance because
source files changed after its interpreter imported the parser. Fresh-process results are retained
separately with source inventories checked before import and after analysis. A general loaded-
source guard is the next independent correction; disk hashes alone do not identify already-loaded
code after edits. This finding does not alter immutable raw evidence.

Candidate pilot delivery/headroom does not freeze campaign parameters, validate DNSSEC aggressive
caching, complete remaining version/profile/rate cells, establish continuous/exclusive capacity,
or settle native RRset/target interpretation. Q01–Q05 and the actual repeated mitigation-cost
campaign remain explicit. See [ADR 0021](../decisions/0021-explicit-rate-calibration.md).

## Follow-up: source identity across interpreter imports

Compared again with the original unchanged PDF sections 2/3's reproducible source/observation
requirements, source inventories now precede package submodule imports. Changed producer/parser
files cause an explicit fresh-interpreter error before plan IO or completed offline publication.
Edits, additions, removals and mid-analysis changes are covered without comparing old experiment
hashes to today's checkout. A fresh parser still accepts archived historical evidence.

480 tests pass on Python 3.11/3.13 with lint/config/package checks. Nineteen immutable runtime/rate
pairs yield identical reports and 6,070 raw files remain unchanged. The one initial mixed-import
Unbound 500-QPS derived artifact is explicitly excluded through an immutable provenance review
linking fresh-process replacements. Existing raw evidence is neither rewritten nor invalidated
by an analyzer restart. No DNS traffic, mitigation-cost inference or campaign validity is added.

## Latest follow-up: owned signed DNSSEC validation and bounded NSEC reuse

The unchanged original PDF sections 1/2/3 were freshly reread: section 1 explicitly discusses
validated-cache mitigation, while section 3 still requires actual controlled/repeated cost
comparisons. The separate diagnostic now signs full original zones with native NSD/BIND tools,
configures an owned root anchor, and verifies expected A207/A212+AD/RRSIG, native rejection of
a corrupted additional RRset and a CD accessibility control. Original source bytes and native
record/TTL interpretation remain separate from signed derivations. Omitted TTLs are normalized
using the actual NSD parser; a different parser's default cannot silently change original behavior.
Private keys stay outside all native config mounts, and corrupted diagnostic data is prohibited
from ordinary workload execution. All native query/localhost protections remain intact.

509 tests pass on Python 3.11/3.13 with lint/config/package/docs checks. Five default native pairs
complete ten phases, thirty zero-drop pcaps, twenty expected signed A answers, ten bogus
rejections, ten CD controls and twenty authenticated negative answers. Distinct fresh negative
names share an observed validated NSEC interval; after a native cache clear, the first has upstream
transport evidence and the second none within conservative clock/packet brackets. All five
selections exhibit this bounded cache behavior in both phases. DS/KSK, pinned tool images, native
original/pristine/served record preservation, all 75,000 delegation records, private permissions,
packet/native counts and cleanup are independently audited. All 1,302 raw files remain unchanged.

Two rejected Knot cache-preflight attempts remain failed, including raw before/after counters.
Signed cold resolution completes one external and one internal request; the refined proof
reconciles closed native request/answer counts and requires zero cached-flag increase across all
completed work. Warm proofs still require exactly one cached answer; mixed internal hits remain
ambiguous. No native protection is disabled to force a passing observation, and these counter
brackets do not prove full future drain.

This resolves validating-lab functional capability, not Q02's measured signed arm or attack
protection. The diagnostic runs no workload stream and requests no resource-cost observations.
Uncorrupted signed measured zones, explicit hashed DNSSEC treatment, per-arm/profile calibration,
Q01/Q03/Q04/Q05 decisions and actual at-least-five repeated cost comparisons remain necessary.
See [ADR 0022](../decisions/0022-owned-dnssec-controls.md).

## Follow-up: default-only Knot scope refinement

Original PDF section 3 permits scope refinement. [ADR 0023](../decisions/0023-default-only-knot-intervention.md)
retains default Knot comparisons and native three-profile sweeps for the other four selections.
Unsupported Knot cells remain unavailable, not failed measurements or zeros. Stable reference
compiled guards are not equivalent query knobs or exact suffixed-worker source proof. The literal
three-profile gap remains disclosed. The unchanged planner verifies75 planned pairs,65 supported
pairs and10 unsupported Knot repetitions per one-rate/one-treatment matrix, minimum5 repetitions
and execution_ready=false. No new traffic or campaign result is introduced. The509-test code
baseline is unchanged; signed measured-run integration/calibration/repeated costs remain pending.


## Follow-up: clean signed measurement pilots

The unchanged original PDF sections 1/2/3 were freshly reread, including the validated-cache
motivation and the central controlled legitimate-client cost comparison. Explicit `unsigned` and
`owned-signed` policies now bind hashed experiment configuration, plans, bundles and native phases.
The signed measurement path preserves native original records/TTLs, all 75,000 delegation records
and original query sequence/multiplicity. It adds only DNSSEC material and child DS, with no corrupted
diagnostic owner. Native pristine verification, served/pristine logical equality, KSK-derived DS,
complete signing output/image inventories and actual version outputs are reconstructed offline.

Every new phase records native validation mode; signed phases also verify the owned native anchor
and an authenticated A207 preflight with retained wire/socket/CPU/clocks. Monotonic brackets place
all observing DNSSEC controls before the final native cache reset and pre-stream activity check.
PowerDNS's actual mode output is nested YAML; Knot can promote the configured DS to a validated
root DNSKEY, whose SHA-256 DS is recomputed. Initial format assumptions failed before streams and
remain failed attempts. No native guard/default budget was weakened to force target traffic.

574 tests pass on Python 3.11/3.13 with lint/config/package checks and refreshed Graphify. Five
completed signed default pairs provide ten phases, thirty zero-drop pcaps, 500 expected benign
answers and 1,250 observed attack inputs at 25 QPS. All phases pass bounded delivery, provisional
sampled infrastructure headroom and captured bounded quiescence. Independent inventory checks
leave all 1,764 raw files unchanged. Historical unsigned archives retain missing DNSSEC evidence
as missing rather than receiving retroactive validating claims.

Five fresh unsigned default regression pairs also pass explicit native mode/policy evidence,
delivery/headroom/quiescence and original served-zone hashes: ten phases, thirty pcaps, another
500 expected benign answers and 1,250 attack inputs, with all 1,163 raw files unchanged.

This resolves clean measured signed integration and default low-rate functional coverage. It does
not complete five campaign repetitions per configuration, establish long-duration/exclusive capacity,
prove all future/background drain, show attack protection from aggressive caching, or settle
Q03/Q04/Q05. Native-profile/arm calibration, frozen interpretation of dominant RRset guards,
versions/targets and actual repeated mitigation-cost measurements remain. See
[ADR 0024](../decisions/0024-clean-signed-rate-pilots.md) and
[signed measurements](../experiments/signed-measurements.md).


## Follow-up: explicit native profile/arm pilot matrix

The original unchanged PDF sections 2/3 were freshly reread. Two candidate pilot configurations now
retain all required native profile requests across unsigned/clean signed arms. Each arm plans 300
pairs:260 supported and40 unavailable Knot repetitions across four rates. Every supported cell
retains five planned repetitions and matched baseline/load phases.576 tests pass with lint/config/
package checks. These are preparation/capability assertions, not measured capacity or campaign
repetitions. Native safeguards, original inputs and explicit signed validation treatment remain.
No new measurement is claimed by this configuration step. Full profile/arm capacity evidence,
Q03/Q04/Q05 freeze and actual repeated costs remain. See
[profile calibration](../experiments/profile-calibration.md).


## Follow-up: evidence-bound short-window protocol

The unchanged original PDF sections2/3 were freshly reread. Candidate study recipes retain both
DNSSEC arms, original one-pass10,000-row attack inputs, full referrals, controlled1000/5QPS paired
10-second send windows and at least five actual future repetitions. Under ADR0023 there are26
supported arm/profile cells requiring130 actual pairs; four unavailable Knot arm/profile cells
stay unsupported. ADR0025 explicitly limits conclusions to short controlled windows and preserves
native RRset guards, native budget semantics and bounded capture/resource/quiescence definitions.

The offline protocol builder now verifies full raw/derived inventories, actual compatible analyzer
source identities, capacity conditions and native budgets/workers/manager identities. Missing or
invalid per-cell evidence keeps a draft. A frozen artifact also binds full package sources, runtime/
config/lock/Compose/C-probe inputs, Engine/kernel/accounting environment and actual topology/core
placement. Changes stale the execution gate. Completion publication is last after a second check.
599 tests pass on Python3.11/3.13 with lint/config/package/docs checks, including partial publication,
missing/duplicate/stale/invalid evidence, heterogeneous environments and changed dependency locks.
Synthetic unit matrices test freezing logic; they are not native measurements or study repetitions.

Actual native capacity collection remains in the separate fixed-source worktree; its13 unsigned
supported1000QPS cells and first signed cell have passed at this checkpoint. The live incomplete
matrix remains draft. Capacity feasibility does not establish minimum repeated campaign costs.
Per-phase ICMP sysctls are absent from older capacity archives; the accepted campaign policy
requires actual default observations before observers and paired/campaign equality. The executor,
kernel evidence, actual repeated observations and aggregate exports/plots remain implementation work.
See [protocol](../experiments/protocol.md) and [ADR0025](../decisions/0025-evidence-bound-short-window-protocol.md).


## Follow-up: actual pre-stream sink kernel parameters

Original unchanged PDF sections2/3 were freshly reread. The common owned-sink preparation now
records actual ICMP sysctl reads and units, pinned image/container and native Python/kernel/
namespace/CPU identities, raw stdout hashes and bounded native/coordinator clocks. Offline checks
place the helper before the final native cache reset and actual resource/stream observation
windows, cross-check inspected capture namespace/Engine kernel and require paired numeric/kernel
equality. Settings are not changed; randomized ICMP allowance is not achieved traffic capacity.
Client-only resource omission stays explicit, and old archives retain missing metadata.

632 tests pass on Python3.11/3.13 with lint/config/package checks. The pinned original Python3.6.9
helper runs in a network-none container, and a completed native pair provides2phases/6zero-drop
pcaps/100expectedbenignanswers/250attackinputs with matching1000/6168/1000/50 parameters. Both
phases pass delivery/headroom/bounded-quiescence and observing-control cutoff proofs. Two old
signed/unsigned reports remain byte-identical, with all837rawfiles across three pairs unchanged.
An initial attempt remains failed: loaded capture-start versus later native clock offsets differ
by16.722ms, exceeding the unchanged5ms bound; its valid metadata is not a completed pair result.

Campaign-wide equality, source-gated resumable execution, actual minimum-five repetitions and
aggregate reports remain. The separate fixed-source1000QPS capacity series paused on one signed
PowerDNS/default pacing deviation13.619ms versus10ms;16cells pass and the invalid attempt stays
visible. No threshold is relaxed and no causal host-interference claim is made. See
[sink kernel](../experiments/sink-kernel.md) and [ADR0026](../decisions/0026-pre-stream-sink-kernel-observations.md).


## Follow-up: immutable study registration and attempt checkpoints

The original unchanged PDF section3 was freshly reread. Frozen-protocol registration now binds
130supported paired units/20unavailable planned Knot units across both DNSSEC arms, minimum5
repetitions and combined seeded condition ordering with adjacent baseline/load phases. Immutable
hash-chained event files and atomic/fsynced publication preserve interruption history. Fresh
namespace/raw identities precede future dispatch; cross-worktree/campaign locks prevent concurrent
lab controllers. Unresolved attempts/cleanup block new dispatch, and a planned pair has at most3
attempts. Rejections remain explicit and never count as scientific repetitions. A valid credit needs
matching completed current-source study analysis/raw inventory/protocol/campaign/selection evidence;
old pilot outputs are rejected.

649tests pass on Python3.11/3.13 with lint/config/package checks. Synthetic control fixtures cover
ordering, locks, new retry identities, recovery requirements, exhaustion, partial publication,
corrupt/stale artifacts and pilot exclusion. They are not native observations. Registration/status
start no DNS; native study dispatch/recovery, campaign-wide kernel equality, actual minimum-five
repetitions and aggregate reports remain. See [checkpoints](../experiments/campaign-checkpoints.md)
and [ADR0027](../decisions/0027-immutable-study-registration-and-checkpoints.md).

## Knot source-built budget variants (extension, 2026-12-07)

Proposal requirement: default/tightened/relaxed limits per resolver. ADR0033 and its amendment add
lab-built Knot v6.5.1 workers as an extension arm. Twelve pilots of `KR_ITER_LIMIT` 50/100/400
showed no profile effect (preserved as `knot-6-iter`, never collected). The collected arm varies
`KR_COUNT_NO_NSADDR_LIMIT` (5 default / 2 / 20). Unsigned 25-QPS pilots: root packets per attack input
5.20 (default), 4.09 (tightened), 5.20 (relaxed); the tightened value moves, the relaxed value does
not exceed the default, and signed 25-QPS pilots are identical (0.608 upstream queries per input) in
all profiles. The guard therefore binds in one direction in the unsigned arm only. A separate
`knot-src-extension` protocol (six cells) leaves the 26-cell study intact; a 30-pair campaign
(3 profiles x 2 arms x 5) was registered and run natively. Official image and lab builds are never
pooled; results are lab-build comparisons against source-default, not factory behavior. The 25-QPS values above are pilot evidence; the collected 1,000-QPS results are in the final entry below.

## 2026-12-07 bind-916-controls arm

Historical BIND 9.16 controls (proposal: original 9.16 variants kept as reproduction controls)
get a separate extension protocol arm with 5 cells (ADR 0036). 9.16.2 unsigned is recorded as not
measurable under the unchanged validity rules; remaining gap: collection pending.

## 2026-12-07 original-loopback arm (code)

Proposal topology kept the original loopback wildcard targets; the main study substituted an
isolated sink (Q04). ADR 0037 adds a 13-cell unsigned loopback arm with its own analyzer path and
kernel observations. Remaining gap: native pilots and collection.

## 2026-12-07 60 s sensitivity arm (code)

Proposal windows are short controlled sends; ADR 0038 adds a 60 s six-pass sensitivity arm (13
unsigned cells, 65 pairs) with per-pass fresh namespaces. Remaining gap: native pilots and
collection.

## 2026-12-07 extension arms: collected results and remaining gaps

Rechecked against `.tmp/proposal-extracted.txt` (original PDF text). Proposal items now addressed beyond the
130-pair study: default/tightened/relaxed limits for Knot through lab-built source variants (ADR0033, 30 of
30 pairs, not factory binaries); the original BIND 9.16.2, 9.16.6 and 9.16.33 variants as historical
controls (ADR0034/0036, 20 of 20 measurable pairs; 9.16.2 unsigned and owned-signed declared not measurable
under the unchanged validity rules, evidence retained, named alive but unresponsive rather than crashed);
the original loopback-address topology (ADR0037, 65 of 65 pairs) alongside the isolated-sink primary
treatment; and a 60 s six-pass sensitivity window (ADR0038, 65 of 65 pairs). Late-reply ICMP is a separate
client failure (ADR0035). Results: [extension arms](../results/extension-arms-2026-12-07.md).

Remaining gaps: Knot factory-image tightened/relaxed profiles stay unavailable (ADR0023); the BIND 9.16.2
controls are descriptive only; Knot's loopback emission under full load is unexplained; windows are bounded,
quiescence is sampled, hardware is a VM, loopback counts are self-directed. Hickory and CacheFlush remain
optional extensions that were not started. Upstream contribution material is prepared but not sent.

Update after reviewer self-audit (proposal section 3: outcomes relative to an idle baseline plus resolver
CPU): every extension-arm table now reports baseline and loaded benign success, Δ p50 (ms), Δ send-window CPU
(pp), capture IPv4 records/input and byte factor with per-run ranges, using the study-2026-12-06
definitions. The Knot interpretation was corrected from the collected 1,000 QPS data: signed medians are
non-monotonic in the limit (default 1.69, tightened 0.0452, relaxed 0.0175 upstream queries/input) with
bimodal per-run values, so knob causality is not established at 1,000 QPS and the earlier budget
statements are labeled 25 QPS pilot evidence. The results document adds a central-question section
(historical 9.16.6/9.16.2 as a sensitivity control, 60 s versus 10 s, loopback versus sink; descriptive,
n=5) and portable figures under `docs/results/published/extensions/`. The package build passes.


## 2026-12-07 owner decision: no upstream submission

Proposal section 3 lists offering the extended lab upstream as a planned contribution. On 2026-12-07 the
owner decided not to submit it. The prepared material under `contrib/dnssim-extension` stays in the
repository as documentation of the extension; no fork, push or maintainer contact took place. This
planned contribution is therefore deliberately not fulfilled and must not be reported as completed.

## 2026-12-07 Hickory DNS optional extension (ADR 0039)

Proposal section 2/3: Hickory DNS (Rust) as an optional addition. Implemented adapter, official and
source-built variants, restart-based cache proof, honest missing gauges, smoke and eight unsigned 25/1,000 QPS
capacity pilots. The owned-root DNSSEC diagnostic failed for v0.26.4 (benign wildcard SERVFAIL, mechanism in docs/resolvers/hickory.md), so no signed
arm exists. Gaps (superseded by the collection note below): official build features inferred, 1,000 QPS pairs saturate one
worker. The frozen study and existing arms are unchanged. See docs/resolvers/hickory.md.

Hickory collection (2026-12-07 continuation): the `hickory-extension` arm is frozen and collected for its three measurable unsigned
cells (hickory official default, hickory-src default and tightened; 15 of 15 valid pairs, 5 repetitions each, never pooled).
hickory-src relaxed is declared not measurable (3 failed attempts, late resolver SERVFAIL replies after the candidate quiescence start),
which biases valid-pair summaries toward less-affected conditions; owned-signed is not measurable on 0.26.4. Remaining gaps: official
and source-built default diverge at saturation without an explained cause; one relaxed pair was tried; sampled quiescence only;
descriptive n=5. See docs/results/extension-arms-2026-12-07.md section 6 and ADR 0039.

## 2026-12-07 Tail latency reporting (proposal section 3: benign latency relative to the idle baseline)

The published results previously reported only the median successful-answer latency difference. The archived aggregates already store
per-phase nearest-rank p95 and success counts; `scripts/tail_latency.py` now reports per cell the baseline p95, the loaded p95, the Δ p95
(median with min to max over runs) and the minimum successful-answer count, from the verified published aggregates only, with the ADR0025
rule (p95 only with at least 20 successes, otherwise missing). Added as separate sections: docs/results/study-2026-12-06.md ("Tail latency
(p95)", existing text and tables unchanged) and docs/results/extension-arms-2026-12-07.md (section 7), plus the portable log-scale figure in
docs/results/published/extensions/tail-latency/ with a hashed manifest. Limits: p95 is conditional on successful answers, so timeouts appear
only in the success rate; with about 50 answers per phase it is roughly the third-slowest answer (descriptive, not robust); isolated spikes
are listed by run id. No new measurement was made; no p99 claim.

## 2026-12-08 CacheFlush optional extension (ADR 0044)

Proposal section 2/3: CacheFlush as an optional addition. Implemented workload adapter, warm-up phase, capture-based hit/miss classification,
control-only cache calibration, optional native cache settings in five adapters, an eight-cell arm (four resolvers x default/calibrated cache)
and the annotated combined aggregate. 40 of 40 valid pairs (38 original registration + 2 post-crash continuation, protocol identical except host
MemTotal); PowerDNS and Hickory declared not measurable with attempts retained. See docs/results/cacheflush-extension-2026-12-07.md.
Remaining gaps: one attack rate, 10 s windows, default profile and unsigned only; calibrated sizes are lab settings; BIND and Unbound S_min are upper bounds (Unbound's
default cell is the binary's 4 MiB default, not the image's bundled config); warm-up follows the final reset by design; the continuation ran after a host reboot (documented, sensitivity line shown).

CacheFlush uncredited extraction (2026-12-08, ADR 0044 Amendment 15): the 12 failed PowerDNS/Hickory pilot attempts were summarized offline under ADR 0041 as descriptive rows labelled not valid repetitions. They add no valid repetitions, change no cell and do not alter the proposal's five-repetition coverage statement (eight measurable cells at five; four cells not measurable).
