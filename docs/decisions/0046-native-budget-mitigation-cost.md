# ADR 0046: Separate paired attack-suppression and legitimate-cost arm

Date: 2026-12-12. Status: accepted before capacity pilots, at the owner's explicit request.

## Question and intervention

Measure whether a native budget reduces attack-attributable upstream work and what legitimate
success/latency it costs, separately at idle and under attack. This is an exploratory follow-up to
ADR 0045, not a replacement for the original 130-pair study and not confirmatory evidence selected
independently of the diagnostics. Keep the original pinned dnssim 10,000-row attack sequence,
50 x 1,500 NS structure, query multiplicity and isolated closed-DNS sink.

Six unsigned conditions: PowerDNS outgoing.max_qperq = 5 / default 50 unset / 200;
Unbound max-global-quota = 16 / default 200 unset / 800, max-sent-count left unset.
The low settings are diagnostic interventions, not proposed deployment defaults. Preserve all
other native guards. Verify configured/default/running values via the existing native adapters.

Legitimate traffic is a new explicitly labelled workload: 50 fresh owners, at 5 QPS for 10 s,
with CNAME lengths 0/4/8 cycling in that order (17/17/16 questions). Each owner has its own child
zones and nameservers, alternating between the pinned NSD root/authority instances, so cross-query
cache warming cannot erase the intended per-name work. Every chain ends in A212. DNS response
content, native dnsperf completion and packet tuple/ID/question must agree. Class-specific success
and conditional p50/p95 are retained; p95 needs at least 20 successful answers, otherwise missing.

Per condition: matched fresh benign-only idle phase then fresh concurrent phase with 1,000 attack
QPS. Ten-second windows, native two-second timeout, distinct namespaces and native cache
warm/reset/miss/refill/final-reset proof. At least five valid paired repetitions per condition,
30 total pairs, with seeded condition/repetition order, fixed baseline-first ordering disclosed.

## Admission and provenance

Reuse the existing native dnsperf start gate, all eight role placements on distinct physical-core
identities, live startup task checks, three captures, per-role Engine sampling, wire pacing/clock
bounds, sampled headroom (70% for infrastructure, resolver saturation allowed), and bounded native/
kernel/captured quiescence. No native protections or thresholds are weakened. Actual sink ICMP,
native/image/build/runtime/config/host identities are archived. Cgroup memory is sampled, not RSS
or true peak; the resource interval ends before quiescence polling. Captures are never summed.

First run one capacity pair per condition. Select the first admitted pair, with at most three
attempts per condition and reasons retained; client success is an outcome, never an admission
criterion. If any condition remains inadmissible, do not silently replace it or start a partial
scientific campaign. Freeze a source/input-bound registration after all six pilots pass. Dispatch
prospectively under the shared native lab lock, with immutable per-attempt inventory, hash-linked
outcomes, scoped cleanup, fresh retry identities and a three-attempt cap per scheduled pair.
No new source/config changes during collection; changes require new evidence and registration.

## Analysis

Keep observed attack inputs as denominators. Report tagged upstream DNS queries, target queries,
captured IPv4 records and byte factors separately, with attribution/coverage limits. Native
baseline has no attack denominator; do not subtract an undefined baseline factor. Compare each
budget with its own matched baseline for success, conditional latency and send-window CPU/memory,
then report the setting contrast with default. Direct low-budget failure in idle and incremental
attack harm are distinct; an unchanged low success at idle/load is not zero mitigation cost.

Report n=5 per condition, all values and ranges, no significance or universal safe-setting claim.
The selected chain paths/low settings follow prior observations and deliberately expose a guard;
this is a lab intervention, not a prevalence estimate. Absence of attack reduction is a result:
do not search workloads/rates until a desired trade-off appears. Conditional latency can exclude
the slowest clients through timeout; always retain failure denominators and class missingness.

## Setup integration correction

Candidate `budget-cost-20261212-a` stopped during the first baseline's offline amplification
analysis because the integration omitted the analyzer's required phase label. Native collectors
and quiescence had completed, cleanup is retained, but this partial pair receives no capacity or
study credit. Add the missing metadata without changing any workload/threshold, preserve the
archive, and start a fresh source-bound candidate for all six conditions.

Candidate `budget-cost-20261212-b` passed both native phases and their admission checks for the
first condition, then stopped at pair assembly: the kernel wrapper was read as if its verified
values were top-level instead of nested under `observation`. Retain this setup pair without
credit. Correct the extraction, test the wrapper contract and bind the common pilot ICMP condition
into the registration. Start a fresh all-condition candidate; no threshold or outcome selection changes.
