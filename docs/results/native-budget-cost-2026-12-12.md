# Native budget mitigation cost: paired attack/legitimate measurements (2026-12-12)

Status: **30 valid paired observations, five in each of six settings**. One study attempt rejected
by attack pacing is retained separately; six admitted capacity pairs and one failed capacity
attempt receive no scientific credit. This exploratory follow-up implements
[ADR 0046](../decisions/0046-native-budget-mitigation-cost.md), following the
[binding diagnostics](query-budget-diagnostics-2026-12-12.md). It is separate from the original
130-pair study and every earlier extension. The legitimate workload and Unbound intervention
are different here; these results must not be added to the original study's cells.

[Verified portable report](published/native-budget-cost/report.md) ·
[Aggregate and individual observations](published/native-budget-cost/aggregate.json) ·
[Paired CSV](published/native-budget-cost/pairs.csv) ·
[Publication manifest](published/native-budget-cost/manifest.json)

## What was compared

PowerDNS Recursor 5.4.9: `outgoing.max_qperq` 5 / binary default 50 left unset / 200.
Unbound 1.26.2: **`max-global-quota`** 16 / binary default 200 left unset / 800, with
`max-sent-count` left unset at 32. This is a separate non-resetting guard, not the original
Unbound max-sent-count sweep relabelled. Native configuration, binary defaults and running
values are verified by the existing adapters. Other native guards stay enabled. These low
limits are diagnostic interventions chosen after the earlier binding results, not proposed
deployment settings or evidence of default vulnerabilities.

The attack preserves the pinned dnssim 10,000 query rows (50 owners repeated 200 times), all
50 x 1,500 NS referrals, fresh per-phase namespaces and the isolated closed-DNS sink treatment.
The benign workload is explicitly new: 50 fresh names, each with its own child zones/nameservers
alternating between the two existing NSD services. In cyclic order it has 17 simple resolutions,
17 four-link CNAME resolutions and 16 eight-link resolutions, all ending in A212. Per-name child
zones prevent another client's warmed nameserver path from erasing the intended work.

Each pair has a fresh benign-only idle phase followed by a fresh simultaneous attack/benign phase:
10 seconds, 1,000 attack QPS and 5 legitimate QPS, with the native two-second client deadline.
Setting/repetition order is seeded; phase order is fixed, not counterbalanced. Each phase proves
native cache warm/reset/miss/refill/final-reset behavior before observing workloads. Eight roles
use distinct kernel-reported physical-core identities with live startup task evidence, not a claim
of exclusive hardware. The host is a shared WSL VM. DNSSEC is off in this arm.

## Main result: attack work saved and user cost are separate quantities

Medians over five runs; query factor is tagged upstream DNS queries / observed attack inputs.
CPU delta is formed loaded minus the matched idle phase before taking the median.

| Resolver | Budget | Idle success | Loaded success | Tagged query factor, median (min–max) | Factor change versus default | Paired send CPU delta (pp) |
| --- | --- | ---: | ---: | --- | --- | ---: |
| PowerDNS | 5 | 34% | 34% | 0.0311 (0.0286–0.0368) | 70.04% lower | +8.76 |
| PowerDNS | default 50, unset | 100% | 100% | 0.1038 (0.1024–0.1144) | reference | +8.89 |
| PowerDNS | 200 | 100% | 100% | 0.1141 (0.1026–0.1218) | 9.92% higher | +9.01 |
| Unbound | 16 | 68% | 68% | 0.1506 (0.1004–0.1509) | 0.13% higher | +7.60 |
| Unbound | default 200, unset | 100% | 100% | 0.1504 (0.1254–0.1507) | reference | +7.60 |
| Unbound | 800 | 100% | 100% | 0.1506 (0.1504–0.1507) | 0.13% higher | +7.62 |

PowerDNS's low budget substantially reduced tagged upstream query work under this load, at the
cost of 66 percentage points of legitimate success relative to its default. Four/eight-link
legitimate paths failed in every accepted repetition; simple paths succeeded. This loss already
exists at idle: it is a **direct cost of the restrictive setting**, not additional loss caused by
the simultaneous attack. The CPU increases were similar (about 8.8 pp); a 70% reduction in this
query metric did not imply a similarly large reduction in the observed CPU metric. Their observation
intervals also differ: CPU uses common-send samples, capture factors include the longer captured window.

Unbound's low global quota lost 32 percentage points of legitimate success, specifically the
eight-link class, without reducing the **median** attack query factor. One low-quota run had a
lower factor, and ranges overlap with default, so this is not a claim that no run could benefit.
There is no demonstrated protective advantage in the cell median, while the class-specific user
loss is reproducible. The experiment does not identify the exact interaction of repeated attack
inputs, caches and other guards responsible for that outgoing-work result. Do not transfer the
max-sent-count reset explanation from ADR 0045 to max-global-quota, which does not reset that way.

The relaxed conditions preserve full legitimate success here. PowerDNS's factor median is a little
higher than default with overlapping ranges; Unbound's is nearly unchanged. Three settings and
five repeats do not identify an optimum or a universally safe budget.

The 34%/68% success values describe the **selected 17/17/16 synthetic mix**. They are not estimates
of the fraction of real Internet users who would fail. Every failed accepted legitimate resolution
returned SERVFAIL; no accepted legitimate query timed out. Lower successful-answer latency cannot
be presented as an improvement when the harder queries have been removed from that sample.

## Other recorded metrics

Loaded-phase medians; captured IPv4 records and bytes are different metrics, not physical-wire
amplification. Memory is sampled resolver cgroup usage, not RSS or a true peak.

| Resolver | Budget | Outgoing IPv4 records/input | Outgoing IPv4 bytes/input IPv4 bytes | Loaded send CPU (% of one core) | Sampled observation memory maximum (MiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| PowerDNS | 5 | 0.0563 | 0.04807 | 9.30 | 15.36 |
| PowerDNS | default | 0.1276 | 0.13006 | 9.75 | 15.31 |
| PowerDNS | 200 | 0.1425 | 0.14441 | 9.91 | 16.27 |
| Unbound | 16 | 0.1599 | 0.18831 | 8.29 | 9.65 |
| Unbound | default | 0.1617 | 0.18895 | 8.32 | 9.58 |
| Unbound | 800 | 0.1598 | 0.18825 | 8.32 | 9.81 |

Whole-phase successful-answer p95 medians are 4.25/4.88 ms in PowerDNS default/relaxed and
2.67/4.13/3.75 ms in Unbound low/default/relaxed. PowerDNS low has only 17 successes per phase,
so its p95 remains missing. Each query class has at most 17 successes: class p95 is missing under
the unchanged minimum of 20. Full per-run p50/p95, deltas, ranges and missingness are in the JSON/CSV.
These are descriptive conditional latency observations, not robust tail or significance claims.

## Figures

- [Attack query factor versus loaded user success](published/native-budget-cost/figures/mitigation-tradeoff.pdf)
- [Idle versus loaded legitimate success](published/native-budget-cost/figures/client-success.pdf)
- [Paired resolver CPU cost](published/native-budget-cost/figures/resolver-cpu-cost.pdf)
- [Query classes at idle and under attack](published/native-budget-cost/figures/query-classes.pdf)

Each figure also has SVG/PNG, real per-run points or min–max where applicable, and a separate
[renderer manifest](published/native-budget-cost/figures/manifest.json). Ranges are not confidence intervals.

## Registration, admission and provenance

Frozen measurement source: commit `1cd2433`; numerical parameters, package/config/lock, image pins,
native settings and admission thresholds stayed unchanged through collection. The separate
registration is local/ignored at `data/pilot/campaigns/budget-cost-20261212-c/registration.json`;
its hash, all 30 raw paths/manifests and actual parser inventory are in the portable aggregate.

All six conditions passed a fresh capacity pair before registration; PowerDNS relaxed needed a
second pilot after bounded quiescence timed out. These six valid and one failed pilot are separate.
Earlier setup candidates a/b retain a phase-label integration error and a nested kernel-wrapper
join error; neither receives credit. Their corrections and preserved archives are in ADR 0046.

The study has 30 valid pairs and one rejected attempt (PowerDNS low, repetition 2). That attempt's
loaded attack stream failed the fixed packet-pacing bound; the benign stream passed. Its raw files
remain at `.../raw/20261212T180201Z-135440756a`. A fresh same-condition retry passed without
changing any bound. The dispatch journal preserves start/outcome events and hash links, with a
three-attempt cap, scoped container cleanup and no skipped repetitions. Outcome summaries remain
conditional on admission; infrastructure and quiescence rejection are not assumed harmless/random.

Accepted archives cover **36,205 raw files and 180 PCAPs**, with zero capture drops and complete
shutdown/cardinality checks. They contain 300,000 observed attack inputs and 3,000 legitimate
inputs (idle+loaded), 2,510 validated answers and 490 SERVFAILs. Those pooled counts are inventory
accounting across heterogeneous settings, not a combined success estimate. Every outcome traces
to packet/native application association; source/raw hashes, pacing, clock alignment, sampled
headroom, native/kernel/capture quiescence and paired/campaign ICMP equality are retained.
The offline publisher rechecked every file inventory and reconstructed the metrics and quiescence.

This measures **native-setting cost within pinned builds**, not the isolated cost of a security
patch. A patched/unpatched matched-source experiment was not performed. The controlled low limits,
new legitimate paths, fixed phase order, five repeats, unsigned short windows, shared VM,
sampled placement/quiescence/memory and capture attribution limits constrain the conclusions.
Neither full future drain, full resource cost after the observation window, sustained capacity,
general attack immunity nor a deployment recommendation is established.

Verification: 859 tests pass (two skipped) on Python 3.11 and 3.13; lint/format, configuration and
wheel/sdist checks pass. Heavy checks/rendering ran after native collection. Previous studies,
raw archives and publications remain unchanged.
