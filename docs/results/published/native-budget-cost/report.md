# Exploratory native query-budget mitigation cost

Thirty valid paired runs, five per setting; unsigned, 10 s at 1,000 attack QPS and 5 legitimate QPS.
Original dnssim attack sequence and 50 x 1,500 referrals; distinct positive legitimate chains of 0/4/8 links.
Low settings are diagnostic interventions, not deployment defaults. See ADR 0046 for the predeclared design.

| Resolver | Knob | Setting | n | Idle success (%) | Loaded success (%) | Tagged upstream DNS/input | Reduction vs default (%) | Paired CPU delta (pp) | Paired p50 delta (ms) | Loaded p95 (ms) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| powerdns | outgoing.max_qperq | 5 | 5 | 34 | 34 | 0.0311 | 70.04 | 8.757 | -0.165 | missing |
| powerdns | outgoing.max_qperq | default (unset) | 5 | 100 | 100 | 0.1038 | 0 | 8.891 | -0.202 | 4.248 |
| powerdns | outgoing.max_qperq | 200 | 5 | 100 | 100 | 0.1141 | -9.923 | 9.012 | -0.423 | 4.88 |
| unbound | max-global-quota | 16 | 5 | 68 | 68 | 0.1506 | -0.133 | 7.603 | 0.312 | 2.666 |
| unbound | max-global-quota | default (unset) | 5 | 100 | 100 | 0.1504 | 0 | 7.596 | -0.265 | 4.13 |
| unbound | max-global-quota | 800 | 5 | 100 | 100 | 0.1506 | -0.133 | 7.617 | -0.253 | 3.747 |

Medians of per-run values; CPU/latency deltas are formed within each idle/load pair before aggregation.
Setting contrasts and the reduction fraction compare cell medians, not extra paired samples or significance tests.
The aggregate JSON retains every value and min/max; the CSV retains every paired observation.

## Legitimate query classes

| Resolver | Profile | Phase | 0 links success (%) | 4 links success (%) | 8 links success (%) |
| --- | --- | --- | ---: | ---: | ---: |
| powerdns | tightened | idle-baseline | 100 | 0 | 0 |
| powerdns | tightened | loaded | 100 | 0 | 0 |
| powerdns | default | idle-baseline | 100 | 100 | 100 |
| powerdns | default | loaded | 100 | 100 | 100 |
| powerdns | relaxed | idle-baseline | 100 | 100 | 100 |
| powerdns | relaxed | loaded | 100 | 100 | 100 |
| unbound | tightened | idle-baseline | 100 | 100 | 0 |
| unbound | tightened | loaded | 100 | 100 | 0 |
| unbound | default | idle-baseline | 100 | 100 | 100 |
| unbound | default | loaded | 100 | 100 | 100 |
| unbound | relaxed | idle-baseline | 100 | 100 | 100 |
| unbound | relaxed | loaded | 100 | 100 | 100 |

There are 17/17/16 questions per class per phase. Class p95 is missing under the unchanged >=20-success rule.
Whole-phase p95 is conditional on successful answers and also stays missing below twenty successes.

## Interpretation boundaries

This is a native-setting intervention within pinned resolver builds, not an isolated security-patch comparison.
Report restriction cost already present at idle separately from additional harm during attack.
An equally low success rate at idle and load is not zero user cost of the low budget.
Small or negative conditional latency deltas do not establish an improvement: failed queries leave the latency sample,
phase order is fixed and the shared VM is not exclusive hardware. These settings and positive-chain classes follow
prior diagnostics; the study is exploratory and not a claim about default deployments or real-world prevalence.

Tagged query/IPv4-record/byte factors have different definitions. Inputs repeat fifty attack owners; these factors
are observation-window subsets, not one-trigger physical-wire amplification. Captures are not summed.
Resources use clock-aligned send samples; sampled cgroup memory is not RSS/true peak and later control polling is excluded.
Quiescence is sampled and bounded, not proof of all future drain. Invalid/failed attempts and capacity pilots are never pooled.

Study attempt counts: {'valid': 30, 'failed': 1}. Raw manifests and the frozen registration are linked from aggregate.json.
