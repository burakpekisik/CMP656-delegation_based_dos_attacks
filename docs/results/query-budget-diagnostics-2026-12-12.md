# PowerDNS and Unbound native budget diagnostics (2026-12-12)

Status: completed **13 setting conditions, 195 low-rate UDP probes**, five fresh-name repetitions
per condition and CNAME length. This is a separate, unsigned binding diagnostic under
[ADR 0045](../decisions/0045-query-budget-binding-diagnostics.md), not additional main-study pairs.
There is **no concurrent attack stream, CPU-cost measurement or amplification/success trade-off
claim** in these results. Default controls succeeded; very low diagnostic limits can reject valid
resolutions. The existing 130-pair study and all earlier extensions are unchanged.

[Portable observations and native settings](published/query-budget-diagnostics/diagnostics.json)
and their [manifest](published/query-budget-diagnostics/manifest.json) are versioned. Full native
query/reply bytes, PCAPs, commands, effective settings/builds, zone/config files and file inventories
remain in the local ignored archives identified by that JSON.

## Question and method

Does an applied native query budget actually constrain a known legitimate resolution path?
Use the existing pinned dnssim NSD root and authority services, with additional separately served
child zones alternating between those two servers. Valid CNAME chains have 0, 4 or 8 links and end
in the expected A212 answer. Crossing zone/server boundaries makes the extra upstream work real,
unlike a chain that one authoritative response could answer entirely. Original dnssim files are
read, never overwritten; these added child zones are an explicitly different diagnostic workload.

Each setting gets a fresh resolver container and namespace. Each probe has a fresh owner, native
cache reset, two-second UDP deadline and retained native clocks/socket tuple/wire evidence. The
setting order and chain lengths are fixed, not randomized. The Docker network is internal, servers
are lab-owned, no ports are published, native experiments are serialized under the shared lab lock,
and there are no foreign running containers. No native guard is disabled to force a result.

PowerDNS Recursor 5.4.9 varies `outgoing.max_qperq`; Unbound 1.26.2 first varies `max-sent-count`,
then separately `max-global-quota`, leaving the other knob unset at its native default. Settings
come from the existing adapters' version/configuration/binary-default/running-state checks. A
default row leaves the selected knob unset. The values 5, 1 and 4 are deliberately low diagnostic
values, not proposed deployment settings. Low quota results do not demonstrate a default vulnerability.

## PowerDNS: outgoing.max_qperq

Each cell is expected answers / 5 probes. Parentheses contain resolver-to-lab-authority/root UDP
query counts during each native probe; all five repetitions had the same count in every cell.

| Budget | 0 links | 4 links | 8 links |
| --- | --- | --- | --- |
| 5 | 5/5 (6) | 0/5 (6) | 0/5 (6) |
| 25 | 5/5 (6) | 5/5 (14) | 5/5 (22) |
| default 50, unset | 5/5 (6) | 5/5 (14) | 5/5 (22) |
| 200 | 5/5 (6) | 5/5 (14) | 5/5 (22) |

Every failed probe returned SERVFAIL before the deadline. At budget 5 the simple case remains
usable while the longer valid chains fail, with the observed outgoing work stopping at six UDP
queries. At 25/50/200 all tested chains succeed. Thus the original three profiles still show no
loss here; a separately declared much lower setting exposes a response/work difference. The
capture count includes priming/minimization/hierarchy work and is **not the native budget counter**:
do not report “budget 5 permits exactly five captured packets.” PowerDNS logs at the chosen level
do not provide a per-probe budget-exceeded explanation, so the evidence is the controlled setting,
native value verification, reproducible response difference and independent query counts, not a
claimed native trace of the exact internal counter.

## Unbound: max-sent-count

| Budget | 0 links | 4 links | 8 links |
| --- | --- | --- | --- |
| 1 | 5/5 (6) | 5/5 (14) | 5/5 (22) |
| 4 | 5/5 (6) | 5/5 (14) | 5/5 (22) |
| 16 | 5/5 (6) | 5/5 (14) | 5/5 (22) |
| default 32, unset | 5/5 (6) | 5/5 (14) | 5/5 (22) |
| 128 | 5/5 (6) | 5/5 (14) | 5/5 (22) |

This knob did not bind the tested chains, even at 1. Its counter resets at referrals/query restarts;
it is not an end-to-end cap on all upstream work for these paths. This result does not say it has
no effect on larger NS sets or other workloads. It explains why comparing its numeric value with
PowerDNS's value can be misleading, without retroactively identifying the main study's mechanism.

## Unbound: separate max-global-quota control

| Global quota | 0 links | 4 links | 8 links | Native quota-exceeded log lines |
| --- | --- | --- | --- | --- |
| 4 | 0/5 (4) | 0/5 (4) | 0/5 (4) | 15 |
| 16, adaptive follow-up | 5/5 (6) | 5/5 (14) | 0/5 (16) | 5 |
| default 200, unset | 5/5 (6) | 5/5 (14) | 5/5 (22) | 0 |
| 800 | 5/5 (6) | 5/5 (14) | 5/5 (22) | 0 |

All failures were SERVFAIL. At quota 4, even the cold simple resolution fails. Quota 16 preserves
the first two chain lengths but cuts the eight-link chain. Each failed global-quota probe has a
native log naming its request and stating that the maximum global quota was exceeded. This is
direct guard evidence in addition to native configuration and packet observations. The log's
internal counter and the capture subset have different scopes; they are not asserted equivalent.

The quota-16 check was **adaptively designed after** observing the first series' 6/14/22 query
counts. Before running it, ADR 0045 recorded the value, five repetitions per length and the
prediction (short cases succeed, eight links fails). The outcome matched that prediction. This
is transparent hypothesis-generating follow-up, not a fully preregistered confirmatory study.

## Integrity, setup failures and boundaries

- All 195 admitted native client queries/replies are associated by socket tuple, ID and question
  with the independent resolver PCAP; content follows the actual CNAME owners to A212. The 13
  captures have zero kernel drops and complete shutdown/PCAP record cardinality. Native wall and
  monotonic durations agree within the unchanged 5 ms tolerance. Offline publication rechecks
  every archived file hash and reconstructs packet observations before writing its own manifest.
- There are 165 expected answers and 30 SERVFAIL responses; no admitted probe timed out. These
  pooled counts describe archive accounting only, not an estimate across heterogeneous settings.
- Three earlier setup attempts remain separate: host-client routing failure; missing-newline
  delegation plus two capture drops; then a successful default setup control before final packet
  reconstruction was integrated. The first attempt's intermediate summary said completed, but
  its process failed in capture shutdown; ADR 0045 explicitly excludes it. None enters these tables.
- No role/core exclusivity, continuous affinity, total drain, resource cost, DNSSEC behavior or
  sustained attack resistance is claimed. Diagnostic logging and Docker RPCs are outside the
  native per-query elapsed time but would be overhead in a resource-cost experiment. Five probes
  support repeatability here, not robust latency tails or statistical generalization.
- Different settings start in fresh processes, and native cache reset semantics differ. Simple
  synthetic positive chains do not represent all legitimate traffic. This diagnostic extends
  dnssim's services; it does not substitute for the original delegation workload's study results.

## Reproduce and next measurement gate

Commands run native work only in the isolated lab; use an otherwise idle Docker engine:

```bash
uv run --locked python scripts/query_budget_diagnostic.py --resolver powerdns
uv run --locked python scripts/query_budget_diagnostic.py --resolver unbound
uv run --locked python scripts/query_budget_diagnostic.py --resolver unbound --knob max-global-quota --value 16
```

The complete Unbound command now includes the declared quota-16 follow-up; the separate invocation
above reproduces only that setting. Do not pool duplicate completed settings: the publisher refuses
them. `scripts/publish_query_budgets.py OUTPUT BATCH...` verifies explicit raw batches and creates a
new output directory without overwriting earlier publications.

The binding check now succeeds for low PowerDNS max_qperq and low Unbound global quota; Unbound's
original max-sent-count does not bind this workload. A subsequent **separately registered**
concurrent delegation-attack/benign experiment would need its own workload rationale, predeclared
rates/conditions, native capacity/quiescence checks and frozen provenance. These observations
alone do not quantify how much attack suppression buys or costs a legitimate client. There is
no claim that the main proposal's entire mitigation-cost trade-off is resolved by these probes.

Software validation: 852 tests pass (two skipped) on Python 3.11 and 3.13; lint/format, configuration
validation and wheel/sdist build pass. The native experiment did not overlap these checks.
