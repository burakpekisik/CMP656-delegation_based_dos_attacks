# CacheFlush extension results (2026-12-07/08)

Status: complete for the four measurable resolvers (8 cells, 40 of 40 valid pairs, five per cell) as an explicitly annotated combination
of two registrations. PowerDNS Recursor and Hickory DNS are declared not measurable (ADR 0044, Amendments 6 to 8; their attempts stay
retained). Descriptive only: n=5 per cell, no significance claims, no CVE mapping. The 130-pair study and the other extension arms are
unchanged. Design: [CacheFlush design](../planning/cacheflush-design.md), [ADR 0044](../decisions/0044-cacheflush-extension.md),
[operations](../experiments/cacheflush.md).

## What was measured

An attacker sends 10,000 unique 90-NS delegations (TTL 86400, isolated-sink targets) at 1,000 QPS for 10 s against a resolver whose
cache already holds a warm set of W=100 legitimate names (queried at 10 QPS over 10 s, after the final cache reset and before the window;
a documented deviation, ADR 0044 decision 14). A warm name is a hit if the resolver sends no upstream query for it in the window, a miss if
it does (qname equality in the resolver capture, at or after the client send time minus 5 ms); the answer TTL is a secondary indicator only.
Failures (no validated answer) are separate. Two miss fractions are reported: of answered names (primary) and of the whole warm set.
Two cache scenarios per resolver: the native default, and a calibrated reduced size (twice the smallest size that held the warm set under
control-only load; BIND 4194304 B, Unbound msg/rrset 131072 B, Knot 262144 B). The reduced size is a non-default lab setting; cache units
differ per resolver and are never compared. Knot may clear its whole cache, which is not LRU eviction.

## Registrations and attempt history

| Registration | Protocol | Valid pairs | Other attempts retained |
| --- | --- | --- | --- |
| campaign-20261207T220547Z-0beafd1fa46c | protocol-4c6ea781bbdf1e0a5ed1e5d0 | 38 of 40 (sequences 0 to 37) | 3 failed on sequence 38 (knot-6 calibrated repetition 3): attempt 1 interrupted by the host crash (scoped recovery), attempts 2 and 3 failed the MemTotal environment-identity gate; sequence 39 never started |
| campaign-20261208T052743Z-877c88f9a184 (post-crash continuation) | protocol-a21e1564b422278646967137 | 2 of 40 (sequences 38 and 39) | none (each valid on its first attempt) |

Per cell: 5 valid, 0 invalid in every cell; failed attempts only in knot-6 calibrated (3, all before the continuation). The valid pairs of each
origin are labelled in `pairs.csv` and `aggregate.json`.

## Annotated combination and sensitivity

The two continuation pairs are knot-6 calibrated repetition 3 and bind-9.18 calibrated repetition 5, the two sequences missing from the original
prefix; the seeded order of the continuation registration was verified identical to the original schedule for all 40 units before any native run
(order key: hash of seed and condition identity). The re-frozen protocol differs from the original only by the host `MemTotal`
(16376287232 to 16376291328 bytes, after the reboot; the kernel string and NCPU are identical, source/input hashes identical; every capacity
evidence entry compared by cell differs only in analysis/raw paths, manifest hash and MemTotal). The eight post-reboot capacity pilots
(one pair per cell, no scientific credit, never pooled) are in ADR 0044 Amendment 12; the unbound default-cache pilot needed one re-run
after its bounded-delivery pacing gate failed (attack schedule error 13.5 ms against 10 ms). ICMP kernel defaults were equal across both
registrations.

Sensitivity (38 original pairs only, `sensitivity-original-only.json`): only two cells change membership.
bind-9.18 calibrated: median miss fraction of the warm set 0.41 (4 pairs) against 0.44 (5 pairs), of answered 0.872 against 0.864.
knot-6 calibrated: 0 in both. No cell conclusion changes.

## Results (loaded phase, medians over five runs, min to max in parentheses)

| Resolver | Cache | Hits | Misses | Failures | Miss fraction of answered | Miss fraction of warm set | Benign success | Delta p50 (ms) | Delta send CPU (pp) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| bind-9.18 | default | 100 | 0 | 0 | 0 | 0 | 1 | -0.204 (-0.212 to -0.197) | 98.4 |
| bind-9.20 | default | 100 | 0 | 0 | 0 | 0 | 1 | 1.84 (1.76 to 2.19) | 97.4 |
| unbound | default | 53 (34 to 57) | 47 (43 to 66) | 0 | 0.47 (0.43 to 0.66) | 0.47 (0.43 to 0.66) | 1 | -0.072 (-0.092 to 0.145) | 17.1 |
| knot-6 | default | 95 (82 to 100) | 0 | 5 (0 to 18) | 0 | 0 | 0.95 (0.82 to 1) | 130 (1.83 to 262) | 98.4 |
| bind-9.18 | calibrated | 6 (6 to 8) | 44 (35 to 45) | 50 (47 to 59) | 0.864 (0.849 to 0.882) | 0.44 (0.35 to 0.45) | 0.5 (0.41 to 0.53) | 616 (570 to 677) | 98.3 |
| bind-9.20 | calibrated | 5 | 10 (9 to 14) | 85 (81 to 86) | 0.667 (0.643 to 0.737) | 0.10 (0.09 to 0.14) | 0.15 (0.14 to 0.19) | 8.75 (5.12 to 18.3) | 73.2 |
| unbound | calibrated | 1 | 99 | 0 | 0.99 | 0.99 | 1 | 0.152 (0.145 to 0.209) | 16.9 |
| knot-6 | calibrated | 100 (89 to 100) | 0 | 0 (0 to 11) | 0 | 0 | 1 (0.89 to 1) | 0.603 (0.481 to 135) | 98.3 |

Delta is loaded minus the matched idle baseline; the BIND and Knot send-window CPU is near one core because the attack saturates the single
pinned core (descriptive, see the portable report for capture factors, resources and the log-scale latency figure).

Findings (read from the table, not extrapolated):
- At the native default cache size, BIND 9.18, BIND 9.20 and Knot kept the warm set (zero misses); Knot lost 5 of 100 answers to failures
  (up to 18 in one run) under saturation, which are failures, not misses. Unbound at its default evicted about half the warm set (0.47).
- At the calibrated reduced size, the BIND versions lost most answers to failures and missed a large share of the answered ones; Unbound missed
  99 of 100; Knot (whose cache can clear as a whole, not LRU) showed zero misses at that size in these runs.
- Failures dominate BIND's calibrated cells, so the answered-only fraction (0.86, 0.67) overstates the loss relative to the warm-set fraction
  (0.44, 0.10); both are reported for that reason (ADR 0044 Amendment 1).

## Evidence checks over all 80 campaign phases (40 pairs)

- TTL indicator against the capture-based hit/miss rule: 7,273 agree, 0 disagree, 0 uninformative.
- Knot log markers per run (secondary, absence is not proof): in all 10 Knot pairs (20 phases) `CRITICAL`, `LMDB refusing writes` and
  `stuck cache cleared` are 0.
- Warm-up checks passed in every phase (every warm name fetched upstream once, answer TTLs 86400).

## Limits

- Short 10 s windows at one attack rate (1,000 QPS), default profile, unsigned; not sustained capacity.
- Calibrated sizes are lab settings chosen from a control-only search; for BIND, Unbound and PowerDNS-style bounds the study size is an upper bound
  of the smallest passing size, not a minimum. Results at the reduced size do not describe default deployments.
- The default-cache cells of BIND and Knot show no miss while their resolver cores saturate; this is the observed outcome in this lab only.
- Two continuation pairs were collected after a host reboot under a protocol that differs only in `MemTotal`; the combination is annotated and the
  sensitivity line is shown above. The original registration alone remains 38 of 40.
- PowerDNS (record cache pruned every 5 s) and Hickory (moka cache, not strictly LRU) are not measurable under the unchanged validity rules.
- Warm-up runs after the final reset (a deviation from the common reset rule, ADR 0044 decision 14).

Files: `docs/results/published/extensions/cacheflush/` (aggregate.json, pairs.csv, sensitivity-original-only.json, figures, report.md and
hashed manifest).
