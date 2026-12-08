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
  (up to 18 in one run) under saturation, which are failures, not misses. Unbound at its binary-default cache size (msg-cache-size = rrset-cache-size = 4,194,304 B each, the compiled defaults seen with the cache knobs left unset in the lab-generated configuration) evicted about half the warm set (0.47). This is not the klutchell image's bundled `unbound.conf` (msg 64m, rrset 128m, prefetch and serve-expired on), which this study never ran, and it must not be generalised to that image or to deployments.
- At the calibrated reduced size, the BIND versions lost most answers to failures and missed a large share of the answered ones; Unbound missed
  99 of 100; Knot (whose cache can clear as a whole, not LRU) showed zero misses at that size in these runs. This arm does not establish why: whether the attack referrals were stored in the 256 KiB cache at all was not measured, and no clear or refuse log marker appeared. As external context only, this agrees with, but does not test, the OARC 43 slide note that Knot is not affected.
- Failures dominate BIND's calibrated cells, so the answered-only fraction (0.86, 0.67) overstates the loss relative to the warm-set fraction
  (0.44, 0.10); both are reported for that reason (ADR 0044 Amendment 1). The cause of those failures (client timeouts) under the reduced cache is not established by this arm: resolver CPU saturation is present in both the default and the calibrated BIND cells, yet only the calibrated cells fail. This is an observation, not a mechanism.

## Evidence checks over all 80 campaign phases (40 pairs)

- TTL indicator against the capture-based hit/miss rule: 7,273 agree, 0 disagree, 0 uninformative.
- Knot log markers per run (secondary, absence is not proof): in all 10 Knot pairs (20 phases) `CRITICAL`, `LMDB refusing writes` and
  `stuck cache cleared` are 0.
- Warm-up checks passed in every phase (every warm name fetched upstream once, answer TTLs 86400).

## Uncredited descriptive rows (ADR 0041)

**uncredited: failed quiescence, not valid repetitions.** PowerDNS Recursor and Hickory DNS are not measurable in this arm (ADR 0044,
Amendments 6 to 8). Under [ADR 0041](../decisions/0041-uncredited-extraction-and-selection-bias.md) their 12 retained capacity-pilot
attempts (three per cell, four cells) were summarized offline by `scripts/cacheflush_uncredited.py` (ADR 0044, Amendment 15), which reuses
the analyzer's own functions (client validation, CacheFlush warm-up and hit/miss/failure rule, delivery, resources, send-window CPU) and the same
per-phase metric definitions as the valid table. No new run was made. One row per attempt; there are no medians, ranges or other pooled
values, and these rows are not part of any cell of the valid table above. Source:
`docs/results/published/extensions/cacheflush-uncredited/uncredited.json` (sha256 `05bf0b3f5cfb0548f054acdf30296fb9546640031b0fe2fbf0ecb645b7d117dd`,
hashed `manifest.json` beside it).

All attempts are single 10 s capacity pilots (attack 1,000 QPS, benign 10 QPS, W=100 warm names, 100 benign queries per phase), n=1 per row,
n<=3 per cell. Loaded-phase columns: warm-set names classified hit / miss / failure by the unchanged rule (they sum to 100), benign success
(valid expected answers of 100 sent), and p50 / p95 of valid answers in milliseconds (p95 is reported only because at least 20 answers
were valid, ADR 0040). Calibrated knobs come from each attempt's archived native cache setting: Hickory `response_cache_size` 512 (responses,
rendered config plus `--validate`, not a running-state value); PowerDNS `recordcache.max_entries` 2048 and `packetcache.max_entries` 1024
(entries, running values equal the requested ones). Default cells leave every cache knob unset (binary defaults Hickory 1,048,576 responses;
PowerDNS 1,000,000 record and 500,000 packet entries).

| Cell | Raw attempt | Phases with evidence | Hits | Misses | Failures | Benign success | p50 / p95 ms | Failing gate (archived text) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| hickory default | `20261207T212344Z-rate-calibration-b1d4380611` | baseline only (loaded not started) | missing | missing | missing | missing | missing | baseline-phase quiescence: "Capture/socket clocks do not establish a common native time base" (delivery analysis of that baseline also refuses: "Inconsistent native wall/monotonic clocks or process lifetime") |
| hickory default | `20261207T214638Z-rate-calibration-40adde27ee` | baseline + loaded | 59 | 0 | 41 | 0.59 | 429 / 1106 | "DNS traffic occurred during the candidate quiescence interval" |
| hickory default | `20261207T215458Z-rate-calibration-1199c64eaa` | baseline + loaded | 56 | 0 | 44 | 0.56 | 551 / 1166 | "DNS traffic occurred during the candidate quiescence interval" |
| hickory calibrated | `20261207T213247Z-rate-calibration-d273f37c78` | baseline + loaded | 1 | 42 | 57 | 0.43 | 844 / 1801 | "Socket snapshot lacks live DNS UDP/TCP listeners" |
| hickory calibrated | `20261207T214819Z-rate-calibration-2a2a9b107d` | baseline + loaded | 1 | 42 | 57 | 0.43 | 1080 / 1834 | "DNS traffic occurred during the candidate quiescence interval" |
| hickory calibrated | `20261207T215639Z-rate-calibration-ae550e2ea6` | baseline + loaded | 1 | 35 | 64 | 0.36 | 815 / 1904 | "DNS traffic occurred during the candidate quiescence interval" |
| powerdns default | `20261207T212919Z-rate-calibration-cab4cb860f` | baseline + loaded | 79 | 0 | 21 | 0.79 | 165 / 270 | "Native/kernel quiescence deadline exceeded; partial rounds retained" |
| powerdns default | `20261207T215004Z-rate-calibration-d2ba0a002f` | baseline + loaded | 77 | 0 | 23 | 0.77 | 156 / 254 | "Native/kernel quiescence deadline exceeded; partial rounds retained" |
| powerdns default | `20261207T215824Z-rate-calibration-decdeb2d83` | baseline + loaded | 85 | 0 | 15 | 0.85 | 169 / 270 | docker exec timeout of `rec_control get taskqueue-size` (0.074 s) at the quiescence deadline edge |
| powerdns calibrated | `20261207T213912Z-rate-calibration-7f2e01dee0` | baseline + loaded | 21 | 60 | 19 | 0.81 | 332 / 452 | "Native/kernel quiescence deadline exceeded; partial rounds retained" |
| powerdns calibrated | `20261207T215152Z-rate-calibration-c338f2d35e` | baseline + loaded | 22 | 58 | 20 | 0.80 | 329 / 528 | docker exec timeout of the `/proc/net` socket read (0.106 s) at the quiescence deadline edge |
| powerdns calibrated | `20261207T220010Z-rate-calibration-6068d38313` | baseline + loaded | 38 | 43 | 19 | 0.81 | 278 / 447 | docker exec timeout of the `/proc/net` socket read (0.023 s) at the quiescence deadline edge |

Idle baselines: in every phase whose metrics could be computed (11 of the 12 baselines) the warm set is 100 hits / 0 misses / 0 failures
and benign success is 1.0; the warm-up check passed and the TTL indicator disagreed with the capture rule 0 times in all 23 phases with evidence.
Only the baseline of `b1d4380611` has no metrics: its delivery analysis refuses the native clocks, so its resource/calibration values and every
dependent metric stay missing (its client and CacheFlush analyses still ran: 100 / 0 / 0). The loaded phase of that attempt never started.

All 12 attempts failed inside the quiescence stage, after the common send window, so the label holds. The three docker exec timeouts are
commands of the quiescence polling whose timeout was the remaining quiescence budget (deadline-edge failures, as Amendment 8 describes). In the
seven loaded phases that failed by deadline, timeout or listener check (six PowerDNS attempts and `d273f37c78`) the archived observations carry no quiescence block, so the quiescence reconstruction
itself could not be run (recorded as refused, not as passed); in the other loaded phases it returns "invalid".

Observations (descriptive; no mechanism is established by this data):

- At the default cache size both resolvers show 0 misses with 15 to 44 failures (client timeouts). The loss in those rows is unanswered
  benign queries, not names fetched again, under the same definition as the valid table. Hickory default: 41 and 44 failures (success 0.59,
  0.56); PowerDNS default: 21, 23 and 15 failures (success 0.79, 0.77, 0.85).
- At the calibrated size Hickory shows 1 hit with 35 to 42 misses and 57 to 64 failures (success 0.36 to 0.43 across the three rows), and
  PowerDNS shows 21 to 38 hits with 43 to 60 misses and 19 to 20 failures. The two Hickory rows `d273f37c78` and `2a2a9b107d` both show 1/42/57
  and success 0.43; they are distinct attempts (different raw ids and latencies, p50 844 ms against 1,080 ms), the equal counts are an observation,
  not a duplicate. A coordinator cross-check of the pcaps (own parser, upper bound because it also counts names that later failed) found 61, 58 and 60 distinct
  warm names sent upstream after warm-up end in `2a2a9b107d`, `d273f37c78` and `7f2e01dee0`, and 0 in `cab4cb860f` and `40adde27ee`;
  this agrees with the misses above and is not the rule's value.
- Resolver send-window CPU fractions in the loaded phases were 0.93 (PowerDNS, all six attempts) and 0.98 (Hickory), the same metric as the valid
  table; no capacity claim follows from pilots that failed quiescence.
- The Knot-specific log markers of the valid evidence section ("CRITICAL", "LMDB refusing writes", "stuck cache cleared") are not applicable to
  PowerDNS or Hickory; zero counts of those Knot strings in these logs mean nothing and are not reported as evidence.
- Context only, not an explanation of these values: PowerDNS prunes its record cache every 5 s (ADR 0044, Amendment 5), and Hickory's cache is
  a moka cache with TinyLFU-style admission. The CLOSE_WAIT sockets (PowerDNS) and the upstream UDP sockets draining after the window
  (Hickory) of Amendments 7 and 8 explain why the cells were excluded, not these hit/miss/failure values.

**Selection bias (ADR 0041).** The excluded cells may be where the effect is strongest or weakest. Inference (labelled): 11 of the 12 attempts failed the quiescence stage after a loaded window (the twelfth, `b1d4380611`, in its idle baseline), so exclusion may depend on how a resolver behaves under load. The valid-pair summaries above cover only four of six resolver families; they
are not a ranking across all six, and they are not extended by these rows. The valid results are unchanged: the 40-pair annotated combination and
its 38-pair original-only sensitivity line are exactly as published, with no uncredited value entered into any cell.

## Limits

- Short 10 s windows at one attack rate (1,000 QPS), default profile, unsigned; not sustained capacity.
- Calibrated sizes are lab settings chosen from a control-only search. For BIND the search passed at the native 2 MiB floor and for Unbound at the
  declared 64 KiB start, so their smallest passing sizes (S_min) are upper bounds, not minima; Knot's S_min (128 KiB) is a measured doubling step.
  Results at the reduced size do not describe default deployments.
- Unbound's "default" cell is the lab-generated configuration with the cache knobs unset, i.e. the binary's compiled defaults (4 MiB msg and rrset
  caches), not the klutchell image's bundled `unbound.conf` (msg 64m, rrset 128m, prefetch and serve-expired on), which was never run here.
- The default-cache cells of BIND and Knot show no miss while their resolver cores saturate; this is the observed outcome in this lab only.
- Two continuation pairs were collected after a host reboot under a protocol that differs only in `MemTotal`; the combination is annotated and the
  sensitivity line is shown above. The original registration alone remains 38 of 40.
- PowerDNS and Hickory are not measurable under the unchanged validity rules. PowerDNS: a persistent kernel queue (10 resolver-to-authority TCP
  sockets in CLOSE_WAIT with unread data) never let the quiescence gate pass. Hickory: upstream DNS continued into the quiescence interval (plus one
  clock-offset failure). PowerDNS's 5 s record-cache pruning and Hickory's moka (not strictly LRU) cache admission are separate calibration
  observations, not the reasons for the exclusion.
- Warm-up runs after the final reset (a deviation from the common reset rule, ADR 0044 decision 14).

Files: `docs/results/published/extensions/cacheflush/` (aggregate.json, pairs.csv, sensitivity-original-only.json, figures, report.md and
hashed manifest).

Uncredited per-attempt rows of the two excluded resolvers (ADR 0041, not valid repetitions): `docs/results/published/extensions/cacheflush-uncredited/` (`uncredited.json`, hashed `manifest.json`).
