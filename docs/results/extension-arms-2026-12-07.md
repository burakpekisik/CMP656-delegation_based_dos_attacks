# Extension arms results (2026-12-07)

Status: complete for the four extension arms; every number below is a per-cell median of run-level
values from valid paired runs (five repetitions, 1,000 attack QPS, 5 benign QPS) read from the
archived campaign analyses, never invented or pooled. The frozen 130-pair study
([study results](study-2026-12-06.md)) is unchanged. Descriptive only: no significance claims, no
confidence intervals, no CVE mapping. Failed and invalid attempts are retained in the journals.

## Registrations and attempt histories

| Arm | Registration(s) | Valid pairs | Other attempts retained |
| --- | --- | --- | --- |
| Knot source variants | campaign-20261207T010046Z-700249ffd8e1 | 30 of 30 | none |
| BIND 9.16 controls | campaign-20261207T032630Z-49c9242beacf, then continuation batch campaign-20261207T042225Z-3b2ee84ad171 (`scripts/continue_bind916.py`) | 20 of 20 measurable (+1 retained from the excluded cell) | 4 failed in batch 1 (3 on 9.16.2 signed repetition 4), 1 invalid in batch 2 |
| Original loopback | campaign-20261207T051808Z-0ed3b0e8cb00 (fresh registration) | 65 of 65 | 1 failed (rec_control probe timeout); earlier abandoned registration campaign-20261207T050645Z-a62d5aac7c11 (2 valid, 1 failed) not counted |
| 60 s sensitivity | campaign-20261207T084955Z-b5f4edcbc3d0 | 65 of 65 | 3 invalid (delivery/headroom) and 1 failed (client validation) |

Code identity: each registration ran under one frozen source tree. The loopback registration was
restarted after two analyzer fixes (loopback packets counted once from the host-incoming record;
client query order validated in capture order because per-interface timestamps can invert by
microseconds). Recomputed amplification outputs for 372 archived phases and client outputs for 326
archived phases are identical to their archived values. The 60 s arm needed two fixes before its pilots
(served-referral count across all passes; waiting for the roughly 15 s authority zone load). Its
PowerDNS default pilot failed the fixed 10 ms pacing tolerance once (13.5 ms schedule error); that
attempt is retained and a re-run of the same cell passed. No threshold was relaxed.

## 1. Knot source variants (ADR 0033)

Lab-built Knot Resolver 6.5.1 varying compile-time `KR_COUNT_NO_NSADDR_LIMIT` (default 5, tightened
2, relaxed 20); not the factory worker, so only comparisons within this build are valid. The
`KR_ITER_LIMIT` variants were non-binding and are preserved as pilots only.

| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | Benign success | Loaded p50 latency (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| owned-signed | knot-6-src | default | 5 | 1.69 | 0.0008 | 1 | 0.000175 |
| owned-signed | knot-6-src | relaxed | 5 | 0.0175 | 0.0051 | 1 | 0.000176 |
| owned-signed | knot-6-src | tightened | 5 | 0.0452 | 0.005 | 1 | 0.000222 |
| unsigned | knot-6-src | default | 5 | 0.144 | 0.005 | 1 | 0.000666 |
| unsigned | knot-6-src | relaxed | 5 | 0.144 | 0.005 | 1 | 0.000731 |
| unsigned | knot-6-src | tightened | 5 | 0.141 | 0.0051 | 1 | 0.000651 |

Budget binding is one-directional: the limit changes root-directed traffic in the unsigned arm only
and is insensitive in the signed arm; these medians are reported as measured without causal claims.

## 2. Historical BIND 9.16 controls (ADR 0034, 0035, 0036)

Historical dnssim reproduction controls inside the pinned original image, default profile only.
Measurable cells are 9.16.6 and 9.16.33, unsigned and owned-signed (20 of 20 pairs):

| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | Benign success | Loaded p50 latency (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| owned-signed | bind-9.16.33 | default | 5 | 0.241 | 0.0609 | 1 | 0.00211 |
| owned-signed | bind-9.16.6 | default | 5 | 0.198 | 0.0355 | 0.78 | 1.12 |
| unsigned | bind-9.16.33 | default | 5 | 0.237 | 0.069 | 1 | 0.00111 |
| unsigned | bind-9.16.6 | default | 5 | 0.238 | 0.0486 | 0.84 | 0.86 |

Late-reply ICMP port-unreachable packets that match a captured late reply are classified as the separate
client failure `late_reply_after_deadline` (ADR 0035); archived contracts are unchanged.

Not measurable under the validity rules (descriptive only, excluded from coverage):

- 9.16.2 unsigned: never quiescent within the fixed budget at 1,000 QPS (25 QPS passes).
- 9.16.2 owned-signed: repetition 4 failed three attempts. named stayed alive but failed the
  control-plane and listener checks (a docker-exec read timed out, one sample lacked a UDP :53
  listener while TCP listeners remained, and `rndc status` timed out after 3 s). No crash and no
  assertion appear in any log; no CVE mapping is claimed. The one valid pair is retained:

| owned-signed | bind-9.16.2 | default | 1 | 5.3 | 0.0006 | 0.02 | 0.0123 |

## 3. Original-loopback topology (ADR 0037)

The original `127.0.0.89` root-wildcard targets stay unmodified and no sink exists, so targets are
the resolver's own listener: counts are self-directed attempts, not external amplification. Native
localhost guards stay enabled; their behaviour is an outcome. 13 unsigned cells, 65 pairs.

| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | Benign success | Loaded p50 latency (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| unsigned | bind-9.18 | default | 5 | 0.1 | 0 | 1 | 0.000635 |
| unsigned | bind-9.18 | relaxed | 5 | 0.1 | 0 | 1 | 0.000648 |
| unsigned | bind-9.18 | tightened | 5 | 0.1 | 0 | 1 | 0.000602 |
| unsigned | bind-9.20 | default | 5 | 0.0601 | 0 | 1 | 0.000563 |
| unsigned | bind-9.20 | relaxed | 5 | 0.0601 | 0 | 1 | 0.000576 |
| unsigned | bind-9.20 | tightened | 5 | 0.0601 | 0 | 1 | 0.000573 |
| unsigned | knot-6 | default | 5 | 0.228 | 0.0898 | 1 | 0.000677 |
| unsigned | powerdns | default | 5 | 0.102 | 0.005 | 1 | 0.000567 |
| unsigned | powerdns | relaxed | 5 | 0.0966 | 0.005 | 1 | 0.000565 |
| unsigned | powerdns | tightened | 5 | 0.106 | 0.005 | 1 | 0.000577 |
| unsigned | unbound | default | 5 | 0.15 | 0 | 1 | 0.000473 |
| unsigned | unbound | relaxed | 5 | 0.151 | 0 | 1 | 0.000463 |
| unsigned | unbound | tightened | 5 | 0.15 | 0 | 1 | 0.000478 |

BIND 9.18/9.20 and Unbound emit no packet to the loopback target at load (BIND logs the 100-record RRset
limit rejection; the frozen sink study also shows zero tagged BIND 9.20 target queries; Unbound's
localhost egress guard). PowerDNS and Knot do emit. Knot's behaviour differs from the single-referral
diagnostic (zero attempts); its loopback emission under full load is not explained.

## 4. 60 s sensitivity (ADR 0038)

Six passes of the original 10,000 attack rows, each in a distinct fresh namespace for attack and benign
traffic, isolated-sink topology, 13 unsigned cells, 65 pairs. Compare with the 10 s study as a
sensitivity check, not as sustained capacity.

| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | Benign success | Loaded p50 latency (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| unsigned | bind-9.18 | default | 5 | 0.1 | 0 | 1 | 0.000598 |
| unsigned | bind-9.18 | relaxed | 5 | 0.1 | 0 | 1 | 0.000605 |
| unsigned | bind-9.18 | tightened | 5 | 0.1 | 0 | 1 | 0.000628 |
| unsigned | bind-9.20 | default | 5 | 0.0601 | 0 | 1 | 0.000581 |
| unsigned | bind-9.20 | relaxed | 5 | 0.0601 | 0 | 1 | 0.000579 |
| unsigned | bind-9.20 | tightened | 5 | 0.0601 | 0 | 1 | 0.000617 |
| unsigned | knot-6 | default | 5 | 0.14 | 0.00085 | 1 | 0.00069 |
| unsigned | powerdns | default | 5 | 0.0958 | 0.00187 | 1 | 0.00058 |
| unsigned | powerdns | relaxed | 5 | 0.0844 | 0.0018 | 1 | 0.000579 |
| unsigned | powerdns | tightened | 5 | 0.0938 | 0.0018 | 1 | 0.000573 |
| unsigned | unbound | default | 5 | 0.15 | 0 | 1 | 0.000469 |
| unsigned | unbound | relaxed | 5 | 0.15 | 0 | 1 | 0.000473 |
| unsigned | unbound | tightened | 5 | 0.15 | 0 | 1 | 0.000479 |

## 5. Limits that apply to every arm

Short bounded windows, sampled quiescence rather than proven drain, singleton cores on a VM rather than
bare metal, namespace-tagged subsets rather than complete wire amplification, resolver settings with
different semantics, and (loopback) self-directed targets. Native pairs ran strictly serialized.

## Aggregate verification (integration branch)

Every published aggregate was reloaded with `load_aggregate` on the integration code: main 130, continuation
130, Knot source variants 30 of 30 (re-aggregated from offline re-analysis of the 30 immutable raw pairs with the
current parser: `...-700249ffd8e1-aggregate-7d0ef97951`), BIND 9.16 20 of 20 (excluded cell disclosed),
original-loopback 65 of 65 and 60 s sensitivity 65 of 65 all verify. The failed first BIND 9.16 publication
(`...-aggregate-f69d54e44d`) is retained and fails to load by design.
