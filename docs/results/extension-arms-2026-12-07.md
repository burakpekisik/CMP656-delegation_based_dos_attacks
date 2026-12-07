# Extension arms results (2026-12-07)

Status: partial. Only arms with actually collected and validated data are filled in; G2 (original
loopback) and G3 (60 s sensitivity) are pending. The frozen 130-pair study
([study results](study-2026-12-06.md)) is unchanged. All tables are descriptive per-cell medians of
run-level values, five paired repetitions at 1,000 attack QPS and 5 benign QPS for 10 s, valid pairs
only; failed and invalid attempts are retained in the campaign journals and are not counted.

## 1. Knot source variants (ADR 0033)

Lab-built Knot Resolver 6.5.1 varying compile-time `KR_COUNT_NO_NSADDR_LIMIT` (default 5, tightened 2,
relaxed 20). Not the factory worker; only default-vs-variant comparisons within this build are valid.
30 of 30 pairs valid.

| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | Benign success | Loaded p50 latency (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| owned-signed | knot-6-src | default | 5 | 1.69 | 0.0008 | 1 | 0.000175 |
| owned-signed | knot-6-src | relaxed | 5 | 0.0175 | 0.0051 | 1 | 0.000176 |
| owned-signed | knot-6-src | tightened | 5 | 0.0452 | 0.005 | 1 | 0.000222 |
| unsigned | knot-6-src | default | 5 | 0.144 | 0.005 | 1 | 0.000666 |
| unsigned | knot-6-src | relaxed | 5 | 0.144 | 0.005 | 1 | 0.000731 |
| unsigned | knot-6-src | tightened | 5 | 0.141 | 0.0051 | 1 | 0.000651 |

Interpretation limits: the limit is a compile-time knob of one resolver path, not an equivalent of
BIND/Unbound/PowerDNS budgets. Earlier 25-QPS pilots (preserved) showed the knob binding in the
unsigned arm only; these 1,000-QPS medians are reported as measured, without causal claims.

## 2. Historical BIND 9.16 controls (ADR 0034, ADR 0036)

Historical dnssim reproduction controls inside the pinned original image, default profile only.
Measurable cells: 9.16.6 and 9.16.33, unsigned and owned-signed, 20 of 20 pairs valid (one invalid and
four failed attempts retained; continuation via `scripts/continue_bind916.py`).

| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | Benign success | Loaded p50 latency (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| owned-signed | bind-9.16.33 | default | 5 | 0.241 | 0.0609 | 1 | 0.00211 |
| owned-signed | bind-9.16.6 | default | 5 | 0.198 | 0.0355 | 0.78 | 1.12 |
| unsigned | bind-9.16.33 | default | 5 | 0.237 | 0.069 | 1 | 0.00111 |
| unsigned | bind-9.16.6 | default | 5 | 0.238 | 0.0486 | 0.84 | 0.86 |

Not measurable under the validity rules (descriptive only, not counted toward coverage):

- 9.16.2 unsigned: never quiescent within the fixed budget at 1,000 QPS (25 QPS passes).
- 9.16.2 owned-signed: one valid pair retained; repetition 4 failed three attempts with named alive
  but failing control-plane and listener checks (no crash, no assertion; see ADR 0036). The single
  valid pair:

| Mode | Resolver | Profile | Pairs | Upstream queries/input | Target queries/input | Benign success | Loaded p50 latency (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| owned-signed | bind-9.16.2 | default | 1 | 5.3 | 0.0006 | 0.02 | 0.0123 |

Late-reply ICMP port-unreachable packets that match a captured late reply are classified as the
separate client failure `late_reply_after_deadline` (ADR 0035); older archives keep their contracts.

## 3. Original-loopback topology (ADR 0037)

Pending collection (13 unsigned cells, 65 pairs). Pilot observation, not a result: Knot and PowerDNS
queried the original loopback targets while BIND and Unbound did not in the short pilot.

## 4. 60 s sensitivity (ADR 0038)

Pending (13 unsigned cells, six fresh-namespace passes per attack/benign stream).

## 5. Limits that apply to every arm

Short bounded windows, sampled quiescence rather than proven drain, singleton cores on a VM rather
than bare metal, namespace-tagged subsets rather than complete wire amplification, and native resolver
settings with different semantics.
