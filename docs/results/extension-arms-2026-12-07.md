# Extension arms results (2026-12-07)

Status: complete for the five extension arms (the Hickory arm is complete for three of its four planned cells; the fourth is declared not measurable); every table cell is the median of run-level values from valid paired runs, with the per-run range
(min to max over the five runs) in parentheses where it varies (five repetitions, 1,000 attack QPS, 5 benign QPS) read from the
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
| Hickory DNS (unsigned only) | campaign-20261207T184030Z-c29a603ad69b (protocol-cbd99aa6347120e28e9bfa99), then continuation batch campaign-20261207T184938Z-48c2228558bd (`scripts/continue_hickory.py`, master `hickory-continuation-20261207`) | 15 of 15 measurable (hickory official default, hickory-src default and tightened) | 3 failed (all on hickory-src relaxed repetition 2); an earlier registration campaign-20261207T183958Z-4b4b67479fc9 (protocol-f0a2b22e6f19f58c79892890) was never run |

Code identity: each registration ran under one frozen source tree. The loopback registration was
restarted after two analyzer fixes (loopback packets counted once from the host-incoming record;
client query order validated in capture order because per-interface timestamps can invert by
microseconds). Recomputed amplification outputs for 372 archived phases and client outputs for 326
archived phases are identical to their archived values. The 60 s arm needed two fixes before its pilots
(served-referral count across all passes; waiting for the roughly 15 s authority zone load). Its
PowerDNS default pilot failed the fixed 10 ms pacing tolerance once (13.5 ms schedule error); that
attempt is retained and a re-run of the same cell passed. No threshold was relaxed.

Metric definitions follow [study results](study-2026-12-06.md): Δ means loaded minus matched idle baseline; Δ p50 is the successful-client median latency difference in milliseconds; Δ send CPU is the resolver CPU-fraction difference inside the clock-aligned common send window in percentage points; capture IPv4 records/input and the IPv4 byte factor are separate outgoing-capture factors over observed attack inputs and their bytes; success is the validated expected-answer rate (50 benign inputs per phase). Rates are 1,000 attack QPS and 5 benign QPS. Medians over n=5 with min-to-max ranges are descriptive, not tests.

## 1. Knot source variants (ADR 0033)

Lab-built Knot Resolver 6.5.1 varying compile-time `KR_COUNT_NO_NSADDR_LIMIT` (default 5, tightened 2, relaxed 20); not the factory worker, so only comparisons within this build are valid. The `KR_ITER_LIMIT` variants were non-binding and are preserved as pilots only.

| Mode | Resolver | Profile | n | Baseline success | Loaded success | Δ p50 (ms) | Δ send CPU (pp) | Upstream queries/input | Target queries/input | Capture IPv4 records/input | IPv4 byte factor |
|---|---|---|---|---|---|---|---|---|---|---|---|
| owned-signed | knot-6-src | default | 5 | 1 | 1 | -0.216 (-0.225 to -0.17) | 25.5 (20.4 to 25.6) | 1.69 (0.0174 to 1.7) | 0.0008 (0.0008 to 0.0051) | 1.69 (0.0213 to 1.7) | 1.8 (0.0221 to 1.81) |
| owned-signed | knot-6-src | relaxed | 5 | 1 | 1 | -0.2 (-0.238 to -0.196) | 23.9 (23.5 to 25.3) | 0.0175 (0.0173 to 1.22) | 0.0051 (0.002 to 0.0051) | 0.0219 (0.0214 to 1.22) | 0.0224 (0.0221 to 1.3) |
| owned-signed | knot-6-src | tightened | 5 | 1 | 1 | -0.17 (-0.215 to -0.12) | 20.1 (19.2 to 25.4) | 0.0452 (0.0175 to 1.66) | 0.005 (0.0009 to 0.0051) | 0.044 (0.0218 to 1.66) | 0.0542 (0.0224 to 1.77) |
| unsigned | knot-6-src | default | 5 | 1 | 1 | -0.351 (-0.462 to -0.264) | 19.9 (19.2 to 20.5) | 0.144 (0.136 to 0.15) | 0.005 (0 to 0.0051) | 0.149 (0.139 to 0.155) | 0.158 (0.146 to 0.164) |
| unsigned | knot-6-src | relaxed | 5 | 1 | 1 | -0.342 (-0.368 to -0.26) | 20 (19.2 to 20.2) | 0.144 (0.131 to 0.16) | 0.005 (0 to 0.0051) | 0.148 (0.134 to 0.166) | 0.157 (0.141 to 0.176) |
| unsigned | knot-6-src | tightened | 5 | 1 | 1 | -0.366 (-0.408 to 0.162) | 19.8 (19.4 to 99.4) | 0.141 (0.14 to 0.142) | 0.0051 (0 to 0.0051) | 0.145 (0.144 to 0.147) | 0.153 (0.152 to 0.154) |

Per-run upstream queries/input in the signed cells (the signed arm is bimodal, with a low mode near 0.017 and a high mode of 0.35 to 1.70):

| Profile | Run values by repetition 1 to 5 |
|---|---|
| default | 1.696, 1.691, 0.030, 0.017, 1.698 |
| tightened | 1.659, 0.045, 0.018, 0.354, 0.018 |
| relaxed | 0.018, 1.222, 0.017, 0.017, 0.018 |

Interpretation from the collected 1,000 QPS data. In the unsigned arm the three variants are flat
(median 0.141 to 0.144, ranges overlapping: 0.131 to 0.160). In the signed arm the cell medians are
non-monotonic in the limit: default (5) 1.69, tightened (2) 0.0452, relaxed (20) 0.0175, and every cell
contains runs in the low mode. Three of five default runs, two of five tightened runs (1.659 and 0.354) and one of five
relaxed runs are in the elevated mode, so within-cell variation (0.017 to 1.70) is as large as the
between-cell difference. Knob causality is therefore not established at 1,000 QPS: the medians cannot be
attributed to the compile-time limit, and saturation or run-to-run variance in the signed validation path
is an unresolved alternative. The loaded benign success is 1 in every run and the Δ p50 is slightly
negative in all cells. The unsigned tightened cell has two of five runs near 99.4 pp send CPU
(resolver saturation) while its other three, like all other unsigned cells, are 19.2 to 20.2 pp; this
does not appear in the signed arm (19 to 26 pp).

Pilot evidence, labeled as such: at the 25 QPS pilot rate the budget bound traffic in one direction
(root-directed upstream traffic changed in the unsigned pilots and not in the signed pilots). That pilot
binding evidence did not carry over to the collected 1,000 QPS runs, as the table above shows; the earlier
sentence that the signed arm is budget-insensitive came from the pilots and is superseded by the collected
data above.

## 2. Historical BIND 9.16 controls (ADR 0034, 0035, 0036)

Historical dnssim reproduction controls inside the pinned original image, default profile only.
Measurable cells are 9.16.6 and 9.16.33, unsigned and owned-signed (20 of 20 pairs):

| Mode | Resolver | Profile | n | Baseline success | Loaded success | Δ p50 (ms) | Δ send CPU (pp) | Upstream queries/input | Target queries/input | Capture IPv4 records/input | IPv4 byte factor |
|---|---|---|---|---|---|---|---|---|---|---|---|
| owned-signed | bind-9.16.33 | default | 5 | 1 | 1 | -0.566 (-0.611 to -0.441) | 10.5 (8.39 to 11.5) | 0.241 (0.239 to 0.246) | 0.0609 (0.0594 to 0.0641) | 0.281 (0.28 to 0.287) | 0.312 (0.31 to 0.319) |
| owned-signed | bind-9.16.6 | default | 5 | 1 | 0.78 (0.6 to 0.98) | 1113 (798 to 1300) | 98.9 (98.8 to 98.9) | 0.198 (0.155 to 0.22) | 0.0355 (0.0307 to 0.0468) | 0.238 (0.196 to 0.26) | 0.26 (0.208 to 0.287) |
| unsigned | bind-9.16.33 | default | 5 | 1 | 1 | -0.614 (-0.622 to -0.546) | 10.8 (9.06 to 14.2) | 0.237 (0.235 to 0.239) | 0.069 (0.0685 to 0.0707) | 0.277 (0.275 to 0.279) | 0.307 (0.305 to 0.31) |
| unsigned | bind-9.16.6 | default | 5 | 1 | 0.84 (0.72 to 0.98) | 858 (441 to 1013) | 90.1 (89.3 to 96.3) | 0.238 (0.231 to 0.253) | 0.0486 (0.0439 to 0.0543) | 0.279 (0.271 to 0.294) | 0.309 (0.3 to 0.328) |

The 9.16.2 owned-signed row below is its one valid pair (not part of the 20; from registration
campaign-20261207T032630Z-49c9242beacf), n=1:

| Mode | Resolver | Profile | n | Baseline success | Loaded success | Δ p50 (ms) | Δ send CPU (pp) | Upstream queries/input | Target queries/input | Capture IPv4 records/input | IPv4 byte factor |
|---|---|---|---|---|---|---|---|---|---|---|---|
| owned-signed | bind-9.16.2 | default | 1 | 1 | 0.02 | 9.7 | 98.2 | 5.3 | 0.0006 | 5.33 | 6.59 |

Late-reply ICMP port-unreachable packets that match a captured late reply are classified as the separate
client failure `late_reply_after_deadline` (ADR 0035); archived contracts are unchanged.

Not measurable under the validity rules (descriptive only, excluded from coverage):

- 9.16.2 unsigned: never quiescent within the fixed budget at 1,000 QPS (25 QPS passes).
- 9.16.2 owned-signed: repetition 4 failed three attempts. named stayed alive but failed the
  control-plane and listener checks (a docker-exec read timed out, one sample lacked a UDP :53
  listener while TCP listeners remained, and `rndc status` timed out after 3 s). No crash and no
  assertion appear in any log; no CVE mapping is claimed.

## 3. Original-loopback topology (ADR 0037)

The original `127.0.0.89` root-wildcard targets stay unmodified and no sink exists, so targets are
the resolver's own listener: counts are self-directed attempts, not external amplification. Native
localhost guards stay enabled; their behaviour is an outcome. 13 unsigned cells, 65 pairs.

| Mode | Resolver | Profile | n | Baseline success | Loaded success | Δ p50 (ms) | Δ send CPU (pp) | Upstream queries/input | Target queries/input | Capture IPv4 records/input | IPv4 byte factor |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unsigned | bind-9.18 | default | 5 | 1 | 1 | -0.265 (-0.309 to -0.214) | 13.2 (12.9 to 13.3) | 0.1 | 0 | 0.551 (0.551 to 0.551) | 0.352 (0.352 to 0.353) |
| unsigned | bind-9.18 | relaxed | 5 | 1 | 1 | -0.267 (-0.321 to -0.153) | 13.1 (12.8 to 13.2) | 0.1 (0.1 to 0.1) | 0 | 0.551 (0.551 to 0.552) | 0.352 (0.352 to 0.353) |
| unsigned | bind-9.18 | tightened | 5 | 1 | 1 | -0.275 (-0.297 to -0.179) | 13 (12.2 to 13.2) | 0.1 (0.1 to 0.1) | 0 | 0.551 (0.551 to 0.552) | 0.352 (0.352 to 0.353) |
| unsigned | bind-9.20 | default | 5 | 1 | 1 | -0.253 (-0.268 to -0.222) | 10.3 (9.56 to 10.3) | 0.0601 | 0 | 0.0895 (0.0864 to 0.0916) | 0.094 (0.0925 to 0.095) |
| unsigned | bind-9.20 | relaxed | 5 | 1 | 1 | -0.253 (-0.257 to -0.228) | 9.99 (9.78 to 10.3) | 0.0601 (0.0543 to 0.0601) | 0 | 0.0896 (0.0818 to 0.0922) | 0.0941 (0.0854 to 0.0953) |
| unsigned | bind-9.20 | tightened | 5 | 1 | 1 | -0.285 (-0.304 to -0.18) | 10 (9.48 to 10.1) | 0.0601 (0.0601 to 0.0602) | 0 | 0.0903 (0.0877 to 0.0914) | 0.0944 (0.0932 to 0.0949) |
| unsigned | knot-6 | default | 5 | 1 | 1 | -0.377 (-0.448 to -0.318) | 20.7 (20.5 to 20.8) | 0.228 (0.221 to 0.232) | 0.0898 (0.0843 to 0.093) | 0.231 (0.225 to 0.236) | 0.248 (0.241 to 0.252) |
| unsigned | powerdns | default | 5 | 1 | 1 | -0.186 (-0.233 to -0.176) | 6.2 (6.17 to 6.48) | 0.102 (0.092 to 0.122) | 0.005 | 0.123 (0.111 to 0.157) | 0.128 (0.114 to 0.157) |
| unsigned | powerdns | relaxed | 5 | 1 | 1 | -0.219 (-0.269 to -0.191) | 6.26 (6.21 to 6.28) | 0.0966 (0.0921 to 0.138) | 0.005 | 0.12 (0.116 to 0.186) | 0.123 (0.117 to 0.181) |
| unsigned | powerdns | tightened | 5 | 1 | 1 | -0.178 (-0.213 to -0.141) | 6.3 (6.27 to 6.35) | 0.106 (0.0951 to 0.112) | 0.005 | 0.137 (0.116 to 0.139) | 0.136 (0.119 to 0.141) |
| unsigned | unbound | default | 5 | 1 | 1 | -0.194 (-0.232 to -0.163) | 7.3 (6.54 to 7.37) | 0.15 | 0 | 0.16 (0.158 to 0.162) | 0.188 (0.187 to 0.189) |
| unsigned | unbound | relaxed | 5 | 1 | 1 | -0.205 (-0.267 to -0.185) | 7.13 (6.9 to 7.28) | 0.151 (0.15 to 0.151) | 0 | 0.161 (0.16 to 0.161) | 0.189 (0.188 to 0.189) |
| unsigned | unbound | tightened | 5 | 1 | 1 | -0.192 (-0.22 to -0.141) | 6.66 (6.63 to 7.3) | 0.15 (0.137 to 0.151) | 0 | 0.161 (0.146 to 0.162) | 0.188 (0.172 to 0.189) |

BIND 9.18/9.20 and Unbound emit no packet to the loopback target at load (BIND logs the 100-record RRset
limit rejection; the frozen sink study also shows zero tagged BIND 9.20 target queries; Unbound's
localhost egress guard). PowerDNS and Knot do emit. Knot's behaviour differs from the single-referral
diagnostic (zero attempts); its loopback emission under full load is not explained.

## 4. 60 s sensitivity (ADR 0038)

Six passes of the original 10,000 attack rows, each in a distinct fresh namespace for attack and benign
traffic, isolated-sink topology, 13 unsigned cells, 65 pairs. Compare with the 10 s study as a
sensitivity check, not as sustained capacity.

| Mode | Resolver | Profile | n | Baseline success | Loaded success | Δ p50 (ms) | Δ send CPU (pp) | Upstream queries/input | Target queries/input | Capture IPv4 records/input | IPv4 byte factor |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unsigned | bind-9.18 | default | 5 | 1 | 1 | -0.276 (-0.306 to -0.168) | 13.2 (13 to 13.3) | 0.1 | 0 | 0.551 (0.551 to 0.551) | 0.346 (0.346 to 0.346) |
| unsigned | bind-9.18 | relaxed | 5 | 1 | 1 | -0.27 (-0.305 to -0.24) | 13 (13 to 13.4) | 0.1 | 0 | 0.551 (0.551 to 0.552) | 0.346 (0.346 to 0.346) |
| unsigned | bind-9.18 | tightened | 5 | 1 | 1 | -0.261 (-0.269 to -0.213) | 13.3 (13 to 13.5) | 0.1 (0.1 to 0.1) | 0 | 0.552 (0.551 to 0.552) | 0.346 (0.346 to 0.346) |
| unsigned | bind-9.20 | default | 5 | 1 | 1 | -0.246 (-0.273 to -0.189) | 10.4 (9.84 to 10.5) | 0.0601 (0.0582 to 0.0601) | 0 | 0.0873 (0.0819 to 0.0891) | 0.0921 (0.0879 to 0.0929) |
| unsigned | bind-9.20 | relaxed | 5 | 1 | 1 | -0.253 (-0.279 to -0.217) | 10.4 (9.87 to 10.6) | 0.0601 (0.0567 to 0.0601) | 0 | 0.0865 (0.0816 to 0.0878) | 0.0917 (0.0865 to 0.0923) |
| unsigned | bind-9.20 | tightened | 5 | 1 | 1 | -0.207 (-0.287 to -0.202) | 10.5 (9.68 to 10.5) | 0.0601 (0.0597 to 0.0601) | 0 | 0.0874 (0.0843 to 0.0882) | 0.0921 (0.0903 to 0.0925) |
| unsigned | knot-6 | default | 5 | 1 | 1 | -0.338 (-0.411 to 0.187) | 20.1 (19.8 to 99.4) | 0.14 (0.14 to 0.141) | 0.00085 (0 to 0.00085) | 0.148 (0.144 to 0.149) | 0.153 (0.151 to 0.154) |
| unsigned | powerdns | default | 5 | 1 | 1 | -0.2 (-0.202 to -0.159) | 8.42 (8.26 to 8.63) | 0.0958 (0.0891 to 0.101) | 0.00187 (0.00177 to 0.00192) | 0.116 (0.111 to 0.126) | 0.119 (0.112 to 0.126) |
| unsigned | powerdns | relaxed | 5 | 1 | 1 | -0.186 (-0.203 to -0.173) | 8.2 (8.1 to 8.3) | 0.0844 (0.0826 to 0.0939) | 0.0018 (0.00175 to 0.00188) | 0.105 (0.101 to 0.113) | 0.106 (0.103 to 0.116) |
| unsigned | powerdns | tightened | 5 | 1 | 1 | -0.197 (-0.208 to -0.172) | 8.39 (8.33 to 8.42) | 0.0938 (0.0917 to 0.0945) | 0.0018 (0.00175 to 0.00197) | 0.114 (0.111 to 0.115) | 0.116 (0.115 to 0.118) |
| unsigned | unbound | default | 5 | 1 | 1 | -0.194 (-0.205 to -0.18) | 7.89 (7.66 to 7.91) | 0.15 (0.142 to 0.15) | 0 | 0.177 (0.173 to 0.187) | 0.194 (0.188 to 0.199) |
| unsigned | unbound | relaxed | 5 | 1 | 1 | -0.198 (-0.204 to -0.177) | 7.9 (7.8 to 8.03) | 0.15 | 0 | 0.176 (0.173 to 0.198) | 0.194 (0.193 to 0.204) |
| unsigned | unbound | tightened | 5 | 1 | 1 | -0.175 (-0.205 to -0.163) | 7.92 (7.6 to 7.95) | 0.15 (0.129 to 0.15) | 0 | 0.175 (0.153 to 0.175) | 0.194 (0.168 to 0.194) |

## Findings relative to the central question

The central question is the cost of resolver mitigations to legitimate clients, measured with
amplification and resolver resource use. All statements are descriptive, n=5 per cell, no CVE mapping.

Sensitivity control. Under the same harness, rate and topology, the historical BIND 9.16.6 shows
measurable legitimate-client cost: loaded success 0.84 (0.72 to 0.98) unsigned and 0.78 (0.60 to 0.98)
signed, Δ p50 858 ms (441 to 1,010) unsigned and 1,110 ms (798 to 1,300) signed, and Δ send CPU 90.1 pp
(89.3 to 96.3) and 98.9 pp (98.8 to 98.9). The one valid 9.16.2 signed pair has loaded success 0.02,
5.3 upstream queries per input and Δ send CPU 98.2 pp (n=1). Current versions in the frozen study (BIND
9.18/9.20, Unbound, PowerDNS) and the 9.16.33 control show full loaded success and a slightly
negative Δ p50 (9.16.33: -0.614 ms unsigned, -0.566 ms signed; Δ send CPU 10.8 and 10.5 pp). The
harness therefore can detect legitimate-client cost when it exists, and in these runs the tested current
versions at 1,000 QPS show none. That answers which mitigations hold today in this lab only; it is not a
claim about other rates, configurations, or untested versions, and the 9.16 versions differ from the
current ones in more than mitigations.

60 s versus 10 s (unsigned, same cells, isolated sink; left group 10 s, right group 60 s six-pass):

| Mode | Resolver | Profile | 10 s: Δ send CPU (pp) | 10 s: Δ p50 (ms) | 10 s: loaded success | 60 s: Δ send CPU (pp) | 60 s: Δ p50 (ms) | 60 s: loaded success |
|---|---|---|---|---|---|---|---|---|
| unsigned | bind-9.18 | default | 13.8 (13.2 to 18.2) | -0.154 (-0.192 to -0.093) | 1 | 13.2 (13 to 13.3) | -0.276 (-0.306 to -0.168) | 1 |
| unsigned | bind-9.18 | relaxed | 17.1 (13.9 to 27) | -0.149 (-0.233 to 0.169) | 1 | 13 (13 to 13.4) | -0.27 (-0.305 to -0.24) | 1 |
| unsigned | bind-9.18 | tightened | 14.3 (13.4 to 23.5) | -0.189 (-0.276 to -0.032) | 1 | 13.3 (13 to 13.5) | -0.261 (-0.269 to -0.213) | 1 |
| unsigned | bind-9.20 | default | 10.9 (8.43 to 11.9) | -0.163 (-0.211 to -0.085) | 1 | 10.4 (9.84 to 10.5) | -0.246 (-0.273 to -0.189) | 1 |
| unsigned | bind-9.20 | relaxed | 12.7 (9.66 to 16.2) | -0.195 (-0.258 to -0.098) | 1 | 10.4 (9.87 to 10.6) | -0.253 (-0.279 to -0.217) | 1 |
| unsigned | bind-9.20 | tightened | 11 (9.96 to 11.9) | -0.228 (-0.261 to -0.121) | 1 | 10.5 (9.68 to 10.5) | -0.207 (-0.287 to -0.202) | 1 |
| unsigned | knot-6 | default | 99.4 (19.4 to 99.5) | 0.345 (-0.383 to 0.67) | 1 | 20.1 (19.8 to 99.4) | -0.338 (-0.411 to 0.187) | 1 |
| unsigned | powerdns | default | 10 (9.3 to 10.5) | -0.139 (-0.209 to -0.087) | 1 | 8.42 (8.26 to 8.63) | -0.2 (-0.202 to -0.159) | 1 |
| unsigned | powerdns | relaxed | 9.85 (7.62 to 16.9) | -0.1 (-0.134 to -0.019) | 1 | 8.2 (8.1 to 8.3) | -0.186 (-0.203 to -0.173) | 1 |
| unsigned | powerdns | tightened | 11.9 (8.25 to 12.8) | -0.038 (-0.147 to 0.057) | 1 | 8.39 (8.33 to 8.42) | -0.197 (-0.208 to -0.172) | 1 |
| unsigned | unbound | default | 8.44 (7.66 to 9.31) | -0.147 (-0.202 to -0.088) | 1 | 7.89 (7.66 to 7.91) | -0.194 (-0.205 to -0.18) | 1 |
| unsigned | unbound | relaxed | 10.7 (8.73 to 11) | -0.072 (-0.189 to 0.035) | 1 | 7.9 (7.8 to 8.03) | -0.198 (-0.204 to -0.177) | 1 |
| unsigned | unbound | tightened | 8.59 (7.18 to 14.6) | -0.143 (-0.163 to -0.123) | 1 | 7.92 (7.6 to 7.95) | -0.175 (-0.205 to -0.163) | 1 |

Loaded success is 1 in both windows for all 13 cells. The 60 s medians of Δ send CPU are equal to or
lower than the 10 s medians in every cell (for example BIND 9.18 default 13.2 vs 13.8 pp, PowerDNS
default 8.42 vs 10.0 pp), and ranges are narrower at 60 s; the 10 s CPU is more variable, consistent with
short-window sampling noise. Δ p50 is slightly more negative at 60 s. A single run per Knot unsigned
cell reaches about 99.4 pp at either window length. No cost appears to emerge when the load is
extended to 60 s; sustained capacity is not established.

Loopback versus sink (unsigned, same cells; left group 10 s sink, right group original-loopback):

| Mode | Resolver | Profile | Sink: Δ send CPU (pp) | Sink: Δ p50 (ms) | Sink: loaded success | Loopback: Δ send CPU (pp) | Loopback: Δ p50 (ms) | Loopback: loaded success |
|---|---|---|---|---|---|---|---|---|
| unsigned | bind-9.18 | default | 13.8 (13.2 to 18.2) | -0.154 (-0.192 to -0.093) | 1 | 13.2 (12.9 to 13.3) | -0.265 (-0.309 to -0.214) | 1 |
| unsigned | bind-9.18 | relaxed | 17.1 (13.9 to 27) | -0.149 (-0.233 to 0.169) | 1 | 13.1 (12.8 to 13.2) | -0.267 (-0.321 to -0.153) | 1 |
| unsigned | bind-9.18 | tightened | 14.3 (13.4 to 23.5) | -0.189 (-0.276 to -0.032) | 1 | 13 (12.2 to 13.2) | -0.275 (-0.297 to -0.179) | 1 |
| unsigned | bind-9.20 | default | 10.9 (8.43 to 11.9) | -0.163 (-0.211 to -0.085) | 1 | 10.3 (9.56 to 10.3) | -0.253 (-0.268 to -0.222) | 1 |
| unsigned | bind-9.20 | relaxed | 12.7 (9.66 to 16.2) | -0.195 (-0.258 to -0.098) | 1 | 9.99 (9.78 to 10.3) | -0.253 (-0.257 to -0.228) | 1 |
| unsigned | bind-9.20 | tightened | 11 (9.96 to 11.9) | -0.228 (-0.261 to -0.121) | 1 | 10 (9.48 to 10.1) | -0.285 (-0.304 to -0.18) | 1 |
| unsigned | knot-6 | default | 99.4 (19.4 to 99.5) | 0.345 (-0.383 to 0.67) | 1 | 20.7 (20.5 to 20.8) | -0.377 (-0.448 to -0.318) | 1 |
| unsigned | powerdns | default | 10 (9.3 to 10.5) | -0.139 (-0.209 to -0.087) | 1 | 6.2 (6.17 to 6.48) | -0.186 (-0.233 to -0.176) | 1 |
| unsigned | powerdns | relaxed | 9.85 (7.62 to 16.9) | -0.1 (-0.134 to -0.019) | 1 | 6.26 (6.21 to 6.28) | -0.219 (-0.269 to -0.191) | 1 |
| unsigned | powerdns | tightened | 11.9 (8.25 to 12.8) | -0.038 (-0.147 to 0.057) | 1 | 6.3 (6.27 to 6.35) | -0.178 (-0.213 to -0.141) | 1 |
| unsigned | unbound | default | 8.44 (7.66 to 9.31) | -0.147 (-0.202 to -0.088) | 1 | 7.3 (6.54 to 7.37) | -0.194 (-0.232 to -0.163) | 1 |
| unsigned | unbound | relaxed | 10.7 (8.73 to 11) | -0.072 (-0.189 to 0.035) | 1 | 7.13 (6.9 to 7.28) | -0.205 (-0.267 to -0.185) | 1 |
| unsigned | unbound | tightened | 8.59 (7.18 to 14.6) | -0.143 (-0.163 to -0.123) | 1 | 6.66 (6.63 to 7.3) | -0.192 (-0.22 to -0.141) | 1 |

Loaded success is 1 in all cells under both topologies. The target treatment changes where PowerDNS and
Knot send root-wildcard queries (see section 3 target queries/input) but not the legitimate-client
outcome, and CPU deltas are similar or somewhat lower under loopback (PowerDNS 6.2 vs 10.0 pp default,
Knot 20.7 vs 99.4 pp median, whose sink median reflects a saturated run set).

## 6. Hickory DNS 0.26.4 (ADR 0039)

Optional proposal extension, unsigned only, 1,000 attack QPS, 5 benign QPS, 10 s, isolated sink. The cells are
the official image `hickory` (default only; the recursor limits are compile-time constants) and lab-built
`hickory-src` variants of v0.26.4 varying only `MAX_GLUELESS_FOLLOW` (default 5, tightened 2, relaxed 20).
Official and source-built cells are never pooled. Same definitions and per-run ranges as above (median and min to max over n=5, descriptive).

| Mode | Resolver | Profile | n | Baseline success | Loaded success | Δ p50 (ms) | Δ send CPU (pp) | Upstream queries/input | Target queries/input | Capture IPv4 records/input | IPv4 byte factor |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unsigned | hickory | default | 5 | 1 | 0.78 (0.78 to 0.82) | -0.339 (-0.396 to -0.319) | 38.7 (32.6 to 40.7) | 0.424 (0.351 to 0.442) | 0.286 (0.216 to 0.294) | 0.443 (0.357 to 0.46) | 0.476 (0.388 to 0.494) |
| unsigned | hickory-src | default | 5 | 1 | 0.9 (0.68 to 1) | -0.29 (-0.372 to -0.186) | 32.5 (20 to 45.9) | 0.389 (0.208 to 0.441) | 0.219 (0.0505 to 0.289) | 0.419 (0.225 to 0.462) | 0.442 (0.237 to 0.495) |
| unsigned | hickory-src | tightened | 5 | 1 | 0.96 (0.92 to 1) | -0.344 (-0.38 to -0.23) | 23.1 (18.2 to 23.8) | 0.217 (0.117 to 0.229) | 0.153 (0.0474 to 0.164) | 0.222 (0.151 to 0.249) | 0.241 (0.146 to 0.262) |
| unsigned | hickory-src | relaxed | 0 | not measurable (see below) | | | | | | | |

Published aggregate: `data/study/processed/hickory-continuation-20261207-aggregate-e9aaed990d` (15 of 15, loaded
success is the validated expected-answer rate over 50 benign inputs; the Δ p50 is the median over the successful clients
only, so it is conditional on success). Standard figures: `docs/results/published/extensions/hickory/`.

Per-run loaded benign success (repetitions 1 to 5): official default 0.78, 0.82, 0.78, 0.78, 0.82; source default 0.68, 0.70, 0.96, 1.00, 0.90;
source tightened 0.96, 1.00, 0.96, 0.96, 0.92. Sampled resolver cgroup memory maxima (not RSS): official 545 to 757 MB, source default
171 to 756 MB, source tightened 285 to 382 MB. Because Hickory has a single worker, send-window CPU of 40 to 46 pp does not mean a
saturated core: it is the resolver-container CPU-fraction difference over the clock-aligned window.

Descriptive reading. Legitimate clients lose a measurable share of answers (timeouts) at 1,000 QPS in the official and source-default
cells; the tightened variant has the lowest median upstream amplification (0.217 against 0.389 for source default) and the least
legitimate-client loss, but the per-run ranges of tightened and default overlap on both metrics (0.117 to 0.229 against 0.208 to
0.441), so with n=5 this is a direction, not an established effect. The per-input denominator is the observed attack input count, not the count of completed
resolutions, so a lower upstream count per input can also reflect a worker that is behind; that reading is inferred and was not tested.

Official versus source default (never pooled, one build each): medians are close (upstream queries/input 0.424 and 0.389, loaded
success 0.78 and 0.90, Δ send CPU 38.7 and 32.5 pp) but the source-default ranges are much wider (0.208 to 0.441 and 0.68 to 1.00)
than the official ones (0.351 to 0.442 and 0.78 to 0.82). The earlier single-pair 1,000 QPS pilots differed in the same
way (0.2236 against 0.1578 upstream/input). The two builds share source, toolchain and feature set evidence but are different
binaries (musl/ring, official image against lab build), so equivalence is not claimed; the divergence at saturation is disclosed and
unexplained here.

### Relaxed (MAX_GLUELESS_FOLLOW 20): declared not measurable under the unchanged rules

hickory-src relaxed repetition 2 failed all three attempts (raw 20261207T184310Z-campaign-8c13b4939b, ...184430Z-campaign-c759b8fe70,
...184543Z-campaign-de56ccb90a) with "DNS traffic occurred during the candidate quiescence interval". The retained resolver capture
shows that after the candidate quiet start (about 2.26 to 2.28 s after the attack process ended) the only DNS packets were UDP
responses from the resolver to the attack client, rcode SERVFAIL, for attack-namespace names: 143, 1,575 and 314 packets, spanning
2.28 to 2.31 s, 2.92 to 4.06 s and 2.28 to 2.32 s after the attack process ended. There was no upstream query, no sink traffic and no
benign traffic. These are late replies to queries the client had already abandoned (the native two-second timeout had expired): the single
worker keeps finishing queued attack work after the native gauges and task states read idle. No adapter probe or restart runs in that window.
This confirms in practice that sampled idle gauges do not prove drain. The 1,000 QPS relaxed capacity pilot did reach quiescence once, so
the finding is: 0 of 3 campaign attempts on one planned pair were quiescent, and the cell was not tested further (three-attempt budget, ADR 0032 pattern
with this cell excluded in `scripts/continue_hickory.py`). The quiescence budget was not lengthened and no rule was changed.

Uncredited descriptive outcomes of those attempts (extracted offline with the analyzer's own client, amplification, delivery, resource
and send-window CPU functions by `scripts/hickory_uncredited.py`; **uncredited: failed quiescence, not valid repetitions**; never mixed into the
cell medians above; baseline benign success was 1.0 in all four):

| Source | Loaded success (timeouts of 50) | Δ p50 (ms, successes only) | Δ send CPU (pp) | Upstream queries/input | Sampled resolver memory max (MB) |
|---|---|---|---|---|---|
| failed attempt 1 | 0.18 (41) | +112.7 | 94.7 | 1.107 | 1,623 |
| failed attempt 2 | 0.58 (21) | -0.40 | 63.0 | 0.775 | 1,434 |
| failed attempt 3 | 0.72 (14) | -0.27 | 57.5 | 0.896 | 1,130 |
| capacity pilot (valid analysis, not a repetition) | 0.30 (35) | -0.25 | 82.2 | 0.991 | 1,503 |

The relaxed cell shows the strongest effect on the legitimate client (3 of the 4 observations, success 0.18 to 0.58) and the highest memory.

### Selection bias from excluded cells

The cells declared not measurable (here hickory-src relaxed; earlier the BIND 9.16.2 owned-signed cell and the 9.16.2 unsigned cell)
are exactly where the attack effect was strongest: the failing condition is the one in which the resolver is still working after
load stops. Excluding them biases every valid-pair summary toward less-affected conditions. The valid-cell tables above therefore must
not be read as the worst case, and no cross-cell ranking of mitigation strength is justified without the excluded cell.

### DNSSEC: owned-signed not measurable on 0.26.4

Not a campaign cell. The retained diagnostic `data/pilot/raw/20261207T183431Z-hickory-wildcard-dnssec/` (`scripts/hickory_wildcard_dnssec.py`)
shows, for the official image and the source default on the same clean signed zones, that the validated sentinel returns AD while the
namespaced wildcard name returns SERVFAIL (also with CD) and the resolver logs a Bogus nsec1 wildcard proof; the zones verify with
`dnssec-verify` and all five other resolver selections (four families) validate the same wildcard. Hickory 0.26.4 owned-signed is therefore a finding, not a
measurement; no signed pilot or campaign was run. Details and the untested upstream main fixes are in docs/resolvers/hickory.md.

### Registration and publication history (all retained)

- campaign-20261207T183958Z-4b4b67479fc9 and protocol-f0a2b22e6f19f58c79892890 were never run (no attempts): after freezing,
  `ruff format --check` flagged `experiments/protocol.py`; reformatting changed the frozen source inventory, so the protocol was refrozen
  (protocol-cbd99aa6347120e28e9bfa99) and registered again. Never mixed.
- Aggregates: `...-aggregate-4977eabb64` (the controller's own first publication, which omitted `required_pairs`, fails to load by
  design, as for BIND 9.16) and `...-aggregate-7377f07c3c` (completed aggregate whose rendering was not run in the report dependency group;
  superseded) are retained; `...-aggregate-e9aaed990d` is the verified publication.
- Attempts: 18 total, 15 valid, 3 failed, 0 invalid.

## 7. Tail latency (p95) across the extension arms

Added after the arm sections; no number above is changed. Source: the verified published aggregates only, via `scripts/tail_latency.py` (stored per-phase `valid_latency_p95_seconds`; nothing recomputed from raw data). Figure (log scale, loaded against idle baseline per cell, all arms and the study): `docs/results/published/extensions/tail-latency/tail-latency-p95.{pdf,svg,png}` with a hashed manifest.

Reading rules:

- (a) p95 is conditional on successful answers. Timeouts are excluded and appear only in the success rate, so the two must be read together: a low p95 with falling success hides the lost answers.
- (b) With about 50 answers per phase (300 in the 60 s arm) the p95 is roughly the third-slowest answer: descriptive, not robust. Medians over n=5 with min to max ranges, no tests.
- ADR0025: p95 only with at least 20 successes. All valid cells met it (minimum 30 successes per phase, BIND 9.16.6 signed; Hickory minimum 34), so no valid-cell p95 is missing.
- Milliseconds; Δ p95 is loaded minus matched idle baseline per run.

### Knot source variants

| Mode | Resolver | Profile | Runs | Baseline p95 (ms) | Loaded p95 (ms) | Δ p95 (ms) | Loaded success | Min successes/phase |
|---|---|---|---|---|---|---|---|---|
| owned-signed | knot-6-src | default | 5 | 0.544 (0.512 to 0.747) | 0.322 (0.249 to 0.379) | -0.222 (-0.488 to -0.133) | 1 | 50 |
| owned-signed | knot-6-src | relaxed | 5 | 0.506 (0.477 to 0.541) | 0.253 (0.247 to 0.432) | -0.245 (-0.294 to -0.099) | 1 | 50 |
| owned-signed | knot-6-src | tightened | 5 | 0.572 (0.518 to 0.685) | 0.448 (0.256 to 0.541) | -0.237 (-0.316 to 0.006) | 1 | 50 |
| unsigned | knot-6-src | default | 5 | 1.32 (1.18 to 2.61) | 0.999 (0.826 to 3.15) | -0.36 (-1.61 to 1.94) | 1 | 50 |
| unsigned | knot-6-src | relaxed | 5 | 1.32 (1.21 to 1.69) | 2.95 (1.04 to 4.6) | 1.36 (-0.164 to 2.91) | 1 | 50 |
| unsigned | knot-6-src | tightened | 5 | 1.3 (1.21 to 2.22) | 1.98 (0.819 to 2.67) | -0.19 (-0.411 to 1.46) | 1 | 50 |

### BIND 9.16 controls

| Mode | Resolver | Profile | Runs | Baseline p95 (ms) | Loaded p95 (ms) | Δ p95 (ms) | Loaded success | Min successes/phase |
|---|---|---|---|---|---|---|---|---|
| owned-signed | bind-9.16.33 | default | 5 | 3.07 (2.9 to 3.36) | 3.19 (2.59 to 5.26) | 0.294 (-0.771 to 2.2) | 1 | 50 |
| owned-signed | bind-9.16.6 | default | 5 | 3.46 (3.09 to 5.3) | 1901 (1786 to 1960) | 1896 (1783 to 1954) | 0.78 (0.6 to 0.98) | 30 |
| unsigned | bind-9.16.33 | default | 5 | 2.03 (1.85 to 2.47) | 2.41 (1.91 to 4.79) | 0.492 (-0.059 to 2.76) | 1 | 50 |
| unsigned | bind-9.16.6 | default | 5 | 2.32 (2.01 to 3.14) | 1833 (1614 to 1993) | 1831 (1612 to 1991) | 0.84 (0.72 to 0.98) | 36 |

### Original loopback

| Mode | Resolver | Profile | Runs | Baseline p95 (ms) | Loaded p95 (ms) | Δ p95 (ms) | Loaded success | Min successes/phase |
|---|---|---|---|---|---|---|---|---|
| unsigned | bind-9.18 | default | 5 | 1.07 (1.01 to 1.49) | 1.14 (0.866 to 1.6) | 0.127 (-0.628 to 0.527) | 1 | 50 |
| unsigned | bind-9.18 | relaxed | 5 | 1.26 (1.15 to 2.1) | 1.14 (0.957 to 2.03) | -0.304 (-0.963 to 0.878) | 1 | 50 |
| unsigned | bind-9.18 | tightened | 5 | 1.35 (1.05 to 2.05) | 1.14 (0.988 to 2.18) | 0.086 (-0.916 to 1.1) | 1 | 50 |
| unsigned | bind-9.20 | default | 5 | 1.04 (0.931 to 1.41) | 0.811 (0.66 to 1.98) | -0.231 (-0.287 to 0.563) | 1 | 50 |
| unsigned | bind-9.20 | relaxed | 5 | 0.993 (0.894 to 1.45) | 1.99 (0.712 to 4.34) | 0.905 (-0.182 to 3.35) | 1 | 50 |
| unsigned | bind-9.20 | tightened | 5 | 1.03 (0.914 to 1.24) | 0.673 (0.653 to 0.957) | -0.359 (-0.575 to -0.025) | 1 | 50 |
| unsigned | knot-6 | default | 5 | 1.21 (1.15 to 2.45) | 1.25 (0.922 to 1.39) | 0.04 (-1.52 to 0.205) | 1 | 50 |
| unsigned | powerdns | default | 5 | 0.987 (0.935 to 1.76) | 0.724 (0.656 to 1.3) | -0.331 (-0.989 to 0.327) | 1 | 50 |
| unsigned | powerdns | relaxed | 5 | 0.97 (0.87 to 1.24) | 1.45 (0.657 to 21.3) | 0.293 (-0.28 to 20.4) | 1 | 50 |
| unsigned | powerdns | tightened | 5 | 1.07 (0.935 to 2.85) | 0.898 (0.736 to 2.79) | -0.096 (-2.11 to 1.72) | 1 | 50 |
| unsigned | unbound | default | 5 | 0.792 (0.728 to 1.01) | 0.865 (0.656 to 1.74) | 0.073 (-0.353 to 1.01) | 1 | 50 |
| unsigned | unbound | relaxed | 5 | 0.891 (0.838 to 0.966) | 0.608 (0.561 to 1.53) | -0.249 (-0.358 to 0.693) | 1 | 50 |
| unsigned | unbound | tightened | 5 | 0.82 (0.766 to 0.885) | 0.715 (0.534 to 2.29) | -0.105 (-0.313 to 1.52) | 1 | 50 |

### 60 s sensitivity

| Mode | Resolver | Profile | Runs | Baseline p95 (ms) | Loaded p95 (ms) | Δ p95 (ms) | Loaded success | Min successes/phase |
|---|---|---|---|---|---|---|---|---|
| unsigned | bind-9.18 | default | 5 | 1.13 (1.07 to 1.2) | 1.14 (1.05 to 2) | -0.032 (-0.081 to 0.933) | 1 | 300 |
| unsigned | bind-9.18 | relaxed | 5 | 1.11 (1.03 to 1.14) | 1.46 (1.17 to 1.87) | 0.432 (0.062 to 0.734) | 1 | 300 |
| unsigned | bind-9.18 | tightened | 5 | 1.04 (1.04 to 1.09) | 1.88 (0.869 to 2.32) | 0.844 (-0.204 to 1.27) | 1 | 300 |
| unsigned | bind-9.20 | default | 5 | 1.05 (0.998 to 1.09) | 0.715 (0.689 to 1.33) | -0.304 (-0.371 to 0.284) | 1 | 300 |
| unsigned | bind-9.20 | relaxed | 5 | 1.03 (0.994 to 1.09) | 0.724 (0.708 to 0.773) | -0.298 (-0.379 to -0.224) | 1 | 300 |
| unsigned | bind-9.20 | tightened | 5 | 1.01 (0.964 to 1.08) | 0.898 (0.723 to 2.69) | -0.144 (-0.355 to 1.73) | 1 | 300 |
| unsigned | knot-6 | default | 5 | 1.23 (1.21 to 1.25) | 0.932 (0.833 to 3.28) | -0.308 (-0.395 to 2.04) | 1 | 300 |
| unsigned | powerdns | default | 5 | 0.985 (0.898 to 1.05) | 0.847 (0.769 to 0.931) | -0.178 (-0.216 to -0.026) | 1 | 300 |
| unsigned | powerdns | relaxed | 5 | 0.943 (0.925 to 0.957) | 0.748 (0.727 to 0.999) | -0.195 (-0.222 to 0.074) | 1 | 300 |
| unsigned | powerdns | tightened | 5 | 0.98 (0.917 to 1.14) | 0.769 (0.743 to 0.815) | -0.211 (-0.327 to -0.174) | 1 | 300 |
| unsigned | unbound | default | 5 | 0.846 (0.792 to 0.869) | 0.663 (0.572 to 0.722) | -0.206 (-0.274 to -0.117) | 1 | 300 |
| unsigned | unbound | relaxed | 5 | 0.853 (0.801 to 0.857) | 0.646 (0.572 to 0.73) | -0.211 (-0.232 to -0.113) | 1 | 300 |
| unsigned | unbound | tightened | 5 | 0.842 (0.795 to 0.846) | 0.814 (0.62 to 0.934) | -0.03 (-0.226 to 0.139) | 1 | 300 |

### Hickory DNS (official and source cells never pooled)

| Mode | Resolver | Profile | Runs | Baseline p95 (ms) | Loaded p95 (ms) | Δ p95 (ms) | Loaded success | Min successes/phase |
|---|---|---|---|---|---|---|---|---|
| unsigned | hickory | default | 5 | 1.4 (1.29 to 1.53) | 1168 (191 to 1799) | 1167 (189 to 1797) | 0.78 (0.78 to 0.82) | 39 |
| unsigned | hickory-src | default | 5 | 1.38 (1.3 to 1.71) | 583 (108 to 1575) | 581 (106 to 1574) | 0.9 (0.68 to 1) | 34 |
| unsigned | hickory-src | tightened | 5 | 1.5 (1.23 to 2.19) | 958 (600 to 1059) | 956 (598 to 1057) | 0.96 (0.92 to 1) | 46 |

Hickory per-run loaded p95 in ms (successful answers in that loaded phase), repetitions 1 to 5: official default 710 (39), 1,168 (41), 1,675 (39), 1,799 (39), 191 (41); source default 108 (34), 583 (35), 864 (48), 227 (50), 1,575 (45); source tightened 665 (48), 600 (50), 1,018 (48), 958 (48), 1,059 (46).

Uncredited relaxed attempts (failed quiescence, not valid repetitions; never mixed into cell values; baseline p95 1.3 to 2.1 ms with 50 answers each): attempt 2 loaded p95 1,021 ms from 29 answers (success 0.58) and attempt 3 1,700 ms from 36 answers (success 0.72) pass the 20-answer rule. Attempt 1 (9 answers) and the capacity pilot (15 answers) fall below it, so their p95 is missing by rule. Source: `docs/results/published/extensions/hickory/uncredited-relaxed-attempts.json`.

### Isolated spikes (run ids)

Current families (loaded p95 of one run): PowerDNS relaxed owned-signed 131 ms (`20261206T192046Z-signed-campaign-2d1a21d4a5`, study) and unsigned 107 ms (`20261206T192528Z-campaign-4eb98f3cc5`); PowerDNS relaxed in original loopback 21.3 ms (`20261207T054347Z-campaign-af3d65cdf3`); Knot unsigned default 24.1 ms (`20261206T164117Z-campaign-85cd468d11`, study); BIND 9.18 relaxed 16.7 ms (`20261206T182721Z-campaign-88249091d7`). None of these shift the cell median beyond a few milliseconds.

### Cost interpretation

The current families (BIND 9.18/9.20, Unbound, PowerDNS, Knot, including the Knot source variants and the loopback and 60 s arms) keep the median loaded p95 at a few milliseconds with loaded success 1, apart from the isolated spikes above. Two cases carry real tail and timeout cost: BIND 9.16.6 (unsigned loaded p95 1.83 s, range 1.61 to 1.99 s, success 0.84; owned-signed about 1.9 s, success 0.78, against a baseline of 2 to 3.5 ms) and Hickory (loaded p95 about 0.6 to 1.2 s in the medians, up to 1.8 s in single runs, against a baseline of about 1.4 ms, with success 0.78 to 0.96), while the Hickory median latency of the successes falls. These p95 values lie close to the 2 s client deadline, so the p95 of the successes is bounded by it; the cost shows mostly in the success rate. BIND 9.16.33 stays at a few ms. The excluded not-measurable cells (BIND 9.16.2, Hickory relaxed) are where the effect is strongest, so this comparison understates the worst case.

## Figures

Rendered with the existing renderer from the verified aggregates, real data only, under
`docs/results/published/extensions/`: per-arm standard report and figure sets in `knot/`, `bind916/`,
`loopback/`, `sixty/` and `hickory/` (each with the renderer's own manifest), and combined per-run figures in
`combined/` (`knot-variant-sweep`, `bind916-vs-current-defaults`, `sixty-vs-ten-second`, each as
PDF/SVG/PNG, with `manifest.json` listing input aggregates and file hashes; generated by
`scripts/extension_figures.py`, tables by `scripts/extension_tables.py`). The 9.16.2 point in the
bind916 figure is the single pair described above.

## 5. Limits that apply to every arm

Short bounded windows, sampled quiescence rather than proven drain, singleton cores on a VM rather than
bare metal, namespace-tagged subsets rather than complete wire amplification, resolver settings with
different semantics, and (loopback) self-directed targets. Native pairs ran strictly serialized.

## Aggregate verification (integration branch)

The package build (`make build`: sdist and wheel) succeeded. Every published aggregate was reloaded with `load_aggregate` on the integration code: main 130, continuation
130, Knot source variants 30 of 30 (re-aggregated from offline re-analysis of the 30 immutable raw pairs with the
current parser: `...-700249ffd8e1-aggregate-7d0ef97951`), BIND 9.16 20 of 20 (excluded cell disclosed),
original-loopback 65 of 65 and 60 s sensitivity 65 of 65 all verify. The failed first BIND 9.16 publication
(`...-aggregate-f69d54e44d`) is retained and fails to load by design.

The Hickory aggregate (`hickory-continuation-20261207-aggregate-e9aaed990d`, 15 of 15 measurable pairs) also reloads with `load_aggregate`. Its JSON, CSV and the uncredited extraction of the failed relaxed attempts are copied to `docs/results/published/extensions/hickory/` (`aggregate.json`, `pairs.csv`, `uncredited-relaxed-attempts.json`).
