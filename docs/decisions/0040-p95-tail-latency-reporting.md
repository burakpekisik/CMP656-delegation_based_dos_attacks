# ADR 0040: Report p95 tail latency beside the median

- Status: accepted reporting extension (2026-12-07); no new measurement
- Related: [ADR 0025](0025-evidence-bound-short-window-protocol.md), [ADR 0030](0030-paired-run-aggregation-and-explicit-missingness.md), [ADR 0015](0015-valid-client-observations.md)

## Context

The published results reported only the median successful-answer latency difference (delta p50). The
archived aggregates already store, per phase, `valid_latency_p95_seconds`, its status and the number of
successful samples (ADR 0030 defined the descriptive nearest-rank p95 and the 20-success minimum, ADR 0025
set the rule that tails are descriptive only). The Hickory arm (ADR 0039) showed the gap: its median fell
under load while its p95 rose from about 1.3 ms to 0.1 to 1.8 s and answers timed out. A median alone
therefore hid the legitimate-client cost that the proposal's central question asks about (proposal
section 3: benign latency relative to the idle baseline).

## Decision

- Report the p95 of successful answers per cell (baseline, loaded and per-run delta, median with min to max over runs)
  from the verified published aggregates only, with `scripts/tail_latency.py`. Nothing is recomputed from raw data.
- Keep the ADR 0025/0030 rule: a nearest-rank p95 is descriptive and exists only with at least 20 successful
  answers in the phase; otherwise it is left missing and the reason stated. No p99 claim.
- p95 is conditional on successful answers. Timeouts are excluded from the latency sample and appear only in the success
  rate; the two must be read together. With about 50 answers per phase (300 in the 60 s arm) the p95 is roughly the
  third-slowest answer, so it is descriptive and not robust.
- Isolated spikes are listed with their raw run ids rather than averaged away. The existing p50 tables and numbers are not altered;
  the p95 appears in separate sections and a portable log-scale figure.

## Why now

The owner approved closing the reporting gap after the Hickory and BIND 9.16.6 results showed tail and timeout cost that
the median hides; the data already existed, so no lab run was needed.

## Limits

p95 near the 2 s native client deadline is bounded by it, so for those cells the cost shows mostly in the success rate.
Excluded not-measurable cells remain excluded; see [ADR 0041](0041-uncredited-extraction-and-selection-bias.md).
