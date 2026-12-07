# ADR 0038: 60 s multi-pass sensitivity arm

Status: accepted (2026-12-07)

## Decision

The `sixty-second-sensitivity` arm repeats the 13 supported unsigned native cells (isolated sink,
1,000 attack QPS, 5 benign QPS) with a 60 s send window and five repetitions (65 pairs). The
original attack file holds 10,000 rows (a single 10 s pass at 1,000 QPS), so a window of 60,000
inputs is built as six passes of the unmodified rows. Each pass uses its own fresh namespace
(`a-<run>-p<k>`, `b-<run>-p<k>`), including its own NS target TLDs, so no pass can hit the cache
entries of another. The frozen 10 s study and its recipes are untouched.

- An explicit `workload.passes` (1..6) parameter is required for any window beyond the original
  rows; `stream_limit` rejects longer windows or higher rates without it. The plan only records
  `passes` when it exceeds one, so earlier plans, recipes and protocol hashes are unchanged.
- Benign traffic (5 QPS x 60 s = 300 rows) is the first 300 original rows split evenly into the same
  per-pass namespaces; each namespace keeps its own wildcard A212.
- Tagging: the analyzer's namespace scope accepts the `-p<k>` suffix; other names stay untagged.
- The capture watchdog grows with the window (`max(90, duration + 60)` seconds); shorter windows
  keep the historical 90 s guard.
- Quiescence, drain, headroom and delivery criteria are not weakened.

## Limits

A 60 s window is still a bounded run, not sustained capacity. Raw evidence is about six times larger
per attempt; disk headroom was checked before collection.
