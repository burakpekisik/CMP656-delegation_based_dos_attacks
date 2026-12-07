# ADR 0041: Uncredited descriptive extraction and selection-bias disclosure

- Status: accepted policy (2026-12-07), applied first to the Hickory relaxed cell ([ADR 0039](0039-hickory-dns-extension.md))
- Related: [ADR 0032](0032-finite-study-continuation-batches.md), [ADR 0036](0036-bind-916-controls-arm-composition.md), [ADR 0030](0030-paired-run-aggregation-and-explicit-missingness.md)

## Context

A cell can be declared not measurable under the unchanged validity rules when a planned pair exhausts its three
attempts on the same rejection (BIND 9.16.2: ADR 0036; Hickory source relaxed: late resolver SERVFAIL replies after
the candidate quiescence start). Dropping such a cell silently would hide the condition in which the attack effect is
strongest. Crediting its failed attempts would break the validity rules that make repetitions comparable.

## Decision

- Failed or rejected attempts of a not-measurable cell are never valid repetitions and never enter cell medians or ranges.
- Their retained raw evidence may be summarized offline for description only, with the same measurement functions
  and metric definitions as valid analyses where the evidence supports them (`scripts/hickory_uncredited.py` for Hickory).
  Every such row is labelled "uncredited: failed quiescence, not valid repetitions"; values the rules cannot support
  (for example p95 with fewer than 20 successes, ADR 0040) stay missing.
- Every results document that excludes a cell states the selection bias: the excluded cells are where the effect is
  strongest, so valid-pair summaries are biased toward less-affected conditions and no cross-cell ranking of
  mitigation strength is justified without them.
- The declaration needs the failing evidence (for Hickory the retained capture analysis), disclosure of any contrary
  evidence (the relaxed 1,000 QPS pilot reached quiescence once) and an unchanged quiescence budget. A budget change would
  need a pre-declared, uniformly applied rule and the owner's approval.
