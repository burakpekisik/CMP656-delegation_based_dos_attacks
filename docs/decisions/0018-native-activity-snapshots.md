# ADR 0018: Observe native pending-work gauges without declaring complete drain

Status: accepted for implementation on 2026-12-05 under the owner's continuation authorization.

## Context

The proposal requires cache isolation and reproducible paired measurements. A cache-reset
acknowledgement or fixed post-generator sleep cannot establish that native recursive work ended.
Resolvers expose different client, fetch, request-state and background-task gauges; a common numeric
counter would hide these differences. Control helpers also consume resolver-container CPU.

## Decision

Record native activity after the final observing cache reset, before collectors start, and again
after workload collectors stop. Retain exact commands, raw outputs, hashes and RPC time brackets.
Require complete native formats and single-worker identity/coverage. Query Knot's native worker
control socket for its actual concurrency gauge, without changing lazy monitoring or protection
settings. Missing evidence fails the phase and preserves attempted commands and cleanup.

Keep native names/version differences and sampled zeros explicit. No snapshot certifies full drain;
stable repeated-state observations, queue coverage, endpoint capture and polling overhead remain
separate future work. The [activity guide](../experiments/native-activity.md) records definitions,
source references, runtime discovery and source/binary provenance limits.
