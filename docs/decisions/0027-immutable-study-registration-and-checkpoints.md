# ADR 0027: Separate immutable campaign control from raw measured archives

- Status: accepted registration/checkpoint foundation; native dispatch integration follows
- Date: 2026-12-06

## Context

Proposal section3 needs at least five actual paired observations per configuration with controlled
ordering, fresh names/cache state and preserved measurements. Multi-hour execution can be
interrupted, while separate checkouts share the same Docker lab. A released controller lock does
not prove its native children stopped, and pilot results are not scientific repetitions.

## Decision

Register frozen protocols, plans and seeded combined-arm schedules separately under study campaign
control storage. Keep unsupported Knot units explicit. Preserve baseline/load adjacency and stable
condition order across resume. Publish registration last after source/protocol revalidation.

Use immutable hash-chained event files with atomic no-overwrite publication and file/directory
fsync. Retain unpublished parts as diagnostics. Hold campaign and common-Git-repository lab locks.
Allocate fresh namespace/raw identities before native dispatch. Resolve an interrupted attempt and
verify scoped cleanup before advancing; retry the same planned pair with fresh identities. Limit
attempts to three per planned pair and retain every rejection. Only matching completed current-
protocol study evidence can count valid. Use journal status for progress; independently validate
all measured archives again when publishing aggregate results.

## Consequences

Control history remains reviewable without mutating completed raw archives or silently reordering
conditions. Registration and status operate without DNS. Native execution/recovery and actual
minimum repetitions remain necessary. Source changes stale existing registrations; code fixes
cannot silently relabel an old campaign under a new implementation. Synthetic checkpoint tests
do not create measurement results or campaign-completion claims.
