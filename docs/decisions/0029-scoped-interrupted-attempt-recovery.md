# ADR 0029: Recover registered attempts without rewriting their raw evidence

- Status: accepted implementation; native interruption exercise remains pending
- Date: 2026-12-06

## Context

Long repeated measurements can lose their coordinator before cleanup or journal publication.
A released lock is insufficient evidence that native streams, captures or helper containers stopped.
Proposal section3 requires fresh run names, preserved measurements and actual repetitions.

## Decision

Provide an explicit `campaign recover` action under the same campaign/common-lab locks and
current frozen registration gates. Resolve one active attempt, or one completed attempt with
unverified cleanup. Discover only its two allocated Compose project labels. Inspect full Docker
IDs, exact native configuration-path labels, internal network/subnet and all attached endpoints
before deleting any candidate. Invoke Docker on inspected IDs; never execute archived Compose
files during recovery. Reject foreign or ambiguous ownership and retain the diagnostic.

Include signing helpers only when their exact private bind path belongs to one of these raw phases,
their image is pinned and networking is disabled. Include affinity helpers only when they share
one of the owned native PID namespaces with the expected image and disabled networking.
Unattributable standalone/foreign helpers stay untouched. Verify absence independently after
removal. Do not remove images, volumes, unrelated containers or unrelated networks.

Publish a new processed recovery report with command evidence and the resulting raw inventory;
fsync files and directory with a completion manifest last. Preserve partial raw files as partial.
Reanalyze an interrupted completed archive through normal study validation. Keep its valid/invalid
classification and normal journal credit checks; incomplete/unusable evidence becomes failed.
For an already finished unclean attempt, append a separate hashed cleanup confirmation rather
than modifying earlier outcome events. Revalidate its recovery publication when reading progress.

## Consequences

Recovery does not resume a stream inside an old namespace or manufacture a completed phase.
The next dispatch retries the same planned pair with a fresh identity and remaining attempt budget.
Failed cleanup keeps dispatch blocked. Existing source changes still stale prospective registrations.
Synthetic lifecycle tests cover ownership, partial evidence, cleanup failures, invalidity and proof
mutation. They do not establish native interruption recovery or complete scientific repetitions.
