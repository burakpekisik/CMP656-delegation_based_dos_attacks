# ADR 0008 — Proposal-aligned paired experiment planning

Status: accepted for scheduling infrastructure, 2026-12-05.

## Context

All required families now have functional default adapters, but the proposal's measured-run engine
is not implemented. Its baseline pairing, repetitions and per-run names must survive matrix expansion.
Knot's non-default intervention and validating DNSSEC baselines remain unresolved; a planner must
expose those gaps instead of dropping configurations or claiming that a campaign is ready.

## Decision

Add a side-effect-free `experiment plan` CLI and typed TOML loader under the existing Python package.
Use the existing study seed and minimum-five repetition rule. Schedule one adjacent idle/loaded pair
for every resolver/profile/rate/repetition cell. Order pairs by a seeded SHA-256 key over canonical
JSON, preserving baseline-before-load ordering. Save the actual order in the printed plan.

Allocate a fresh UUID plan identity and distinct run/stream namespace tokens for every phase.
Record immutable image/source pins, native profile values and input hashes. These are intended
inputs; the future executor must separately observe running versions/settings and resource placement.

Keep absent calibration values null, unsupported profiles in the matrix, and incomplete proposal
coverage explicit. The initial checked-in draft specifies no rates or durations. Always label this
output planned and non-executable until workload adaptation, affinity, collectors, lifecycle and
protocol gaps are implemented and verified. No Docker calls or raw-evidence writes belong here.

## Consequences

The common engine has a tested scheduling foundation, not a measured-run implementation. Five planned
repetitions are not five completed experiments. Namespace allocation is not complete unique-query
generation; the original dnssim scripts and matching zones still need adaptation. Source hashes and
planned cache-reset requirements cannot replace actual runtime evidence.

After every meaningful change, compare the result with the original proposal and maintain the
[compliance map](../planning/proposal-compliance.md) and local checkpoint log. See
[planner documentation](../experiments/planning.md) for commands, format and remaining limitations.

## Amendment 2026-12-07 (retrospective): why the baseline precedes the load

This reason was NOT written in this ADR when it was accepted on 2026-12-05; it is recorded now at the reviewer's decision.
The idle baseline runs before the loaded phase so that attack after-effects cannot contaminate the reference phase. Fresh
namespaces, the native cache reset and its proof, and bounded quiescence do not remove every after-effect: pending or backlog work,
name-server and infrastructure caches, memory growth, connection state, and CPU-frequency or scheduler state can survive them.
Direct evidence from this project that load leaves such effects: the post-load backlog of Hickory source relaxed (late SERVFAIL replies
after the quiescence candidate, ADR 0039) and of BIND 9.16.2 (ADR 0036).

Cost: the order is not counterbalanced. Time and order effects (warm-up, scheduler drift) can therefore bias the loaded-minus-baseline
difference. This is already disclosed as the likely reason for the small negative delta p50 seen in most cells; no experiment here separates
an order effect from a real effect.
