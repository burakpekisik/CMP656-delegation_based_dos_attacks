# ADR 0023: Keep Knot as an explicit default-only intervention comparison

Status: accepted scope refinement; full campaign parameters remain draft.

## Context and evidence

The proposal prioritizes legitimate-client mitigation cost across default/tightened/relaxed limits,
requires Knot Resolver 6 in the cross-implementation comparison, and permits scope refinement as
work progresses (section 3). The pinned native manager schema exposes no verified adjustable
outgoing-query budget suitable for the intended sweep. Current adapters therefore support only
Knot's default profile and reject the other two before lab startup.

The stable 6.5.1 reference source defines `KR_ITER_LIMIT` and `KR_TIMEOUT_LIMIT` in
[lib/defines.h](https://raw.githubusercontent.com/CZ-NIC/knot-resolver/dc7030fd6bf93e22feb52f8956477f8c55626441/lib/defines.h),
with enforcement in
[worker.c](https://raw.githubusercontent.com/CZ-NIC/knot-resolver/dc7030fd6bf93e22feb52f8956477f8c55626441/daemon/worker.c).
These are compile-time work guards, not a verified management setting or a count equivalent to
another resolver's outgoing-query budget. This source review is reference evidence, not proof of
the exact suffixed worker's source revision. The official pinned image reports manager **6.5.1**
and worker **6.5.1.dev1+80609f**; preserve both identities, the image digest and unknown build fields.
No claim that all possible native interfaces have been exhaustively ruled out follows.

## Decision

Keep Knot's required default comparison in each supported DNSSEC/target treatment. Measure its
loaded-versus-baseline legitimate-client outcomes, amplification and resources, while labeling its
budget sweep unavailable. Run the three native budget profiles for BIND 9.18, BIND 9.20, Unbound
and PowerDNS. Equal numeric settings do not imply equal protections. Do not substitute UDP response
rate limiting, alter no-RD refusal or recompile an unverified worker source to manufacture a sweep.

The existing planner retains both unsupported Knot cells and their repetitions as capability gaps.
They are neither failed measurements nor zero-cost/zero-amplification observations. For one attack
rate and one treatment arm, the supported matrix has thirteen resolver/profile cells: twelve sweep
cells plus default Knot. At five repetitions this requires **65 completed pairs / 130 phases**.
Two DNSSEC arms would require 130 pairs / 260 phases, before additional rates/target controls.
A diagnostic pair is not one of these campaign repetitions.

## Consequences and limits

The literal three-profile ambition remains incomplete for Knot and must be disclosed in reporting.
The main native-budget trade-off is estimable for four selections, and default behavior remains
comparable across all five selections. Knot's distinct-name NSEC capability check does not replace
a budget intervention or establish attack protection. Signed measured-run integration, calibration,
version/target freeze and actual repeated measurement remain necessary before any efficacy claim.
Reopen this decision if a suitable native setting is verified against the exact pinned build; add
capability/configuration evidence and fresh calibration before introducing another profile.
