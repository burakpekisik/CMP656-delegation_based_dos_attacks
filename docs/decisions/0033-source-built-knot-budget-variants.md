# ADR 0033: Controlled source-built Knot budget variants

Status: accepted for the extension arm; supersedes only the "do not recompile" clause of
[ADR 0023](0023-default-only-knot-intervention.md). The frozen 130-pair study is unchanged.

## Context

The proposal requires default/tightened/relaxed limits per resolver. The official image reports
worker 6.5.1.dev1+80609f, a CZ.NIC packaging dev build whose commit is not resolvable in the
GitHub mirror or GitLab branches (verified 2026-12-07). The stable tag v6.5.1 is
dc7030fd6bf93e22feb52f8956477f8c55626441 and defines `KR_ITER_LIMIT 100` in lib/defines.h,
enforced per request in daemon/worker.c. No verified manager setting exposes it.

## Decision

Build lab-only workers from the v6.5.1 tag with `lab/knot/Dockerfile`, using the pinned official
image as runtime base and replacing kresd, libkres and kres modules. Variants: `source-default`
(unmodified, KR_ITER_LIMIT 100), tightened 50 (0.5x), relaxed 400 (4x), mirroring the
Unbound/PowerDNS ratios. Meson options reproduce the package's trust-anchor/hints behaviour
(`managed_ta=disabled`, `keyfile_default=/usr/share/dns/root.key`, `root_hints=/usr/share/dns/root.hints`).
These are lab builds, not factory binaries and not the dev1+80609f worker. Tightened/relaxed are
compared against source-default, never against the official-image `knot-6` cells. A new resolver
id (`knot-6-src`) carries them; `knot-6` and the frozen protocol are untouched. Binary sha256,
`kresd --version` and build logs are recorded as provenance.

## Consequences

Another guard may dominate at 1,500-NS referrals; pilots must report whether KR_ITER_LIMIT binds
before collection. If it never binds, `KR_COUNT_NO_NSADDR_LIMIT` (5 -> 2/20) is the documented
second knob, decided with pilot evidence first.
