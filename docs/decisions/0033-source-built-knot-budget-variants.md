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

## Amendment 2026-12-07: KR_ITER_LIMIT was not binding; second knob adopted before collection

The twelve capacity pilots of the `KR_ITER_LIMIT` 50/100/400 builds showed identical tagged upstream
behavior across profiles at 25 QPS (about 5.8 tagged upstream queries and 1,300 root packets per 250
attack inputs, i.e. about 5.2 per input) and no separable difference at 1,000 QPS, where the
single worker mostly saturates. This points to another guard dominating, most plausibly
`KR_COUNT_NO_NSADDR_LIMIT` (5). The reviewer decided, before any scientific collection, to use the
pre-declared fallback: the collected extension resolver `knot-6-src` now varies only
`KR_COUNT_NO_NSADDR_LIMIT` (default 5, tightened 2, relaxed 20) with `KR_ITER_LIMIT` left at 100.
The guard lives in `lib/selection_iter.c` (`iter_choose_transport`, compiled into libkres), so the
variants differ in libkres and the objdump check verifies the compare immediate there.

The `KR_ITER_LIMIT` variants are preserved as `knot-6-iter` (pilot-only, never collected). Their
twelve pilots were recorded under the earlier resolver id `knot-6-src`/profiles tightened and
relaxed (commit 2b198fc era); that mapping is: old `knot-6-src` = current `knot-6-iter`. Archived
raw and processed pilot evidence is unchanged. If the 25-QPS pilots of the new knob also show no
movement, the arm is reported budget-insensitive and still collected as declared; no further knob
will be searched.
