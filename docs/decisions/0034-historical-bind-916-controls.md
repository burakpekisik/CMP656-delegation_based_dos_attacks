# ADR 0034: Historical BIND 9.16 reproduction controls are default-only

Status: accepted for the extension arm; the frozen study is unchanged.

## Context

The project requires the original dnssim BIND 9.16.2, 9.16.6 and 9.16.33 variants as historical
reproduction controls. They ship inside the pinned `shanist/dnssim` image (Ubuntu 18.04): 9.16.6 is
installed under `/usr/local`, while 9.16.2 and 9.16.33 are built trees under `/env/bind9_16_*`.
Their limit settings differ from the 9.18/9.20 sweep: `max-recursion-queries` appeared in later
9.16 releases (the NXNSAttack fix), so older builds may not know the setting at all.

## Decision

Add resolver ids `bind-9.16.2`, `bind-9.16.6` and `bind-9.16.33` with the default profile only.
A dedicated adapter uses explicit binary paths and proves each binary with `named -V`; it records
`named -C` defaults and the canonical config, and marks absent limit names as `absent-in-binary`
rather than inventing values. No tightened/relaxed profile is defined: these are reproduction
controls of the historical behavior, not a mitigation sweep, and equal numbers across versions
would not mean equal protections. They stay outside `STUDY_RESOLVERS` and the frozen 26-cell study;
pilots use separate `delegation-bind916-*` recipes. Collection needs a separate protocol arm.

## Consequences

Cells are per version, default profile, per DNSSEC arm that is verified. Results are compared with
the 9.18/9.20 data only descriptively. The signed arm is included only where owned-anchor validation
is proven natively without changing the methodology.
