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

## Pilot outcomes (2026-12-07)

Smoke checks (benign, cache reset proof) passed for all three versions. `named -C` is rejected by
9.16.2 and 9.16.6, so their built-in defaults are recorded as `default-not-observable`; 9.16.33
reports `max-recursion-queries 100`. Capacity pilots (25 and 1,000 attack QPS, five benign QPS):
- 9.16.33 unsigned and owned-signed pairs completed and were analyzed (delivery, calibration,
  quiescence, DNSSEC passed; no benign timeouts).
- 9.16.6 unsigned pairs completed (benign timeouts 4/50 at 25 QPS, 11/50 at 1,000 QPS). Both signed
  9.16.6 attempts failed client validation.
- 9.16.2 failed all four attempts: at 25 QPS the benign client observed ICMP packets (late replies
  after the two-second deadline), which the existing client validator rejects as non-UDP peer
  traffic; at 1,000 QPS the resolver stopped answering bounded `rndc status` within three seconds.
Failed attempts stay retained as failed pilot evidence. The validator was not relaxed: treating
late-reply ICMP as a benign-client timeout would be a methodology change needing its own decision.
Activity snapshots, archived DNSSEC verification and rndc paths were generalized for 9.16 without
touching 9.18/9.20 behavior. A separate protocol arm for these controls is not implemented yet.
