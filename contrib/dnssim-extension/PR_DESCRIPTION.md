# Draft pull request: add a pinned, additive extension directory

Status: DRAFT, not submitted. Do not open before the maintainer agrees on licensing (see
`LICENSE-NOTE.md`).

## Summary

Adds an `extension/` directory (no existing file is changed) that documents the pinned images and
source revision behind a 2026 cross-version/cross-implementation re-measurement of delegation-based
amplification, and a Dockerfile that builds Knot Resolver v6.5.1 with a compile-time NS-address budget
(`KR_COUNT_NO_NSADDR_LIMIT`) of 2, 5 or 20.

## Motivation

The testbed reproduces the NRDelegation attack on BIND 9.16 variants. The extension records how the
same workload behaves on current BIND, Unbound, Knot Resolver and PowerDNS Recursor, with the
original query/zone files preserved and fresh namespaces per run.

## Testing

The harness repository records 130 main-study pairs plus extension arms; every attempt, including
failed and invalid ones, is retained with raw captures. Nothing in this PR executes DNS traffic.

## Notes for the maintainer

No original file is modified. Licensing is unresolved upstream (no license file).
