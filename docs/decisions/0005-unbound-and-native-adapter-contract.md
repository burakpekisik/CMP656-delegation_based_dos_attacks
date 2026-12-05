# ADR 0005 — Unbound support and the shared native adapter contract

Status: accepted for initial Unbound support, 2026-12-05.

## Context

The owner authorized continuing with Unbound after the BIND adapters. A second family needs its own
startup command, control API, native limits and cache evidence. BIND's cache-only reply semantics and
recursion-query limit must not silently become cross-resolver definitions.

## Decision

Use Unbound 1.26.2 from the digest-pinned `klutchell/unbound` linux/amd64 image. This is a community
image, not an NLnet Labs publication. Preserve binary version/build output and image labels with the
packaging source/revision in each native run. Labels are packaging metadata, not a build attestation.

Introduce a small structural adapter protocol and explicit factory. Native adapters own rendering,
startup/control commands, readiness interpretation, setting snapshots, cache probes and reset operations.
The lab owns containers, network isolation, bounded retries, evidence files and cleanup. Save the
native startup override as `compose.resolver.json`; do not use shell command strings or assume `named`.

Unbound uses `max-sent-count` profiles: default leaves it unset; tightened=16 and relaxed=128 are
provisional functionality settings. Observe binary defaults/configured values with `unbound-checkconf -o`
and compare them to the running process through `unbound-control get_option`. Keep the native knob
and its semantics visible instead of translating it into BIND's numeric scale.

Use a container-private Unix control socket. No network control port, TLS material or host-mounted
socket is needed. Check `unbound-control status` for readiness. Configure one worker and the iterator
module against the unsigned local root; document disabled validation, stale serving and prefetch.

Cache evidence comes from a complete native dump. Require a positive-TTL benign A record before
reset, issue `flush_zone .`, `flush_negative` and `flush_infra all`, then require no live benign RRset
in a complete dump. An expired record or incomplete/failed dump cannot count as an answer or prove
absence. A fresh recursive query must recover the expected answer. BIND retains its cache-only proof.

## Consequences

The three Unbound profiles, both modern BIND default profiles and the historical smoke pass on the
same local topology. Current observed Unbound defaults are max-sent-count=32, max-query-restarts=11,
max-global-quota=200 and num-queries-per-thread=2048. One setting can remain bounded by the others.

This is functional support, not mitigation efficacy or performance evidence. CPU pinning, attack
workloads, cross-family comparability, DNSSEC arms and campaign repetitions remain later tasks.
See [Unbound usage and evidence](../resolvers/unbound.md).
