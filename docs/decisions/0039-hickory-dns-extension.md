# ADR 0039: Hickory DNS optional extension

Status: accepted for the extension arm; pre-declared before any pilot. The frozen 130-pair study
and the existing extension arms are unchanged. The protocol for this arm is not frozen here.

## Context and verified evidence

The proposal lists Hickory DNS (Rust) as an optional addition. Verified 2026-12-07:

- Latest stable v0.26.4, commit 12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa. The official image
  `hickorydns/hickory-dns` (index digest sha256:436fa0752f2c50b59020821938dab5b4fb9f81ee4fb21b4b4f67d1edcf6c4cbf,
  amd64 manifest sha256:1fd88c6e...) reports `Hickory DNS named server 0.26.4`; its binary sha256 is
  9e052c8151c1a9a6e5c2983c1e3736602688559b9f432f195674d23543f1ca5d, built with rustc 1.91.1
  (commit ed61e7d7e242, read from the binary), musl, ring. The recursor and DNSSEC variants of the
  config parser are present; no prometheus option exists (`--help`, config key error).
- Recursor limits are compile-time constants in crates/resolver/src/recursor/handle.rs:
  `MAX_GLUELESS_FOLLOW: usize = 5` (line 1142) and `MAX_QUERIES_PER_REQUEST: u8 = 200` (line 1145),
  first present in v0.26.2. `recursion_limit` and `ns_recursion_limit` (default 24) are depth settings.
- There is no cache flush or inspect interface and no pending-work gauge. Only SIGTERM is handled.
- `deny_server` natively denies 127/8 and RFC1918 and others; trust anchors are DNSKEY files.

## Decisions (pre-declared, verbatim intent)

1. Branch `feature/ali.pekisik/2026.12.07-hickory-resolver`.
2. Cells: official image `hickory` default (unsigned and owned-signed) plus source-built `hickory-src`
   from v0.26.4 (ADR 0033 pattern, `lab/hickory/Dockerfile`, digest-pinned rust builder,
   `--locked`, recorded features and CARGO_BUILD_JOBS, source.patch, sha256 values, hashed
   provenance). Profiles: source-default (unmodified), tightened `MAX_GLUELESS_FOLLOW`=2, relaxed 20.
   Fallback, used only if the pilot gate shows the primary knob does not bind:
   `MAX_QUERIES_PER_REQUEST` 200 to 100/800; 800 needs widening the AtomicU8 counter, which is disclosed.
   Source-build features follow the official binary by evidence (`--help`, accepted config keys).
   Source-default and the official image must behave equivalently on functional and cache checks
   before any tightened/relaxed comparison.
3. `allow_server` is exactly the lab root, authority and sink /32 addresses; `deny_server` stays native
   (127/8 denied). An explicit lab choice, analogous to PowerDNS's private ACL removal.
4. Threads: one worker, like BIND `-n 1`, Unbound `num-threads: 1`, Knot `workers: 1` and PowerDNS
   `threads`/`tcp_threads` 1 (resolvers/bind.py:22, unbound.py:69, knot.py:138, powerdns.py:104-105).
   Hickory: `--workers 1`; the actual thread count is read from /proc and recorded.
5. Cache reset is a supervised process restart, identical in both phases of every pair. Evidence
   before reset: sentinel answered with a decremented TTL and no upstream datagram; after reset: a
   fresh PID and upstream re-fetch. A restart also clears the name-server and connection caches and
   process warm state, unlike the other adapters' flushes. Deviation: the capture container is idle
   during preflight cache checks, so the upstream evidence is the kernel UDP datagram counters of the
   resolver namespace (/proc/net/snmp) rather than a pcap; smoke additionally has an active capture.
6. Missing native gauges are `unavailable`, never zero. Quiescence uses a resolver-specific labeled
   rule (capture silence, kernel socket queues, sampled process state); existing rules stay byte-identical.
7. DNSSEC: an owned KSK DNSKEY file with an explicit path, derived from the signed root zone and checked
   against the owned DS; never the built-in anchor. The owned-root diagnostic must pass before the signed arm.
8. QNAME minimisation and all other runtime settings stay native defaults and are recorded. Logging
   uses `-q` (lab choice, to avoid per-request log cost).

## Consequences and limits

Tightened/relaxed cells are compared only with source-default. Interpretation limits and results are
recorded in docs/resolvers/hickory.md as they are measured.
