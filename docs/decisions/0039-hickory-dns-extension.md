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

## Amendment 2026-12-07: pilot-gate outcome (recorded after the pilots)

- Smoke: official image and all three variants complete; restart-based cache proof passes (hit 1/1, miss 5/5
  datagrams). Source-default matches the official image on functional and cache checks.
- Owned-root diagnostic: failed for `hickory` and `hickory-src` default. The two archived dnssec-check runs only record
  that the namespaced benign control did not resolve. The mechanism (wildcard-expansion answer returns SERVFAIL with a
  Bogus NSEC proof; sentinel validates with AD) is documented in docs/resolvers/hickory.md and retained in
  `data/pilot/raw/20261207T183431Z-hickory-wildcard-dnssec` (scripts/hickory_wildcard_dnssec.py). Owned-signed is declared
  not measurable for v0.26.4; no signed pilots were run.
- Unsigned capacity pilots: 8 pairs, all passing delivery/headroom/quiescence; the primary knob binds at 25 QPS, so
  the MAX_QUERIES_PER_REQUEST fallback is not triggered. See the table in docs/resolvers/hickory.md.
- Deviation from decision 5: pre-reset upstream silence is shown by kernel UDP counters in the resolver namespace
  (observers idle in preflight), plus pcap corroboration in smoke.
- Quiescence rule for Hickory: task-state sampling replaces the missing gauge; four archived analyses of other
  families re-analyse byte-identically.

Evidence (ignored data/, local): smoke raw 20261207T181446Z-e6665757 (official), 20261207T181501Z-0ad22cf2, 20261207T181510Z-6851644f, 20261207T181519Z-bebf2e6b (source default/tightened/relaxed); failed diagnostics 20261207T181621Z-dnssec-check-3154689b89 and 20261207T181712Z-dnssec-check-8428ad7f0b; pilots (in run order: hickory 25/1000, src default 25/1000, tightened 25/1000, relaxed 25/1000): 20261207T181934Z-rate-calibration-2382560b2b, 20261207T182043Z-rate-calibration-985003dfec, 20261207T182157Z-rate-calibration-f7a57d9a54, 20261207T182307Z-rate-calibration-8a4932c090, 20261207T182416Z-rate-calibration-9c45f97692, 20261207T182526Z-rate-calibration-861dda16c4, 20261207T182637Z-rate-calibration-95023a5f39, 20261207T182748Z-rate-calibration-07942066f2.

## Amendment 2026-12-07: protocol freeze, collection and the relaxed cell

- Arm `hickory-extension` (`experiments/protocol.py`): unsigned only, four cells (official `hickory` default; `hickory-src`
  default, tightened, relaxed) times five repetitions = 20 planned pairs, bound to the four 1,000 QPS capacity analyses; official
  and source-built cells are never pooled. Existing arms and the frozen study are unchanged.
- Registrations: protocol-f0a2b22e6f19f58c79892890 with campaign-20261207T183958Z-4b4b67479fc9 was never run (a formatting fix to
  `protocol.py` changed the frozen source inventory); the protocol was refrozen as protocol-cbd99aa6347120e28e9bfa99 and registered as
  campaign-20261207T184030Z-c29a603ad69b. Both are retained.
- Outcome: hickory-src relaxed repetition 2 exhausted its three attempts on late attack-namespace SERVFAIL replies from the resolver
  after the candidate quiescence start (143, 1,575 and 314 packets, nothing else; no adapter traffic in the window). Declared not
  measurable under the unchanged validity rules (the quiescence budget was not lengthened); the single 1,000 QPS pilot that did
  reach quiescence is disclosed. Remaining cells were finished by an ADR 0032-style finite continuation on the identical frozen
  protocol and source (`scripts/continue_hickory.py`, master `hickory-continuation-20261207`, publication `scripts/publish_hickory.py`):
  15 of 15 measurable pairs valid; 18 attempts, 3 failed, 0 invalid.
- Uncredited outcomes of the failed attempts are extracted offline (`scripts/hickory_uncredited.py`) and reported separately; they are
  not repetitions.
- Selection bias: the excluded cell is where the effect is strongest, so valid-pair summaries are biased toward less-affected conditions
  (the same holds for the earlier BIND 9.16.2 exclusions). Owned-signed remains not measurable on 0.26.4.
- Results and the official-vs-source divergence: docs/results/extension-arms-2026-12-07.md section 6.
