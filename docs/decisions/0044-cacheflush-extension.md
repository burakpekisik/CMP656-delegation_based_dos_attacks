# ADR 0044: CacheFlush extension arm

Status: accepted for the extension arm; every decision below is pre-declared before any native run,
calibration or pilot of this arm. The frozen 130-pair study, the existing extension arms and their
protocols are unchanged. Design: [CacheFlush design](../planning/cacheflush-design.md).
Rule for this file: each decision states what was decided, the concrete reason and the evidence it rests on.
Amendments recorded later (outcomes, re-runs, not-measurable declarations) are appended under
"Amendments" with run ids and reasons, never edited into this text.

## Context

The proposal (section 3, "Possible extension", reference [6]) allows related attacks such as CacheFlush
(Afek, Bremler-Barr, Danino, Shavit, USENIX Security 2024): attacker-supplied referral NS records fill a
resolver cache so previously cached legitimate answers are evicted. The study's main contribution is the cost
to legitimate clients, so this arm measures whether warmed legitimate answers are lost while an NS-referral
flood runs, with p50/p95 latency, failures, resolver CPU/memory and upstream attack traffic alongside.

## Verified native evidence (2026-12-07, this machine, pinned images)

All commands were run against the pinned local images; nothing is assumed from memory unless marked.

| Resolver | Native knob(s) and unit | Default (evidence) | Floor / acceptance (evidence) |
| --- | --- | --- | --- |
| BIND 9.18.50, 9.20.31 | `max-cache-size` (bytes; `K/M/G` or `%`) | `named -C`: 9.18 `max-cache-size 90%;` (line 101), 9.20 `max-cache-size default;` (line 99). Both are physical-memory based and far above this workload (host 15.6 GiB). | Floor 2,097,152 B: ISC source `lib/dns/cache.c` `DNS_CACHE_MINSIZE 2097152U`, `if (size != 0U && size < DNS_CACHE_MINSIZE) size = DNS_CACHE_MINSIZE;` read from tags v9.18.28 and v9.20.11 (gitlab.isc.org raw files; the pinned patch releases differ, so the control runs must confirm that 1 MiB and 2 MiB behave identically). `named` at 1k and 2M both start without any log message (named -g, both versions), so the clamp is silent and not observable in logs. |
| Unbound 1.26.2 | `msg-cache-size` and `rrset-cache-size` (bytes) | `unbound-checkconf -o`: 4,194,304 each (ratio 1:1); slabs 4 each | No enforced floor found: `unbound-checkconf -o msg-cache-size` returns 1, 1024, 102400, 1048576 for configured 1, 1k, 100k, 1m. No documented floor was found; this is an absence of evidence, not a proof. Effective running values are readable with `unbound-control get_option`. The image has no shell; binaries are called directly. |
| Knot Resolver 6.5.1 (worker 6.5.1.dev1+80609f) | `cache.size-max` (pattern `^\d+(B|K|M|G)$`) | `kresctl schema`: `100M` | Floor 8192 B verified from the binary: `size-max` 4K made `policy-loader` exit with `invalid cache size specified, it must be in range <8192, (18446744073709551615UL)>`; 1M started and `data.mdb` was 978,944 bytes (the LMDB file is slightly below the request; rounding is recorded per run). Manager `kresctl validate` accepted every value including 1B, so validation alone is not evidence of the floor. Defaults also: `cache.ttl-max` 1d, GC threshold 80 %, release 10 %. |
| PowerDNS Recursor 5.4.9 | `recordcache.max_entries` (legacy `max-cache-entries`) and `packetcache.max_entries` (legacy `max-packetcache-entries`), entries | `--config=default`: 1,000,000 and 500,000 (ratio 0.5); both caches have 1024 shards; `recordcache.max_ttl`/`packetcache.ttl` 86400 | Value 10 was accepted and read back as the running value by `rec_control get-parameter recordcache.max_entries` and `packetcache.max_entries`; no floor message. Per-shard allocation is not documented here, so very small values are an empirical question for the control runs. |
| Hickory DNS 0.26.4 (official image) | `response_cache_size` in the `[zones.stores]` recursor table (u64, entries; alias `record_cache_size`); `ns_cache_size` (usize, name-server pools) | v0.26.4 source `crates/resolver/src/recursor/mod.rs` lines 571-579 and 646-647: `ns_cache_size` 1,024, `response_cache_size` 1,048,576; `ResponseCache::new(capacity)` uses `moka::Cache::builder().max_capacity(capacity)` (crates/resolver/src/cache.rs:39-45), counted in cached responses, not bytes | The official binary accepts the keys: `hickory-dns --validate -c` with `response_cache_size = 1234` and `ns_cache_size = 77` printed `configuration files are validated`; an unknown key (`bogus_key`) was rejected with a TOML decode error, so acceptance is real, not a permissive parser. Source is the tag the lab build already pins (12fd043e...). Hickory is therefore measurable in the calibrated cell; no source patch is needed. |

Consequences recorded from the evidence:

- The two "unit" families differ (bytes: BIND, Unbound, Knot; entries: PowerDNS, Hickory). Sizes are never compared
  across resolvers (design owner decision 2; non-goal).
- Hickory's `moka` cache admits and evicts through a TinyLFU-style policy, not a strict LRU; this is stated from
  the library's documented behaviour and is not verified here. The result is reported as observed eviction, not
  as LRU eviction.
- Knot's cache is an LMDB store with a periodic garbage collector, not an LRU of entries; the same caveat applies.

## Decisions

Each decision has the form: decision; reason; evidence.

1. Arm `cacheflush-extension`, protocol kind `mitigation-cost-cacheflush-protocol`, recipes
   `delegation-cacheflush-study` (native default cache) and `delegation-cacheflush-calibrated-study`
   (calibrated cache). Resolvers `bind-9.18`, `bind-9.20`, `unbound`, `knot-6`, `powerdns`, `hickory`; profile
   `default`; unsigned; isolated-sink targets. Reason: design owner decisions 1-4 and the "~60 pairs" estimate
   (6 x 2 x 5). Evidence: design, "Cells, protocol and campaign". Hickory source-built variants are out of scope
   (the cache knob needs no source change).
2. Attack workload ("cacheflush-ns-referral"): 10,000 attack rows (attack rate 1,000 QPS x 10 s, one pass), each
   a unique owner `attack<N>.<attack-namespace>.home.lan.` with its own delegation of exactly 90 NS records
   `ns<k>.fake<k>.fake<N>-<attack-namespace>.` (k = 0..89), no glue, external TLD per owner in the run namespace.
   Reason: owner decision 4 (fresh delegation per query, 90 < 100 = the BIND RRset-record ceiling of Q05) and
   design "Workload (attack)". The name pattern is the original dnssim pattern, so the isolated-sink remap and
   namespacing rules are unchanged. Label lengths: `fake9999-a-p<32 hex>-u000000-l` = 53 characters (limit 63).
   Evidence: `workloads/dnssim.py` `adapt_inputs` (original referral format) and design.
3. NS TTL 86,400 s (also the TTL of every legitimate A record). Reason: expiry must not be confused with eviction;
   86,400 equals the lowest native TTL cap among the resolvers (Knot `ttl-max` 1d, PowerDNS `max_ttl` 86400,
   Unbound `cache-max-ttl` 86400 default), so no cap truncates it. Evidence: schema/default listings above and
   `unbound-checkconf -o cache-max-ttl` = 86400 on the pinned image (verified). BIND's `max-cache-ttl` is 604800
   (`named -C`) and Hickory's TTL caps are not listed here; the smoke must show a decremented, not truncated, TTL.
4. Legitimate warm set: W = 100 distinct explicit A records `b<n>.<benign-namespace>.home.lan. 86400 IN A
   <original benign wildcard address>` (n = 1..100), instead of the wildcard. Reason: a single cached wildcard
   expansion per name is natively resolver-specific; explicit records make each name an ordinary cached A answer
   and the expected content (the original benign wildcard value) stays checked. W = benign rate x window = 10 QPS
   x 10 s (benign maximum is 10 QPS in `workloads/pacing.py`), so each name is tested exactly once and the miss
   fraction has 1 % resolution. Evidence: design "Workload (legitimate)"; `pacing.py` `stream_limit`.
5. Phase sequence (baseline and load identical): existing readiness and native cache proof and final cache reset
   (the existing `cache_preflight` queries only `firewall.home.lan`, never a warm name, after which the final reset
   clears the cache) -> warm-up -> observers/captures -> window. Warm-up queries every warm name once, sequentially
   from the client container, in a seeded permutation, requires the expected A in each answer, and is not
   captured by the window collectors (it precedes capture start). Window order is a different seeded permutation,
   so recency order at the window start is not the window query order. Warm names are never queried between
   warm-up and window. Reason: design anti-goal (refreshing LRU position) and the owner's requirement.
   The delay between warm-up end and window start is recorded from timestamps and is not tuned.
6. Hit/miss: a legitimate window query is a miss when the resolver capture contains at least one outgoing DNS
   query (UDP or TCP, resolver address to root/authority/sink address, any qtype) whose qname equals the warm
   name and whose capture time is at or after that client query's send time minus the existing 5 ms clock bound;
   otherwise, with the expected answer and native completion, a hit. A wrong, late or missing answer is a failure,
   separate from hit/miss. Reason: each warm name is queried by the client exactly once and never by anything
   else, so any upstream query for its exact qname can only come from that client query (a retransmission counts
   once). Intermediate QNAME-minimised ancestor queries do not count because they do not name the warm qname.
   Limit: a resolver that answered from cache after probing the upstream for another reason is still a hit, and
   a resolver that serves stale or prefetches would blur the distinction; none runs with TTL 86400 in 10 s.
   Evidence: design "Cache-hit evidence".
7. Cache-size calibration, per resolver, control-only (baseline phase only, never attack traffic), W = 100
   fresh warm names per run, native unit kept. Search: start at the value in the table below, double until the
   size passes; a size passes when three consecutive control runs each have 100 % hits (all 100 expected answers,
   zero misses, zero failures); a run with any miss or failure fails that size immediately and the search
   doubles. Infrastructure-invalid control runs (analyzer gates) are retained and repeated, not counted. S_min is
   the smallest passing size; the study (calibrated) size is 2 x S_min. The search stops at twice the native
   default (BIND: 256 MiB); if nothing passes, the calibrated cell is declared not measurable. All calibration
   runs are archived and never counted as campaign pairs. The selection uses no attack outcome.
   Reason: owner decision 1 ("smallest native size that holds 100 % ... then a margin"). Doubling margin 2 is a
   builder call recorded in the design; it is fixed here before data.

   | Resolver | Unit | Search start | Why this start | Calibrated setting derived from S_min |
   | --- | --- | --- | --- | --- |
   | bind-9.18 / bind-9.20 | bytes | 2,097,152 | native floor (verified source) | `max-cache-size` = 2 x S_min |
   | unbound | bytes, both knobs equal | 65,536 | no floor found; any accepted start below the plausible S_min | `msg-cache-size` = `rrset-cache-size` = 2 x S_min (native ratio 1:1) |
   | knot-6 | bytes | 8,192 | verified floor | `cache.size-max` = 2 x S_min, rendered in bytes (`<N>B`) |
   | powerdns | entries | 1,024 record cache (= shards) | one entry per shard, the smallest meaningful setting; value 10 accepted | `recordcache.max_entries` = 2 x S_min; `packetcache.max_entries` = half of it (native ratio 0.5) |
   | hickory | entries | 1 | smallest nonzero capacity accepted | `response_cache_size` = 2 x S_min; `ns_cache_size` stays at the native 1,024 |

   If the search succeeds already at its start, S_min is reported as an upper bound (the start), not as a floor.
   If 2 x S_min is not larger than the native default the two cells coincide in size and both are kept
   (they act as a repeat check).
8. Default-size cells leave every cache knob unset (BIND, Unbound, Knot, PowerDNS) or untouched (Hickory), the
   AGENTS.md rule for default profiles. The calibrated cell sets only the knobs above; every other native
   limit, record ceiling, NS scrub limit and localhost guard stays enabled. If a resolver stores fewer than 90
   NS records, that is an outcome.
9. Attack rate 1,000 QPS, benign rate 10 QPS, window 10 s, one pass, for every cell; unsigned; default profile.
   If a cell cannot pass the infrastructure gates at 1,000 QPS it is declared not measurable with evidence (ADR
   0036/0039 precedent); no lower-rate substitution, because one rate across cells is a protocol requirement
   (`recipe_state` accepts a single parameter set). Reason: the main study and every prior arm use 1,000 QPS.
10. Pilot selection rule (written before any pilot): per cell the first capacity pilot that passes every
    infrastructure gate (delivery, headroom, quiescence, resources, client validation, native identity) is selected.
    A re-run is allowed only after a recorded failed or invalid gate or an analyzer-source change, with the
    reason written as an ADR amendment before the re-run. No selection ever looks at attack-phase metrics
    (miss fraction, latency, CPU deltas). Evidence: design "Anti-goals"; `docs/results/pilot-selection-audit.md`.
11. Paired order, seeded namespaces, three-attempt budget, scoped recovery, retained failed/invalid attempts and
    serialized native execution (ADR 0042) are reused unchanged. Five valid pairs per cell. If the host is under
    memory pressure, native work waits.
12. Hickory cache reset stays the existing supervised process restart (ADR 0039); because the restart empties
    every cache, the warm-up is always after it. Reported difference: its cache counts responses, not bytes.
13. Harness changes are confined to new files or arm-specific branches: a new workload materializer path
    selected only by the new scenario `cacheflush-ns-referral`, a warm-up step in the stream observer only when a
    phase carries a cacheflush section, per-adapter optional cache settings supplied through the plan, and the
    protocol/ARMS entry. Existing arms keep byte-identical protocols and tests.

## Not decided here

The exact correlation tolerance beyond decision 6, figure styles and CLI subcommand names are builder calls
recorded in `docs/experiments/cacheflush.md`.

## Amendments

None yet.
