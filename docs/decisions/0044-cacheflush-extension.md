# ADR 0044: CacheFlush extension arm

Status: accepted for the extension arm; every decision below is pre-declared before any native run,
calibration or pilot of this arm. The frozen 130-pair study, the existing extension arms and their
protocols are unchanged. Design: [CacheFlush design](../planning/cacheflush-design.md).
Source-code evidence rule (coordinator, gate 1): line numbers come from raw files fetched with curl or a local
clone and grepped, never from WebFetch summaries.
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
| BIND 9.18.50, 9.20.31 | `max-cache-size` (bytes; `K/M/G` or `%`) | `named -C`: 9.18 `max-cache-size 90%;` (line 101), 9.20 `max-cache-size default;` (line 99). Both are physical-memory based and far above this workload (host 15.6 GiB). | Floor 2,097,152 B, from the exact pinned tags (re-fetched 2026-12-07): `https://gitlab.isc.org/isc-projects/bind9/-/raw/v9.18.50/lib/dns/cache.c` defines `DNS_CACHE_MINSIZE 2097152U` at line 60 and clamps `if (size != 0U && size < DNS_CACHE_MINSIZE) size = DNS_CACHE_MINSIZE;` in `dns_cache_setcachesize` (lines 907-908; checked with curl+grep on the raw file, not a fetch summary); `.../v9.20.31/lib/dns/cache.c` defines it at line 55 with the clamp at lines 268-269 (same method). `named -g` at 1k and 2M both start without any log message in both versions, so the clamp is silent. The search therefore starts at the floor. The second `max-cache-size 2M;` printed by `named -C` (9.18.50 line 201, 9.20.31 line 193) belongs to the built-in `view "_bind" chaos` (9.18.50 line 197, 9.20.31 line 189), the CHAOS-class view, not to the recursive IN view; the recursive view's value is the options-level `90%` / `default`. |
| Unbound 1.26.2 | `msg-cache-size` and `rrset-cache-size` (bytes) | 4,194,304 each (ratio 1:1), slabs 4 each. Source of the evidence: `unbound-checkconf -o msg-cache-size <file>` and `-o rrset-cache-size <file>` where `<file>` was a two-line config (`server:` with `chroot: ""` and `username: ""`), the same content the lab writes as `/lab/unbound.defaults.conf` (resolvers/unbound.py), i.e. the binary compiled-in default. The pinned klutchell image also ships its own `unbound.conf` with different values (coordinator's check: msg-cache-size 64m, rrset-cache-size 128m, prefetch yes, serve-expired yes); the lab never uses it: `resolvers/unbound.py` writes `/lab/unbound.conf` from scratch (no cache-size lines, `serve-expired: no`, `prefetch: no`). In this arm "native default" for Unbound means the lab's generated configuration with the knob unset, so the binary default 4 MiB applies, not the image's bundled file | No enforced floor found: `unbound-checkconf -o msg-cache-size` returns 1, 1024, 102400, 1048576 for configured 1, 1k, 100k, 1m. No documented floor was found; this is an absence of evidence, not a proof. Effective running values are readable with `unbound-control get_option`. The image has no shell; binaries are called directly. |
| Knot Resolver 6.5.1 (worker 6.5.1.dev1+80609f) | `cache.size-max` (pattern `^\d+(B|K|M|G)$`) | `kresctl schema`: `100M` | Floor 8192 B verified from the binary: `size-max` 4K made `policy-loader` exit with `invalid cache size specified, it must be in range <8192, (18446744073709551615UL)>`; 1M started and `data.mdb` was 978,944 bytes (the LMDB file is slightly below the request; rounding is recorded per run). Manager `kresctl validate` accepted every value including 1B, so validation alone is not evidence of the floor. Defaults also: `cache.ttl-max` 1d, GC threshold 80 %, release 10 %. |
| PowerDNS Recursor 5.4.9 | `recordcache.max_entries` (legacy `max-cache-entries`) and `packetcache.max_entries` (legacy `max-packetcache-entries`), entries | `--config=default`: 1,000,000 and 500,000 (ratio 0.5); both caches have 1024 shards; `recordcache.max_ttl`/`packetcache.ttl` 86400 | Value 10 was accepted and read back as the running value by `rec_control get-parameter recordcache.max_entries` and `packetcache.max_entries`; no floor message. Per-shard allocation is not documented here, so very small values are an empirical question for the control runs. |
| Hickory DNS 0.26.4 (official image) | `response_cache_size` in the `[zones.stores]` recursor table (u64, entries; alias `record_cache_size`); `ns_cache_size` (usize, name-server pools) | v0.26.4 source `crates/resolver/src/recursor/mod.rs` lines 571-579 and 646-647: `ns_cache_size` 1,024, `response_cache_size` 1,048,576; `ResponseCache::new(capacity)` uses `moka::Cache::builder().max_capacity(capacity)` (crates/resolver/src/cache.rs:39-45), counted in cached responses, not bytes | The official binary accepts the keys: `hickory-dns --validate -c` with `response_cache_size = 1234` and `ns_cache_size = 77` printed `configuration files are validated`; an unknown key (`bogus_key`) was rejected with a TOML decode error, so acceptance is real, not a permissive parser. Source is the tag the lab build already pins (12fd043e...). Hickory is therefore measurable in the calibrated cell; no source patch is needed. |

Consequences recorded from the evidence:

- The two "unit" families differ (bytes: BIND, Unbound, Knot; entries: PowerDNS, Hickory). Sizes are never compared
  across resolvers (design owner decision 2; non-goal).
- Hickory's `moka` cache admits and evicts through a TinyLFU-style policy, not a strict LRU; this is stated from
  the library's documented behaviour and is not verified here. The result is reported as observed eviction, not
  as LRU eviction.
- Knot's cache is an LMDB store plus a separate garbage collector (`kres-cache-gc`, run by the manager;
  schema defaults from `kresctl schema`: interval 1 s, threshold 80 %, release 10 %), not an LRU of entries.
  What a full LMDB map does, read from a local clone of the exact tag v6.5.1 (HEAD
  dc7030fd6bf93e22feb52f8956477f8c55626441, the commit the lab's knot-src builds pin, ADR 0033), file
  `lib/cache/entry_list.c`, function `cache_write_or_clear` (line 159): a failed write with ENOSPC and cache
  usage above 90 % jumps straight to recovery (lines 170-172, comment "Cache seems overfull. Maybe kres-cache-gc
  service doesn't work."); other write errors log `LMDB refusing writes (ignored for 5-9s)` (line 188) and are
  ignored for 5-9 s, after which recovery runs (line 197); recovery calls `kr_cache_clear(cache)` and logs
  `stuck cache cleared` (line 205), or logs `CRITICAL: clearing cache failed` and `abort()`s (lines 201-203). The
  function is used by the entry writers at lines 277 and 297. `lib/cache/cdb_lmdb.c:744` carries the comment
  "we're likely to be forced to cache clear anyway". Consequence: under a full map the Knot cache can be cleared
  as a whole, so every warm entry vanishes at once; a Knot miss pattern may therefore reflect whole-cache
  clearing and must never be described as LRU eviction. Presence in the pinned worker: the pinned image's
  `kresd` is 6.5.1.dev1+80609f (commit 80609f is not resolvable from GitHub, so its source was not read);
  `grep -a -c` on the image's `/usr/lib/libkres.so.9` (sha256
  00ea6639b5502a0b2ef74b39d8dda9e37bca2681240a6180896ef42486a21f2a) finds `stuck cache cleared`, `LMDB refusing
  writes`, `clearing cache failed` and `failed backend write` once each (the `kresd` binary itself contains none;
  the image has no `strings`). So the pinned binary contains this code path, but its exact source lines for
  80609f are not verified. How it shows up: those log lines in each phase's `containers.log` (decision 15) and an
  all-miss pattern; every run records whether `stuck cache cleared`, `LMDB refusing writes` or `CRITICAL` occurred,
  as secondary evidence, and the results report it.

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
   (`named -C`); Hickory's cap `MAX_TTL` is 86400 (crates/resolver/src/cache.rs:532, decision 6). The smoke still
   has to show a decremented, not truncated, TTL for every resolver.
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
   Warm-up evidence (so an unreset cache cannot hide): the client answers (content and TTL) and per-name
   timestamps are archived, and a separate short tcpdump capture of the resolver namespace (warmup.pcap, taken in
   the existing capture container before the window collectors, stopped before them) is archived. Chosen over the
   resolver-namespace kernel UDP counters of ADR 0039 because counters only give totals, while the pcap shows
   per warm name whether an upstream query was sent. Validity rule: every warm name must appear as an upstream
   query qname during warm-up, otherwise the cache reset is in doubt and the phase is invalid. The window
   collectors (captures, resources, delivery, quiescence) are unchanged.
6. Hit/miss: a legitimate window query is a miss when the resolver capture contains at least one outgoing DNS
   query (UDP or TCP, resolver address to root/authority/sink address, any qtype) whose qname equals the warm
   name and whose capture time is at or after that client query's send time minus the existing 5 ms clock bound;
   otherwise, with the expected answer and native completion, a hit. A wrong, late or missing answer is a failure,
   separate from hit/miss. Reason: each warm name is queried by the client exactly once and never by anything
   else, so any upstream query for its exact qname can only come from that client query (a retransmission counts
   once). Intermediate QNAME-minimised ancestor queries do not count because they do not name the warm qname.
   Secondary, independent indicator (never overrides the capture rule): the answer TTL in the client capture. A
   warm-up answer fetched into an empty cache carries 86,400; a window hit carries a decremented TTL (the window
   starts seconds after warm-up); a miss refetches and carries 86,400 again. Per run the analyzer reports how many
   queries agree and disagree between the capture rule and the TTL indicator. If a resolver's TTL presentation is
   uninformative (for example it always rewrites the TTL), that is reported with evidence from the smoke.
   Stale/prefetch cannot confound a hit, per resolver, from the configuration the lab actually runs:
   - BIND 9.18.50 and 9.20.31: `named -C` shows `prefetch 2 9;` (9.18.50 line 39, 9.20.31 line 33),
     `stale-answer-enable false;` (lines 134 and 131) and `stale-cache-enable false;` (lines 136 and 133). Prefetch
     triggers only when an answer with original TTL >= 9 s is requested within its last 2 s; with TTL 86,400
     the remaining TTL stays about 86,000 s during the minutes-long phase, so it cannot trigger.
   - Unbound: lab config `prefetch: no`, `serve-expired: no` (resolvers/unbound.py render).
   - PowerDNS 5.4.9: `recordcache.refresh_on_ttl_perc: 0`, `recordcache.serve_stale_extensions: 0`
     (`--config=default`); the lab config leaves them unset.
   - Knot 6.5.1: `kresctl schema` has `options/serve-stale` default false and no prediction/prefetch option
     anywhere in the schema (the schema walk for `predict|stale|prefetch|serve` found only serve-stale and an
     unrelated forward description); the lab config does not enable any module beyond `hints`.
   - Hickory 0.26.4: no `prefetch` or `serve_stale` match in `crates/resolver/src/recursor/` or `cache.rs` of the
     v0.26.4 clone (grep, case-insensitive).
   TTL caps do not truncate 86,400: Hickory `pub const MAX_TTL: u32 = 86400_u32` (crates/resolver/src/cache.rs:532),
   positive max TTL defaults to MAX_TTL and min to 0 (crates/resolver/src/config.rs:555-575, defaults None at 675-678);
   so 86,400 is at the cap, not above it. Evidence for the rest is in decision 3.
   Limit: a resolver that probes the upstream for another reason is still a hit by this rule.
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
   AGENTS.md rule for default profiles. "Default" means the lab's generated configuration with the knob unset, so
   the binary's compiled default applies (for Unbound 4 MiB each, not the pinned image's bundled unbound.conf). The calibrated cell sets only the knobs above; every other native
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

14. Deliberate, arm-specific departure from AGENTS.md ("All observing DNS queries precede the final native reset"):
    the warm-up queries follow the final reset. Reason: the warmed cache state is the measured object, so the
    reset-then-warm order is required by the experiment. Why it does not contaminate the measurement: warm names
    live in the benign namespace and are disjoint from the attack namespace and from `firewall.home.lan` used by
    the cache proof; warm-up completes before any resource sampler, window capture or stream starts, so none of
    those windows contain it; the sequence is identical in the baseline and load phases of every pair; and
    warm-up is archived and checked (decision 5).
15. Native logs as secondary evidence: each phase already archives `containers.log` (all service logs through
    `docker compose logs`, preflight.py `_phase` finally-block), which includes the resolver's own output for all six
    resolvers (BIND `-g` stderr, Unbound `-d`, Knot manager/cache-gc, PowerDNS loglevel 4, Hickory `-q` warnings
    and errors only). Nothing extra needs adding. Content (BIND record-limit rejections like Q05, Knot
    `stuck cache cleared` / `LMDB refusing writes` / `CRITICAL` and cache-gc lines, resolver errors) is read as
    secondary evidence only and is counted per run; absence of a line is not evidence of absence.
16. Calibration cost bound (worst case: every size below the stop bound fails; start values from the table):
    BIND 2 MiB to 256 MiB = 8 sizes: 7 failing runs + 3 passing = 10 runs per BIND version (20 for two);
    Unbound 64 KiB to 8 MiB = 8 sizes: 10; Knot 8 KiB to 128 MiB (stop bound 2 x 100M = 200M, the largest
    doubling not above it) = 15 sizes: 17 runs; PowerDNS 1,024 to 2,097,152 entries = 12 sizes: 14; Hickory 1 to
    2,097,152 = 22 sizes: 24. Worst case 85 control runs (10 + 10 + 10 + 17 + 14 + 24). Expected counts are lower (S_min is expected near the
    start for the bytes-based caches given a warm set of about 100 small answers; Hickory about 8 doublings,
    11 runs). Existing baseline-phase wall times: 123.0 s (data/study/raw/20261207T104943Z-campaign-523e29c2a9,
    idle-baseline phase of a main-study pair, native resolver with the quiescence check) and 33.9 s
    (data/pilot/raw/20261207T182526Z-rate-calibration-861dda16c4, the Hickory pilot idle-baseline phase). With
    the warm-up added (about 100 sequential queries), a control run is expected between 40 s and 130 s: worst case
    under 3 h, expected about 1 h. The bound is accepted; Hickory keeps start 1.

## Not decided here

The exact correlation tolerance beyond decision 6, figure styles and CLI subcommand names are builder calls
recorded in `docs/experiments/cacheflush.md`.

## Amendments

### Amendment 1 (2026-12-07, before any native run): implementation-time clarifications

Recorded before any CacheFlush measurement exists. Each item states what the text above left open and why
the implementation chose as it did.

1. **Miss fraction definition.** Decision 6 defines hit, miss and failure per warm name. The implementation
   reports two fractions: `miss_fraction_of_answered = misses / (hits + misses)` (primary, because failures
   are a separate legitimate-client cost and must not be hidden inside a cache statistic) and
   `miss_fraction_of_warm_set = misses / W` (secondary, a lower bound if failures were cache-caused).
   Reason: the two coincide when there are no failures and diverge only when failures exist, where the
   reader needs both denominators visible.
2. **PowerDNS search bound corrected.** The evidence table above implied the PowerDNS search could reach
   2,097,152 entries. The declared rule is "largest doubling not above twice the native default"; with start
   1,024 and stop 2,000,000 the doubling lattice ends at 1,048,576 (11 sizes, worst case 33 control runs
   rather than 36). The code follows the rule, not the earlier sentence. Reason: the rule was declared
   before the number was computed and must not be bent to match a prose estimate. The same lattice rule
   gives Hickory 1 to 2,097,152 (22 sizes) with stop 2,097,152 and Unbound 65,536 to 8,388,608.
3. **Control-run mechanism.** Calibration controls reuse the existing preparation pipeline
   (`prepare_pair` with `only_phases=("idle-baseline",)`, scenario `cacheflush-calibration`, archive kind
   `paired-cacheflush-calibration`). They are archived as pilot-derived evidence, never credited to a study
   registration and never mixed into study aggregation. Reason: reusing the pipeline keeps the reset proof,
   observers, quiescence and delivery gates identical to measured runs, so a calibrated size is found under
   the same conditions it will be used in. A control run is invalid, not a miss, when any gate fails.
4. **Calibrated-size recipes are created after the search.** The calibrated pilot/study TOMLs carry a
   per-resolver `[cache].values` table and cannot be written before the searches finish; they are added
   after Gate 3 with the searched sizes cited. Reason: inventing sizes beforehand would contradict
   decision 7.
5. **Cell identity gains `scenario`** only for the CacheFlush scenarios, so default-cache and calibrated-cache
   cells of the same resolver are distinct while existing arms' outputs stay byte-identical.

### Amendment 2 (2026-12-08, after the first search results, before the Knot re-run)

Control-only searches ran for all six resolvers (archived under `data/pilot/processed/cacheflush-calibration/`;
raw runs under `data/pilot/raw/*-cacheflush-calibration-*`). Five finished as declared. The Knot search
aborted at its declared start size 8,192 B: three runs failed readiness. The retained resolver log of each
(for example `data/pilot/raw/20261207T205133Z-cacheflush-calibration-8600469ae9/idle-baseline/containers.log`)
shows the native policy-loader error "can't open cache path '/var/cache/knot-resolver' ... No space left on
device": the resolver cannot open its cache at that size at all. The earlier floor evidence (decision table,
error at 4K) concerned config acceptance, not that the process can start with the cache open.

Decision: a candidate size at which the native resolver refuses to open its cache, proven by that log
signature (both "can't open cache path" and "No space left on device" in the retained resolver log of a run
that failed readiness), is a **failed size** (the cache is unusable, treated like a miss-producing size), not
an infrastructure-invalid run. Reason: the infrastructure is identical to the runs that pass at larger sizes,
and counting a deterministic property of the size as infrastructure noise would make the declared search
unable to leave a size below the resolver's usable floor. Any other readiness failure stays invalid (it is
retained and can abort the search after three). The original aborted Knot search and its three raw runs stay
archived and are cited as the trigger; the Knot search is then re-run unchanged from the declared start 8,192,
so 8,192 is recorded as a failed size with the log proof and the doubling continues. No threshold, gate or
stop rule changed, and no attack-phase metric exists in any control run. Code: `unusable_cache_evidence` in
`experiments/cache_calibration.py` (unit-tested).

### Amendment 3 (2026-12-08, after the second Knot search, before the third)

The Knot search re-run under Amendment 2 recorded 8,192 B and 16,384 B as failed sizes (native cache-open
refusal), then at 32,768 B three consecutive runs failed with the pipeline's own "Native cache warm proof
failed" (raw runs `20261207T210739Z-cacheflush-calibration-0fbbcbd595`, `...210806Z-...-937fba8aed`,
`...210834Z-...-ec702d3b19`; archived search `data/pilot/processed/cacheflush-calibration/20261207T210901Z-knot-6-search.json`).
The resolver started and answered the cold probe, but the repeated probe was not served from its cache: the
cache cannot retain even the preflight probe answer chain at that size.

Decision: three consecutive `warm proof failed` runs at the same size fail that size and the doubling
continues; any other mix of invalid runs still aborts. Reason: the failure is the native cache-counter proof
of the standard pipeline reporting that nothing is retained, a deterministic property of the size, but a single
occurrence could be a fluke, hence the same three-run bound the search already uses for invalid runs and no
immediate classification. This only moves the search past sizes that cannot work; it cannot make a size pass.
All runs stay archived and the aborted second search is cited as the trigger. Code: `warm_proof_failed` flag
and the `size_failed` history entry in `experiments/cache_calibration.py` (unit-tested).

### Amendment 4 (2026-12-08): smoke and calibration results (control-only runs, no attack traffic)

Smoke (default cache, one control run per resolver; 100/100 hits, warm-up proof passed, 900,000-NS authority
zone loaded within readiness, every warm name fetched upstream by its exact qname for all six resolvers, so
qname minimization does not hide the full-name query): the first attempt
`20261207T203921Z-cacheflush-calibration-e9c819c5fa` failed on a code defect (the preparation address table has
no sink; the warm-up looked it up) and is retained as a failed run; fixed in commit 1edcaa1 (the sink address
now comes from the hashed workload manifest) and the six smoke runs followed. All search records are in
`data/pilot/processed/cacheflush-calibration/`; each raw run is `data/pilot/raw/<id>-cacheflush-calibration-*`.

| Resolver | Unit | S_min | Study size (2 x S_min) | Runs | Note |
| --- | --- | --- | --- | --- | --- |
| bind-9.18 | bytes | 2,097,152 | 4,194,304 | 3 | S_min equals the silent 2 MiB floor, so it is an upper bound (s_min_is_upper_bound) |
| bind-9.20 | bytes | 2,097,152 | 4,194,304 | 3 | same floor remark |
| unbound | bytes (each of msg and rrset) | 65,536 | 131,072 | 3 | declared start already passed; upper bound |
| knot-6 | bytes | 131,072 | 262,144 | 10 (third search) | 8,192 and 16,384 refused natively (Amendment 2); 32,768 warm-proof failures x3 (Amendment 3); 65,536 gave 88 hits / 12 misses; first search aborted (3 readiness failures), second aborted (three warm-proof failures), both archived |
| powerdns | entries (record; packet = half) | 1,024 | 2,048 | 3 | declared start already passed; upper bound |
| hickory | responses | 256 | 512 | 11 | sizes 1 to 128 gave 0 to 55 hits of 100; 256 passed three times |

Inference, labelled as such: the small S_min values for BIND, Unbound and PowerDNS mean that 100 small answers
fit in the smallest cache the search was allowed to try, so for those resolvers the calibrated size is limited
by the declared lower bound, not by a measured knee. Calibrated sizes are used exactly as declared (2 x S_min).
The calibrated recipes are `configs/experiments/delegation-cacheflush-calibrated-{pilot,study}.toml`.

### Amendment 5 (2026-12-08): Gate 3 conditions, offline evidence and the PowerDNS pruning rule

1. **Full per-run control analyses archived.** `dns-lab experiment cacheflush-calibrate --archive-analyses`
   wrote the complete offline analysis (warm-up verdict, per-name classification, TTL indicator, gate
   details, native cache setting, log markers) of every control run, one file per raw run plus an index, into
   `data/pilot/processed/cacheflush-calibration/analyses-20261207T212026Z/` (47 raw runs: 33 analyzable and valid,
   14 not analyzable because the native run failed before the window: 1 smoke code defect, 7 Knot cache-open refusals or readiness failures, 6 Knot
   warm-proof failures; the failed runs keep their error text in the retained raw directory and the search record).
   Over the 33 valid runs: warm-up fetched 100/100 names upstream in every run; the secondary TTL indicator
   agreed with the capture rule on 3,299 of 3,300 window answers (agree 3,299, disagree 1, uninformative 0);
   warm-up to first window query gap 0.83 s to 1.04 s. The single disagreement is a Hickory control at
   `response_cache_size` = 2 (raw `20261207T205723Z-cacheflush-calibration-3620421d8d`): a capture-classified hit whose answer TTL
   was still 86,400. Inference, not measured: that entry was inserted less than one second earlier (the gap is
   about 0.8 to 1.0 s) so its remaining TTL had not yet decremented. The capture rule stays primary.
2. **Pilot and campaign analyses carry the full section.** `analysis.json` phases contain the complete
   `analyze_cacheflush` output under `cacheflush` (warm-up verdict, window per-name rows, TTL indicator,
   anomalies, native log markers, warm-up to window gap), plus the `paired_cacheflush` summary.
3. **PowerDNS holds 100 warm names in 1,024 record-cache entries; why, and the interpretation consequence.**
   From the pinned tag `rec-5.4.9` (commit 7a3f05221f9fccdaa70fd1c495653841c7977f55, cloned with git, not a
   summary): `recordcache.max_entries` is not enforced at insertion. The handler thread runs
   `RecordCachePruneTask` every 5 seconds (`pdns/recursordist/rec-main.cc:2526-2529`, calling
   `g_recCache->doPrune(now, g_maxCacheEntries)`). `pruneMutexCollectionsVector`
   (`pdns/cachecleaner.hh:135-237`) first removes expired entries from the front of each shard's LRU index
   (scan budget max(5 x excess, 10% of the cache), lines 141-149), and only if the excess remains trims
   non-expired entries from the LRU end of each shard, with a per-shard share `round(toTrim x shardSize /
   cacheSize)` (lines 213-233). In the control runs the cache held about 100 warm records plus a few
   root/authority records, far below 1,024, so no pruning was ever needed: the 100/100 result is explained, not
   anomalous. Consequences for the attack result: during a 10 s window the cache can exceed `max_entries` by up
   to roughly five seconds of insertions between prunes (at 1,000 delegations/s with 90 NS records each, far
   more than 1,024 record sets), warm entries are removed only at the two or three prune instants in the
   window and only by per-shard LRU order, so a PowerDNS miss pattern depends on prune timing relative to the
   window, not on a continuously enforced limit. The results must say this next to any PowerDNS miss fraction.
   The packet cache has the same 5-second periodic pruning (`rec-main.cc:2521-2525`).
4. **Pilot rule restated.** Selection is by infrastructure gates only; no miss fraction or latency may
   influence any pilot decision; any re-run needs an amendment committed before it, citing the failed gate.

### Amendment 6 (2026-12-08): first capacity pilots and the re-runs they require (written before any re-run)

First pilots, one pair per cell and recipe (plans `.tmp/cacheflush/pilots/delegation-cacheflush-pilot.json`
`p6ad7caae259b4a0a843318b91fe4a2fa` and `...-calibrated-pilot.json` `p0ce9b3addf19462d81106b3a906a9421`, repetition 1
of each resolver, all 1,000 attack QPS, 10 QPS benign, 10 s). Outcome by infrastructure gate only (no miss
fraction or latency was consulted):

| Cell (recipe) | Raw run | Outcome | Gate |
| --- | --- | --- | --- |
| unbound (default) | `20261207T212431Z-rate-calibration-079085b9b0` | passed, eligible | none |
| bind-9.20 (default) | `20261207T212603Z-rate-calibration-4da07b1360` | passed, eligible | none |
| bind-9.18 (default) | `20261207T212739Z-rate-calibration-8043e02a58` | passed, eligible | none |
| knot-6 (default) | `20261207T213106Z-rate-calibration-dee2e58395` | passed, eligible | none |
| unbound / bind-9.20 / bind-9.18 / knot-6 (calibrated) | `20261207T213421Z-...-95fd59a888`, `213555Z-...-82567455b6`, `213733Z-...-af62469ee2`, `214055Z-...-f7fbfac3b6` | passed, eligible | none |
| hickory (default) | `20261207T212344Z-rate-calibration-b1d4380611` | failed during baseline quiescence | "Capture/socket clocks do not establish a common native time base" |
| hickory (calibrated) | `20261207T213247Z-rate-calibration-d273f37c78` | failed in the loaded phase quiescence | "Socket snapshot lacks live DNS UDP/TCP listeners": the second sample lacks the UDP port-53 listener while TCP still listens; the resolver log is silent in `-q` mode, so the cause is not established |
| powerdns (default) | `20261207T212919Z-rate-calibration-cab4cb860f` | failed | "Native/kernel quiescence deadline exceeded" |
| powerdns (calibrated) | `20261207T213912Z-rate-calibration-7f2e01dee0` | failed | same deadline |

The eight passing pilots are selected as the capacity evidence of their cells (rule of decision 10: first pilot
that passes every gate). The protocol builder reports exactly the four failed cells as missing capacity evidence.

Decision: each of the four failed cells gets fresh pilot attempts under the unchanged gates, at most two more
(three attempts in total, the same budget the campaign engine uses per repetition, ADR 0027/0032), stopping at
the first pass. Reason: one failure does not tell whether the cause is the cell or the infrastructure (the
clock-offset check is a host-clock property; a vanished UDP listener and a missed quiescence deadline may be
resolver behaviour or may be transient), and decision 9 declares a cell not measurable only with evidence.
If all three attempts fail the same gate, the cell is declared not measurable for that gate with all attempts
and the failing samples cited, as ADR 0036/0039 did, and no gate or deadline is relaxed or lengthened. A cell
that fails different gates across attempts is reported with each. No re-run is chosen from attack-phase
metrics, and the passing cells are not re-run.

### Amendment 7 (2026-12-08): second pilot attempts and the cause analysis of the four failed cells (before the third attempts)

Second attempts (Amendment 6 budget), infrastructure gates only:

| Cell | Attempt 1 | Attempt 2 | Gate of attempt 2 |
| --- | --- | --- | --- |
| hickory default | `20261207T212344Z-rate-calibration-b1d4380611` (clock offsets, baseline quiescence) | `20261207T214638Z-rate-calibration-40adde27ee` | "DNS traffic occurred during the candidate quiescence interval" |
| hickory calibrated | `20261207T213247Z-rate-calibration-d273f37c78` (UDP listener missing from one socket snapshot) | `20261207T214819Z-rate-calibration-2a2a9b107d` | same quiescence gate |
| powerdns default | `20261207T212919Z-rate-calibration-cab4cb860f` | `20261207T215004Z-rate-calibration-d2ba0a002f` | "Native/kernel quiescence deadline exceeded" |
| powerdns calibrated | `20261207T213912Z-rate-calibration-7f2e01dee0` | `20261207T215152Z-rate-calibration-c338f2d35e` | same deadline |

Evidence read from the archived quiescence samples (`<run>/loaded/evidence/quiescence/sample-*`; no gate changed):

- **Hickory, per sample.** In all four Hickory attempts the resolver container stayed `running`, ExitCode 0, OOMKilled
  false, RestartCount 0, the worker pid was identical in every sample (212 or 213) and the process state was S/R.
  Idle baseline phases: 2 UDP sockets, :53 present, every sample. Loaded phases: UDP socket counts of 6,780 and
  7,222 (calibrated attempt 1), 7,116 falling to 1,350 over 11 samples (default attempt 2) and 6,964 falling to 1,154
  over 14 samples (calibrated attempt 2). Port 53 (UDP) was present in every loaded sample except sample 0001 of
  `d273f37c78` (1 of 27 loaded samples across the three loaded attempts), while TCP :53 stayed in LISTEN throughout. Result-relevant
  observation, not a gate: after the 10 s window the Hickory worker holds about 7,000 concurrent upstream UDP
  sockets and releases them over roughly 6 to 8 s; this happens with the default and the 512-response cache
  alike, so it is not a small-cache effect. The "DNS traffic during quiescence" failures are that drain: the
  resolver is still sending upstream queries when the sampled quiescence interval starts.
  Inference (labelled): the single "missing :53" sample is a probe artefact, not a closed listener.
  `/proc/net/udp` is produced by `udp_seq_start` / `udp_get_idx` (Linux v6.18 `net/ipv4/udp.c` lines 3352-3367,
  fetched raw): each `read()` page restarts the walk from bucket 0 and skips `*pos - 1` entries, and the bucket lock is released
  between pages (`udp_seq_stop`, lines 3386-3394). With about 7,000 sockets being created and destroyed between pages, an entry can
  be skipped. The running WSL kernel's own source was not inspected (version 6.18.33.2-microsoft-standard-WSL2); the
  citation is the upstream v6.18 file, so equivalence with the WSL build is unverified. Native process, container and TCP
  evidence agree that the listener existed.
- **PowerDNS, which gauge stayed non-idle.** In all four attempts the native gauges `concurrent-queries` and
  `taskqueue-size` were 0 in almost every sample (a transient 1 in 1 to 3 of 24 samples) and sampling ran to the 15 s
  deadline (24 samples). What never became idle is the kernel queue gauge: 10 resolver-to-authority TCP connections (resolver
  172.30.56.4 to the authority 172.30.56.3:53, `tcp` state 8 = CLOSE_WAIT) each carried 1 unread byte in the receive queue
  in every sample (24 of 24 in three attempts, 23 of 24 plus one missing snapshot in the last; the sockets table of one sample is in
  `<run>/loaded/evidence/quiescence/sample-0000/queues.json`). The baseline phases of the same runs had no such
  sockets. Inference (labelled): the 90-NS referral answers exceed the UDP size so PowerDNS retries over TCP, the
  authority closes its side, and PowerDNS keeps the half-closed connections without reading the final byte past the 15 s
  budget. No resource, native-activity or DNS gate other than the kernel queue gauge failed.

Decision: unchanged from Amendment 6: one third attempt for each of the four cells under the unchanged gates (the
causes above are properties of the resolver behaviour or of the probe, not reasons to alter a gate or a deadline). A
cell that fails a third time is declared not measurable for that gate, citing all three attempts and the evidence
above, as ADR 0036/0039 did.

### Amendment 8 (2026-12-08): third pilot attempts, four cells declared not measurable, study scope reduced to eight cells

Third attempts (budget of Amendments 6 and 7), unchanged gates, stopping rule applied:

| Cell | Attempt 3 raw run | Failed gate |
| --- | --- | --- |
| hickory default | `20261207T215458Z-rate-calibration-1199c64eaa` | DNS traffic occurred during the candidate quiescence interval |
| hickory calibrated | `20261207T215639Z-rate-calibration-ae550e2ea6` | same |
| powerdns default | `20261207T215824Z-rate-calibration-decdeb2d83` | quiescence sampling reached the deadline (final command timed out at the deadline edge); CLOSE_WAIT sockets with unread data in 23 of 24 samples |
| powerdns calibrated | `20261207T220010Z-rate-calibration-6068d38313` | same family; CLOSE_WAIT sockets with unread data in 20 of 24 samples before the deadline-edge command failure |

Decision: all four cells are declared **not measurable under the unchanged validity rules** and are removed
from the campaign scope (their attempts stay archived and are cited, nothing is relaxed, the quiescence budget of 15 s is not lengthened,
as for ADR 0036 and 0039). Reasons, each with evidence in Amendment 7: Hickory leaves about 7,000 upstream UDP sockets
draining for several seconds after the window and keeps sending queries into the quiescence interval (three of three
attempts of both cells, apart from one clock-offset and one probe-artefact failure in the first attempts), and
PowerDNS leaves resolver-to-authority TCP connections half-closed with unread data past the deadline (four of four
second/third attempts plus the two first attempts). The capacity-pilot evidence for the eight cells that passed
(Amendment 6 table) is selected unchanged. The study arm is therefore four resolvers (bind-9.18, bind-9.20,
unbound, knot-6) x two cache settings = eight cells, 40 pairs, instead of twelve cells and about 60 pairs. The
control-only calibration results of Hickory (S_min 256) and PowerDNS (S_min 1,024) stay reported in Amendment 4 as
calibration facts; they have no attack-phase result. Code and config: `ARMS["cacheflush-extension"]` lists the
four unavailable cells with this status text, and the study recipes `delegation-cacheflush-study.toml` and
`delegation-cacheflush-calibrated-study.toml` name only the four measurable resolvers (the pilot recipes keep all six as
the historical record).

Also recorded (a naming difference found while reviewing the implementation, not a measurement change): decision 2 wrote
the delegation targets as `ns<k>.fake<k>.fake<N>-<token>.` with k = 0..89; the implemented workload uses k = 1..90 and owners
`attack1..attack10000`. The counts (exactly 90 NS per owner, 10,000 unique owners, unique targets, TTL 86,400) are as
declared and covered by tests; only the first index differs.

### Amendment 9 (2026-12-08): protocol freeze and registration

Protocol `data/study/processed/protocol-4c6ea781bbdf1e0a5ed1e5d0` (arm `cacheflush-extension`, kind
`mitigation-cost-cacheflush-protocol`): status frozen, execution_ready true, 8 required cells, 40 required pairs, 4
unavailable cells (Amendment 8), one parameter set (1,000 attack QPS, 10 benign QPS, 10 s). Capacity evidence = the eight
first-passing pilots of Amendment 6, analysed offline with the current analyzer (analyses under
`data/pilot/processed/20261207T21*-rate-calibration-*-analysis-*`). Registration:
`data/study/campaigns/campaign-20261207T220547Z-0beafd1fa46c` (no native run executed by registration). Source,
configuration and lock are frozen from here: any change stales the protocol and needs fresh evidence and a new
registration, not mixed runs.

### Amendment 10 (2026-12-08): host crash during the campaign and scoped recovery (infrastructure interruption)

WSL crashed and restarted while the registered campaign `campaign-20261207T220547Z-0beafd1fa46c` was running (host uptime
about 1 minute at 07:57 local). 38 attempts had finished, all valid. The in-flight attempt
`pb83fec96f2e94d33aa04f32f777d4e51` (pair `p7380cc6169ce49859e28310836e499ba-u000014`, sequence 38, calibrated-cache cell, raw
`data/study/raw/20261207T234703Z-campaign-b83fec96f2`) was interrupted in its baseline phase; its eight containers were left in
Exited(255). Explicit scoped recovery (ADR 0029, `dns-lab campaign recover`) removed only that attempt's owned containers,
preserved the partial raw files and published the recovery report
`data/study/processed/20261207T234703Z-campaign-b83fec96f2-recovery-6704c20255` (manifest sha256 993b6ed2...). The attempt is
journaled as **failed, cleanup_verified true** with the error "Interrupted attempt retains incomplete/unusable raw evidence"
(no `summary.json` was ever written). This is an infrastructure interruption, not a measurement outcome; it consumes one of the
three attempts of that repetition under the unchanged budget. Nothing else on the host was touched. The campaign resumes
unchanged (serialized, memory check before each pair).

### Amendment 11 (2026-12-08, before any native run of it): declared finite continuation for the two missing repetitions

State: after the crash the original registration `campaign-20261207T220547Z-0beafd1fa46c` has 38 valid pairs and stays individually
incomplete. Missing: sequence 38 (knot-6, calibrated cache, repetition 3: attempt 1 interrupted by the crash, attempts 2 and 3
rejected with "Study native/Engine identity differs from its frozen capacity evidence", raw `20261208T045840Z-campaign-8efd9c44fd`
and `20261208T050120Z-campaign-187dd8f4dc`) and sequence 39 (bind-9.18, calibrated cache, repetition 5, never started).
Cause: `accounting_host.MemTotal` changed from 16376287232 to 16376291328 bytes across the reboot (NCPU 16 and the kernel
string are identical) and the frozen protocol binds the exact value. No gate is relaxed.

Why a plain continuation (ADR 0032 pattern with the identical protocol) is impossible: every attempt of the old protocol would be
rejected by the same identity check. Why re-piloting only the two affected cells is impossible: the protocol builder rejects
capacity evidence spanning different environments (`experiments/protocol.py:484-488`, "Capacity evidence spans different Docker,
topology or placement environments"; the environment includes the changed MemTotal), and a frozen protocol needs eligible evidence for
all eight cells.

Decision (finite; approved by the coordinator under the owner's standing instruction to continue the CacheFlush work to completion with supervision, the owner being absent at the time; the owner will review it afterwards; reviewed and accepted by the owner, Amendment 14):
1. No source, configuration, package or lock change. The new protocol must show an identical source inventory and identical
   inputs; the only differing bound field is the host environment (a diff of the two `protocol.json` files lists every difference).
2. Before any pilot, offline: the continuation's seeded condition order must reproduce the original prefix (the order key is a
   hash of seed and condition identity, independent of plan ids, `experiments/campaign.py:46-70`). If it does not, the continuation is
   abandoned and the 38/40 result is reported (option A).
3. One post-reboot pilot round for all eight cells, one pair each, as capacity evidence only: no scientific credit, never pooled
   into results, first pilot that passes every infrastructure gate selected, at most three attempts per cell, each re-run only after reading the
   previous outcome and citing its failed gate, no miss fraction or latency consulted.
4. Fresh registration of the new frozen protocol; only the two missing repetitions run (sequences 38 and 39 of the identical seeded
   order); three attempts per repetition; serialized; memory check; the outcome of every attempt is read before the next starts.
   Lesson recorded from the earlier runner error: a runner must stop after each attempt unless its journal outcome was inspected.
5. Reporting: the original registration stays 38/40 individually; the results use an explicitly annotated combined aggregation of 40
   pairs that labels the two continuation pairs, plus a sensitivity line computed from the 38 original pairs only stating whether any
   cell conclusion changes; the limits section lists the post-reboot pilots and the environment difference.
6. If the two pairs cannot be produced inside this budget, the 38/40 result is reported with this evidence.

### Operations note (post-reboot pilot round, 2026-12-08)

The first post-reboot pilot launch failed for all cells before any DNS work (rc 2, no raw evidence): "Plan inputs changed; generate a new
plan before materializing". The stored pilot plans hashed an older `experiments/protocol.py`, changed by the scope-reduction commit
7b49b87 after those plans were written. Cause: input-hash check in `experiments/plans.py`, not a change made for the continuation (no
source, config or lock change). The two pilot plans were regenerated from the unchanged source with `experiment plan`; the stale plans are
kept in `.tmp/cacheflush/pilots-stale/`. Only the protocol.py input hash, the plan id and the pair ids differ:
`delegation-cacheflush-pilot` p6ad7caae259b4a0a843318b91fe4a2fa -> p5ffd214e820f43259f83be27dbf4d7df;
`delegation-cacheflush-calibrated-pilot` p0ce9b3addf19462d81106b3a906a9421 -> p3b4bf5a826bf47e0b07290f5fcb34550. The rc 2 launches
materialized nothing, so they consume no attempt of the three-attempt cell budget. The pilot runner continues to the next cell after an
rc 0 run; each cell has one attempt and every outcome is read after analysis before any re-run.

### Amendment 12: post-reboot pilot round, outcome of the first pass and one re-run (2026-12-08)

First-pass outcome (infrastructure gates only; no miss fraction or latency was consulted). Seven of the eight cells were eligible
capacity evidence. The unbound default-cache cell (raw `data/pilot/raw/20261208T051227Z-rate-calibration-b21b9319bc`, analysis
`...-analysis-7ab1441f2f`) was ineligible with reasons `invalid-bounded-delivery` and `loaded:calibration`: in the loaded phase the attack
stream violated "input pacing differs from the bounded nominal schedule" (maximum schedule error 0.013459 s against the 0.01 s tolerance;
the benign stream and every count check passed). The frozen protocol builder reports exactly this one missing capacity cell, so no
protocol can be frozen from this round alone.
Decision: re-run only the unbound default-cache cell, attempt 2 of at most 3, same plan and repetition-1 pair, on the first-pass-selection
rule (the first attempt that passes every gate is selected; the failed attempt is retained). The other seven cells are not re-run.

### Amendment 13: continuation outcome (2026-12-08)

Eight post-reboot capacity pilots (seven passing on the first pass, unbound default-cache on its second attempt after the pacing gate of
Amendment 12) froze `protocol-a21e1564b422278646967137`. Comparison with `protocol-4c6ea781bbdf1e0a5ed1e5d0`: source and input hashes and all
other bound fields are identical; the only differing bound field is `environment.host.accounting_host.MemTotal` (16376287232 to 16376291328 bytes;
per-cell capacity evidence differs only in analysis/raw paths, manifest hashes and that field). The fresh registration
`campaign-20261208T052743Z-877c88f9a184` carries the identical seeded order (40 of 40 units; kernel ICMP defaults equal to the original). Sequences
38 (knot-6 calibrated repetition 3) and 39 (bind-9.18 calibrated repetition 5) were each valid on their first attempt with verified cleanup, run one
attempt at a time by `scripts/continue_cacheflush.py`. The study is 40 of 40 as an annotated combination (`scripts/publish_cacheflush.py`), with a
38-pair sensitivity line (no cell conclusion changes). Results: `docs/results/cacheflush-extension-2026-12-07.md`.

Interpretation limits added at Gate 5 review (wording only, no number changed): Unbound's default-cache cell is the lab-generated configuration
with cache knobs unset (binary defaults, 4 MiB msg and rrset), not the klutchell image's bundled `unbound.conf`; the BIND and Unbound S_min values
are upper bounds and Knot's is a measured doubling step; PowerDNS was excluded for a persistent kernel queue (CLOSE_WAIT sockets with unread data) and
Hickory for upstream DNS continuing into the quiescence interval, not for their cache behaviour; neither the Knot zero-miss outcome nor the BIND
calibrated failures has an established mechanism in this arm.

### Amendment 14 (2026-12-08): owner review of Amendment 11

The owner reviewed Amendment 11 after the continuation and accepted it; the combined 40-pair result stays the reported result. Reasons
recorded at the review: (1) the 38-pair original registration alone leaves knot-6 calibrated and bind-9.18 calibrated at four repetitions,
below the proposal's minimum of five per configuration (proposal section 3); (2) no validity gate, threshold, source, configuration or lock
changed, and the two frozen protocols differ only in host `MemTotal` (16376287232 to 16376291328 bytes; list-order aside, the per-cell capacity
evidence differs only in paths, manifest hashes and that value); (3) the 38-pair sensitivity line changes no cell conclusion (bind-9.18 calibrated
warm-set miss fraction 0.41 on four pairs against 0.44 on five, inside the per-run range 0.35 to 0.45; knot-6 calibrated 0 in both); (4) the same
finite-continuation pattern was accepted for the main study (ADR 0032). Limit kept: an unmeasured post-reboot difference beyond `MemTotal`
(for example a restarted Docker daemon or cold page cache) cannot be excluded; the post-reboot pilots passed every infrastructure gate and the
two continuation pairs fall inside the other repetitions' ranges, which is consistent with, but does not prove, comparability.

### Amendment 15 (2026-12-08): uncredited descriptive extraction of the 12 failed pilot attempts (ADR 0041), offline only

Decision: apply [ADR 0041](0041-uncredited-extraction-and-selection-bias.md) to the four cells declared not measurable in Amendment 8
(powerdns and hickory, each with the default and the calibrated cache). The 12 retained capacity-pilot attempts are summarized offline by
`scripts/cacheflush_uncredited.py`, which reuses the analyzer functions and the per-phase metric definitions of valid analyses and guards each
call so a refusal keeps its exact text and the dependent values stay missing. Outputs are new files only:
`data/pilot/processed/cacheflush-uncredited-20261208-b/` (the first run `...-20261208/` differs only in the wording of one refusal message and is
superseded; neither was overwritten) and the portable copy `docs/results/published/extensions/cacheflush-uncredited/` (`uncredited.json`
sha256 `05bf0b3f5cfb0548f054acdf30296fb9546640031b0fe2fbf0ecb645b7d117dd`, hashed `manifest.json`).

No new native or Docker run is made. Reason: ADR 0041 covers failed attempts of not-measurable cells, and new attempts would fail the same
unchanged quiescence gate and add no information beyond the existing raw evidence. No gate, deadline or budget changes.

Attempts (Amendments 6 to 8): hickory default `20261207T212344Z-rate-calibration-b1d4380611`, `...214638Z-...-40adde27ee`, `...215458Z-...-1199c64eaa`;
hickory calibrated `...213247Z-...-d273f37c78`, `...214819Z-...-2a2a9b107d`, `...215639Z-...-ae550e2ea6`; powerdns default
`...212919Z-...-cab4cb860f`, `...215004Z-...-d2ba0a002f`, `...215824Z-...-decdeb2d83`; powerdns calibrated `...213912Z-...-7f2e01dee0`,
`...215152Z-...-c338f2d35e`, `...220010Z-...-6068d38313`.

Outcome: 11 of 12 attempts have a complete baseline and a loaded phase whose client, CacheFlush (warm-up passed, TTL indicator 0 disagreements) and
delivery analyses ran; hickory default attempt 1 has only a baseline whose delivery analysis refuses the native clocks, so its metrics are missing.
All 12 failed inside the quiescence stage. Rows are labelled "uncredited: failed quiescence, not valid repetitions", never pooled and never added
to any cell. Descriptive counts are in [the results](../results/cacheflush-extension-2026-12-07.md#uncredited-descriptive-rows-adr-0041).
Correction note (Amendment 7 is not edited): its table lists powerdns calibrated attempt 2 (`c338f2d35e`) with "same deadline", but the archived
gate is a docker exec timeout of the `/proc/net` socket read at the quiescence deadline edge (0.106 s); powerdns default attempt 3 (`decdeb2d83`)
failed the same way on `rec_control get taskqueue-size`, and `6068d38313` on the socket read. They are deadline-edge failures of the quiescence
polling, as Amendment 8 describes. The Knot log markers do not apply to these resolvers. The 40-pair combined and 38-pair sensitivity valid
results are unchanged. Limits: n<=3 per cell, failed pilots, 10 s windows; no mechanism is claimed (the 5 s PowerDNS record-cache pruning of
Amendment 5 and Hickory's moka TinyLFU-style admission are context only).
