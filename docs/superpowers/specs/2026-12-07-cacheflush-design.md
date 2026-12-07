# CacheFlush extension arm: design

Status: design approved for implementation by the owner on 2026-12-07 (owner decisions below are
verbatim intent; items marked "builder call" were settled by the designer and may be refined only
before any pilot data is seen, with the reason recorded in the ADR). Branch
`feature/ali.pekisik/2026.12.07-cacheflush-extension`.

## Intent

The proposal (section 3, "Possible extension", reference [6]) allows related attacks of the same
family, such as CacheFlush, in the same harness. CacheFlush (Afek, Bremler-Barr, Danino, Shavit,
USENIX Security 2024; summarized in the OARC 43 slides of reference [6]) fills a resolver's LRU cache
with attacker-supplied referral NS records so that legitimate cached entries are evicted. The slides'
proposed mitigation is to discard anything beyond 100 RRs; they note Knot was not affected in the
authors' test. The study's main contribution stays the cost to legitimate clients: here, whether
previously cached legitimate answers are lost (cache misses, latency, failures) while an attack runs,
alongside resolver CPU/memory and attack upstream traffic.

This is a separate extension arm. The frozen 130-pair study and the existing extension arms are not
changed (ADR 0033 pattern).

## Owner decisions (2026-12-07)

1. Cache size: per resolver, "calibrated against the control". For each resolver the smallest native
   cache size that holds 100% of the warmed legitimate records with no attack is found, then a margin
   is added so that the control itself does not evict. The selection uses only no-attack control runs,
   never attack outcomes. Each resolver keeps its own native unit. The reduced size is explicitly a
   non-default lab setting.
2. Resolvers: the five current families (BIND 9.18, BIND 9.20, Unbound, Knot Resolver 6, PowerDNS
   Recursor) plus the official Hickory image (`hickory`). Hickory bounds its cache by response count,
   not bytes; that difference is reported, not normalized.
3. Variant: NS referral only (no CNAME-chain variant).
4. NS count per referral: 90, below BIND's observed 100-record RRset ceiling (Q05). The 1,500-NS
   main-study referral would only show that ceiling rejecting the insertion. Every attack query must
   bring a fresh, distinct delegation; the main study's 50 names x 200 repetitions cannot fill a cache.

## Goals

- Measure, per resolver, legitimate-client cache retention under a CacheFlush NS-referral load versus
  an idle baseline in paired runs, at a calibrated reduced cache size, five valid pairs per cell.
- Also measure each resolver at its native default cache size as a realism control (builder call:
  this gives 6 resolvers x 2 cache settings x 5 = about 60 planned pairs, matching the "~60 pairs"
  estimate given to the owner; Hickory's calibrated cell exists only if a runtime knob exists, below).
- Report: legitimate cache-miss fraction (primary), legitimate success, p50/p95 latency of
  successful answers, resolver CPU/memory, upstream attack queries/records/bytes per attack input,
  each relative to the paired baseline, with failure denominators and missing values kept missing.

## Non-goals

- CNAME-chain variant; DNSSEC-signed cells (builder call: unsigned only; Hickory signed is already
  not measurable, ADR 0039, and signing 10,000 delegations adds a confound unrelated to eviction).
- NXNS budget profiles (tightened/relaxed): CacheFlush cells use the `default` profile only.
- Disabling or raising any native record ceiling, scrub limit, NS-processing limit or localhost guard.
  If a resolver stores fewer than 90 NS (for example a native NS scrub limit), that is an outcome.
- Comparing cache sizes across resolvers as if equal numbers meant equal capacity.

## Anti-goals (a technically working result that would still be a failure)

- Choosing or changing the calibrated size, margin, warm set, attack rate or pilot after seeing any
  attack-phase metric.
- Selecting among several valid pilots without a pre-written rule (the 18-cell gap in
  `docs/results/pilot-selection-audit.md`). Rule here: the first pilot that passes every infrastructure
  gate is selected; a re-run is allowed only after a recorded failed/invalid gate or an analyzer-source
  change, and the reason is written in the ADR amendment before the re-run.
- Presenting reduced-cache results as a vulnerability of default deployments.
- Refreshing the warmed entries' LRU position before the measurement window (any probe query for a
  warmed name between warm-up and the window changes what is measured).

## Approaches considered

- A. New extension arm in the existing registered pipeline (chosen): new workload variant, new
  experiment recipes, protocol arm, registration/checkpoints, offline analysis and reporting reuse
  the provenance, immutability, delivery/headroom/quiescence and aggregation machinery.
- B. Standalone script outside the pipeline: rejected; it would lose raw immutability, manifests,
  protocol binding and paired validity rules the project requires.
- C. Reuse the main 1,500-NS workload unchanged: rejected by decision 4.

## Design

### Workload (attack)

- Fresh delegations: each attack query row has a unique owner under a unique delegated zone in the
  run namespace (one pass, no repetition). Each delegation has exactly 90 NS records whose targets lie
  in namespaced external TLDs, like the main study (the isolated-sink target policy is retained, so
  target lookups go to the closed-DNS sink). No glue for out-of-bailiwick targets, as in the original.
- Row count = attack rate x send window (1,000 QPS x 10 s = 10,000 rows, 900,000 NS records, if the
  pilot confirms the main study's 1,000 QPS). The authority must load this zone within the existing
  readiness limits; verify load time and memory in smoke, and record them.
- NS TTL: long (builder call: 86,400 s) so expiry cannot be confused with eviction.
- Generated deterministically from a seed plus the run namespace token; hashed and archived like the
  existing materializer outputs; never overwrite original dnssim files.

### Workload (legitimate)

- Warm set: W distinct legitimate names in the benign namespace with explicit A records (not only a
  wildcard expansion; builder may keep the wildcard if each expanded name is cached per qname natively
  and this is shown in smoke), long TTL (86,400 s), content checked as today (A212-style expected
  answer, not NOERROR alone).
- Phase sequence for both baseline and load: native cache reset and proof (existing per-adapter
  mechanisms; Hickory restart) -> warm-up: query every warm name once at low rate and require the
  expected answer -> no further query of warm names -> measurement window: the benign stream queries
  each warm name exactly once, in a seeded order, at <= 10 QPS (with the attack stream concurrently
  in the load phase) -> existing quiescence/observer shutdown.
- W = number of benign queries in the window (builder call: rate x window, e.g. 10 QPS x 10 s = 100),
  so each name is tested exactly once.

### Cache-hit evidence (primary metric)

- A legitimate window query is a miss when the resolver sends an upstream query for that qname (any
  type) to the authority/root during the window, observed in the resolver capture and correlated to the
  benign query by name and time. Otherwise, with a correct answer, it is a hit. A failed or wrong answer
  is a failure, kept separate from hit/miss.
- Native cache dumps/counters, where an adapter has them (BIND, Unbound, PowerDNS, Knot counters), are
  secondary evidence collected outside measurement windows only.

### Cache size calibration (decision 1)

- Native knobs (verify each from actual binary/config output before use; preserve native names/units):
  BIND `max-cache-size` (bytes); Unbound `msg-cache-size` and `rrset-cache-size` (bytes, scaled
  together in their default ratio); Knot `cache.size-max`; PowerDNS `max_cache_entries` and
  `max_packetcache_entries` (entries, scaled together in their default ratio); Hickory: the recursor
  cache size key if the 0.26.4 binary accepts one at runtime.
- Record each binary's native floor/rounding (for example a minimum cache size enforced by the
  binary) from logs or docs; a request below the floor is reported with the effective value.
- Search (builder call): start at the native floor, double until the no-attack control keeps 100% hits
  in 3 consecutive control runs; the smallest such size is S_min. The study size is 2 x S_min (margin,
  builder call). Calibration runs are control-only; no attack traffic is ever generated during
  calibration. Archive every calibration run; they are not campaign repetitions.
- If a resolver has no runtime cache-size knob (possibly Hickory), its calibrated cell is declared not
  measurable before any pilot, and only its default-size cell runs. Never patch the source to add one.
- If the native default is itself at or below 2 x S_min (Unbound's default is small), the two cells
  coincide in size; record this and keep both cells as declared (they then serve as a repeat check).

### Cells, protocol and campaign

- Arm `cacheflush-extension`, protocol kind `mitigation-cost-cacheflush-protocol`, recipes per cache
  setting (`cacheflush-study` default size, `cacheflush-calibrated-study` calibrated size), resolvers
  BIND 9.18, BIND 9.20, Unbound, Knot (`knot-6`), PowerDNS, `hickory`; `default` profile; unsigned.
- Capacity pilots per cell bound into the protocol exactly as other arms (delivery, headroom,
  quiescence, resources, native identity); pilot selection rule above.
- Five valid pairs per cell, seeded order, fresh namespaces, three-attempt budget, scoped recovery,
  invalid/failed attempts retained (ADR 0027 to 0030). Native work serialized (ADR 0042).
- Existing arms and protocol bytes stay identical; their tests must keep passing unchanged.

### Analysis and reporting

- Offline analysis from immutable raw archives with source provenance, as other arms.
- New per-pair fields: warm-set size, hits, misses, failures, miss fraction; existing client,
  latency (p50/p95), CPU/memory and capture factors. Aggregates per cell with failure denominators.
- Results document `docs/results/cacheflush-extension-2026-12-07.md` (portable tables/figures like the
  other extension arms) plus ADR 0044 with pre-declared decisions and post-collection amendments, and
  a `docs/experiments/cacheflush.md` method page. Update `docs/planning/proposal-compliance.md`,
  `docs/planning/methodology-rationale.md`, AGENTS.md current-result paragraph, and the README if it
  lists arms.

## Constraints

- Project rules in AGENTS.md apply in full (isolated lab, pinned images, raw immutability, measured
  resolvers separate from generators/authorities, native names/units, missing stays missing, quiet
  background execution, Graphify refresh, Conventional Commits without AI attribution).
- No full load experiments in unit tests; unit tests cover generation, calibration search logic,
  hit/miss classification, protocol binding and aggregation.

## Left to the builder

Module boundaries, file names beyond those listed, CLI subcommand names, exact correlation window for
hit/miss, figure styles, and any harness fix needed for the larger authority zone, provided it is
recorded and does not change the frozen arms.
