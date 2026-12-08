# CacheFlush extension arm

Design and decisions: [ADR 0044](../decisions/0044-cacheflush-extension.md) and
[design](../planning/cacheflush-design.md). This page documents what exists in the code and how to run it.
No results are claimed here; results go to `docs/results/cacheflush-extension-2026-12-07.md` once measured.

## Workload

`workloads/cacheflush.py` builds, per phase: W explicit long-TTL warm A records, D fresh delegations of 90 NS
records each (TTL 86400, targets under an attack-namespaced fake TLD), the original root zone with the
isolated-sink wildcard, and seeded window, warm-up and attack query orders. The original dnssim files and
generators are never modified. Rates: attack 1,000 QPS x 10 s (10,000 delegations), benign 10 QPS x 10 s
(W = 100).

## Phase sequence

Cache reset and proof, final reset, warm-up (`experiments/cacheflush.py`: sequential `dig` per warm name with
its own `warmup.pcap`; invalid unless every name is answered and fetched upstream), then the usual window
collectors and dnsperf streams. Calibration controls run only the idle-baseline phase.

## Classification

`measurements/cacheflush.py`: per warm name, hit (valid answer, no upstream query for that name), miss
(upstream query with that qname at or after the client send time minus 5 ms) or failure. Two miss fractions
are reported (of answered, of warm set). Native log markers (Knot "stuck cache cleared", "LMDB refusing
writes", CRITICAL) are counted per run as secondary evidence only.

## Cache settings

Default cells leave every cache knob unset. Calibrated cells set the native knobs of ADR 0044 (BIND
`max-cache-size`, Unbound `msg-cache-size`/`rrset-cache-size`, Knot `cache.size-max`, PowerDNS
`recordcache.max_entries`/`packetcache.max_entries`, Hickory `response_cache_size`) and each snapshot records
requested, default and running values.

### Evidence limits of the cache settings

BIND, Unbound, Knot and PowerDNS record requested, canonical/configured and live (running) values from their
native controls. Hickory has no running-state interface: its cache evidence is the rendered TOML plus a
successful `hickory-dns --validate` (the key lives in the `[zones.stores]` table, where the binary accepts it;
at the top level the binary rejects it as an unknown field). The effective size is shown only behaviourally,
by the control-only calibration (decision 7); no claim is made that the process holds exactly that many
entries. A default-size cell must find no explicit value, and every adapter raises when it does.

## Commands

```
uv run dns-lab experiment cacheflush-calibrate --resolver knot-6            # full search
uv run dns-lab experiment cacheflush-calibrate --resolver knot-6 --size 65536  # one control run
uv run dns-lab experiment cacheflush-calibrate --resolver knot-6 --analyze RAW_DIR
```

Searches run native work serialized under the shared lab lock after a host-memory check (ADR 0042). Search
outputs are archived under the pilot processed directory in `cacheflush-calibration/`.

## Scenarios and arm

Scenarios `cacheflush-default-cache`, `cacheflush-calibrated-cache`, `cacheflush-calibration`; arm
`cacheflush-extension` (protocol kind `mitigation-cost-cacheflush-protocol`), default profile, unsigned, six
resolvers, five valid pairs per cell. Calibrated recipes are added after the searches (ADR 0044 amendment 1).

## Operations log

- 2026-12-07 to 08: smoke (six resolvers, default cache) and control-only searches; one failed smoke run (code defect, retained) and Knot search re-runs under ADR 0044 amendments 2 and 3. Results and run ids: ADR 0044 amendment 4.
- 2026-12-08: full per-run control analyses archived (ADR 0044 amendment 5): 33 valid control runs, TTL indicator agreement 3,299 of 3,300, warm-up to window gap 0.83 to 1.04 s, PowerDNS pruning explained from rec-5.4.9 sources.
- 2026-12-08: host (WSL) crash during the campaign at attempt 39 of the journal (sequence 38); scoped recovery published `20261207T234703Z-campaign-b83fec96f2-recovery-6704c20255`, cleanup verified; ADR 0044 amendment 10.
- 2026-12-08: runner lesson: a campaign runner must not start the next attempt before the previous journal outcome is read; the post-reboot attempts 2 and 3 of sequence 38 were consumed by the MemTotal identity gate because attempt 3 started before attempt 2's outcome was read (the gate would have failed it anyway). Continuation declared in ADR 0044 amendment 11.

- 2026-12-08, post-reboot pilot round: the first launch failed for every cell with rc 2 ("Plan inputs changed; generate a new plan before
  materializing") because the stored pilot plans hashed a `protocol.py` older than 7b49b87. The plans were regenerated from the unchanged
  source (stale copies in `.tmp/cacheflush/pilots-stale/`; plan ids p6ad7caae... -> p5ffd214e..., p0ce9b3ad... -> p3b4bf5a8...). No raw
  evidence was produced by the rc 2 launches, so no attempt was consumed. See ADR 0044, operations note.

- 2026-12-08, continuation: eight post-reboot pilots (unbound default-cache re-run once after a 13.5 ms schedule error, ADR 0044 Amendment 12); the
  frozen protocol protocol-a21e1564b422278646967137 differs from the original only in host MemTotal; the two missing pairs were collected with
  `scripts/continue_cacheflush.py` (one attempt per invocation, both valid on attempt 1) under campaign-20261208T052743Z-877c88f9a184; the
  combination is published by `scripts/publish_cacheflush.py` (annotated, plus a 38-pair sensitivity file). One earlier publish call created an
  aggregate directory (`cacheflush-extension-20261207-aggregate-b2b36de5d1`) before failing at rendering because the optional report dependency group
  was not selected (`uv run --locked --group report`); it is an unreferenced immutable leftover. Results: docs/results/cacheflush-extension-2026-12-07.md.

- 2026-12-08, uncredited extraction (ADR 0041, ADR 0044 Amendment 15): `uv run --locked python scripts/cacheflush_uncredited.py OUT RAW_DIR...` over the 12 failed PowerDNS/Hickory pilot attempts; offline and read-only, new output files only, no native run. Output in `docs/results/published/extensions/cacheflush-uncredited/`.

## Script lint reformat (2026-12-08)

`scripts/publish_cacheflush.py` and `scripts/continue_cacheflush.py` were reformatted when `make lint` was extended to `scripts/`
(line wrapping, import order). The published manifest's `orchestrator_sha256` (`cf7f0e9e...`) identifies the publisher as committed in
`ca3ea0a`, before the reformat. The reformat is behaviour-neutral: the abstract syntax tree of `publish_cacheflush.py` is identical
before and after apart from its docstring text (the long `NOTE` string was re-split; implicit concatenation yields the same constant),
so the published outputs were not re-generated. `continue_cacheflush.py` differs only in import order.
