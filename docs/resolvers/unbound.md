# Unbound support

## Binary and packaging provenance

The [pinned spec](../../configs/resolvers/unbound.toml) selects Unbound **1.26.2** on linux/amd64.
The binary's `unbound -V` output confirms that release and records its configure flags, linked
libraries and modules. NLnet Labs lists the release on its [download page](https://nlnetlabs.nl/projects/unbound/download/).

The image is the community-maintained [klutchell/unbound](https://github.com/klutchell/unbound-docker),
not an official NLnet Labs image. It is pinned by digest in the spec. Its OCI labels declare source
revision `e9d23e8311c77e26132031733ed29e1c31ef52e0`; the corresponding
[Dockerfile](https://github.com/klutchell/unbound-docker/blob/e9d23e8311c77e26132031733ed29e1c31ef52e0/Dockerfile)
is inspectable. Labels and binary build output are retained; they are not a reproducible-build attestation.

## Native profiles

| Profile | `max-sent-count` | Source |
| --- | --- | --- |
| default | 32 in the selected binary | Unset in the rendered config; observed from the binary and running process. |
| tightened | 16 | Explicit native override. |
| relaxed | 128 | Explicit native override. |

These values are for functional checks and still need pilot calibration. The knob limits sent queries
and resets at referrals/query restarts; it is not equivalent to BIND's `max-recursion-queries`.
See the [native configuration reference](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html#unbound-conf-max-sent-count).

The adapter also observes `max-query-restarts=11`, `max-global-quota=200` and
`num-queries-per-thread=2048` in this binary. It rejects mismatched file/runtime settings, wrong patch
versions and profiles that do not bracket the observed default. It never silently substitutes a BIND knob.

```bash
make setup
make check
make lab-prepare RESOLVER=unbound
make lab-smoke RESOLVER=unbound PROFILE=default
make lab-smoke RESOLVER=unbound PROFILE=tightened
make lab-smoke RESOLVER=unbound PROFILE=relaxed
```

The direct equivalent is `uv run --locked dns-lab lab smoke --resolver unbound --profile default`.
Preparation downloads artifacts separately; smoke launches only the already-pinned local images.

## Readiness, configuration and cache proof

Unbound runs with explicit lab root hints, one worker, a root process and the iterator module.
DNSSEC validation is not part of these unsigned-zone functional checks. Stale serving and prefetch
are disabled. These are declared lab choices; default refers only to the swept native limit.
The original NSD authorities, client and packet capture still come from dnssim.

The control endpoint is `/var/unbound/control.sock` inside the resolver container, not a host mount
or published port. `unbound-control status` establishes readiness. `unbound-checkconf` checks native
configuration; `-o` reads binary defaults and configured values; `get_option` confirms running values.
See [checkconf](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-checkconf.html).

After successful recursive resolution, a native `dump_cache` must contain the expected benign A
record with a positive TTL. The adapter flushes response/negative/infrastructure state and requires
a complete new dump with no live benign record, then verifies a successful recursive refill. It accepts
neither an incomplete dump as absence nor an expired RRset as a live cache hit. Native command
semantics are in the [control manual](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-control.html).

This proves removal of the known cached answer alongside successful native reset operations; it
does not inspect every internal cache structure. For the measured campaign, outstanding requests
must also be drained/handled by the run engine before reset.

## Local validation on 2026-12-05

| Check | Profile | Local run ID |
| --- | --- | --- |
| Unbound 1.26.2 | default | `20261205T072630Z-5f49b270` |
| Unbound 1.26.2 | tightened | `20261205T072639Z-40a8c320` |
| Unbound 1.26.2 | relaxed | `20261205T072648Z-8daa1a82` |
| BIND 9.18.50 regression | default | `20261205T072657Z-44c92ede` |
| BIND 9.20.31 regression | default | `20261205T072704Z-f47d9b75` |
| Historical BIND regression | default | `20261205T072711Z-5327c5c2` |

All six checks completed with successful project-scoped cleanup. The three Unbound runs proved the
expected DNS answer, native settings, cache expiry/refill and resolver queries to the lab root and
authority. The initial cache-parser attempt `20261205T072416Z-e074e65f` failed closed because its
section-marker expectation did not match the actual dump; that failed evidence and cleanup record
are preserved. Parsing now checks the observed complete `START_RRSET_CACHE`/message-cache/EOF structure.

Evidence remains under `data/smoke/raw/<run-id>/`, ignored by Git. In addition to the common smoke
artifacts, native runs retain `compose.resolver.json`, `resolver-image.json`, `resolver-status.txt`,
`resolver-version.txt`, `resolver-settings.json`, `resolver-checkconf.txt`,
`resolver-native-options.json` and before/after cache dumps. BIND retains its own native files.

The [adapter contract](../../src/dns_mitigation_lab/resolvers/base.py) keeps these native differences
outside lab orchestration. These checks do not run attack workloads, measure mitigation cost or
satisfy the study's five-repetition requirement. Next: Knot Resolver 6 and PowerDNS Recursor adapters.
