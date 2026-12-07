# Hickory DNS recursor support (optional extension, ADR 0039)

Hickory DNS 0.26.4 (tag v0.26.4, commit 12fd043e6b3a7d56c5a53170ed0e7c6517cb96aa) is an optional
proposal extension. It is outside the frozen 130-pair study and the existing extension arms. The
unsigned `hickory-extension` protocol is frozen and collected (three measurable cells, relaxed declared not measurable); see
docs/results/extension-arms-2026-12-07.md section 6. Hickory itself labels its recursive resolver experimental.

## Images

- `hickory`: the official `hickorydns/hickory-dns` image, pinned by index digest
  `sha256:436fa0752f2c50b59020821938dab5b4fb9f81ee4fb21b4b4f67d1edcf6c4cbf`. `--version` prints
  `Hickory DNS named server 0.26.4`; binary sha256 `9e052c81...1ca5d`. Default profile only.
- `hickory-src`: lab builds from the same tag with [lab/hickory/Dockerfile](../../lab/hickory/Dockerfile)
  (rust 1.91.1-alpine pinned by digest, `cargo build --locked`, features `recursor,dnssec-ring,https-ring`,
  `-C target-feature=-crt-static`). The rustc commit ed61e7d7e242 matches the one embedded in the official
  binary. Features were matched by evidence: `--help` output is byte-identical to the official image and the
  accepted-config-key list (including the TLS/HTTPS keys, no prometheus) is identical. The official build
  flags are not published, so equality of features is inferred from those two observations, not proven.
  Provenance (source.patch, sha256 values, Cargo.lock hash, build log, jobs, rustc, `limit-defines.txt`) is
  stored in `/usr/share/hickory-lab-provenance` of each image with a verified MANIFEST. Disclosure:
  source-default used CARGO_BUILD_JOBS=2 and the variants 4; binaries were not compared for
  reproducibility across job counts. The stripped binary of source-default differs from the official
  one (b2574376... versus 9e052c81...), so the two are compared behaviourally (below), not by identity.

## Native settings

All per-request limits are compile-time constants in `crates/resolver/src/recursor/handle.rs` of the tag:
`MAX_GLUELESS_FOLLOW` = 5 (line 1142) and `MAX_QUERIES_PER_REQUEST: u8` = 200 (line 1145). They are not
configurable. Variants change only `MAX_GLUELESS_FOLLOW`: 5 (source-default), 2 (tightened), 20 (relaxed).
Runtime keys left at native defaults and recorded: `recursion_limit` 24, `ns_recursion_limit` 24,
`qname_minimization` Strict, `deny_server` (native list incl. 127/8 and RFC1918). `allow_server` is set to
exactly the lab root, authority and sink /32 addresses (offsets 2, 3, 6 of the lab subnet). Logging is `-q`
and `--workers 1`, mirroring the single worker of the other adapters (BIND `-n 1`, Unbound `num-threads: 1`,
Knot `workers: 1`, PowerDNS `threads`/`tcp_threads` 1). The actual /proc task count is 2 (one runtime
worker plus the main thread) and is archived per phase.

## Cache reset and readiness

There is no flush control. The adapter runs the daemon under a small shell supervisor and resets the cache by
terminating the daemon, which the supervisor restarts (the container and its shared network namespace stay).
This also clears the name-server and connection caches and process warm state; the other adapters only flush
answers. Evidence per reset: fresh PID, supervisor start/exit log, and before/after probes. The probe brackets
the resolver namespace's kernel UDP datagram counters (`/proc/net/snmp`) around one client query. A cache hit has
exactly one inbound and one outbound datagram and a decremented TTL; a miss shows at least two upstream queries
and replies, the full TTL and the new PID. Capture-based corroboration exists only where the capture container
is active (smoke); preflight keeps observers idle, so the kernel counters are the in-run evidence. Smoke result:
the official image and all three variants show hit delta 1/1 and miss delta 5/5.

## Activity and quiescence

Hickory exposes no pending-work gauge or metrics endpoint in this binary. Activity snapshots record the gauges as
`unavailable` (never zero) and a separate, labeled rule: all kernel task states of the daemon are sleeping.
Quiescence still requires the existing kernel socket-queue and capture-silence checks. Other families keep their
rules unchanged; re-analysis of four archived unsigned rate pilots (bind-9.20, unbound, knot-6, powerdns) gives
byte-identical `analysis.json`.

## DNSSEC (owned-signed is not measurable for v0.26.4)

The trust anchor is an explicit owned KSK DNSKEY file derived from the signed root zone and checked against the
owned DS (`dnssec_policy.ValidateWithStaticKey.path`). The native snapshot records the configured mode only;
Hickory has no way to read it back.

The owned-root diagnostic (`dnssec-check`) failed for both images with only "Namespaced benign control did not
resolve within the bounded readiness window" (retained: `data/pilot/raw/20261207T181621Z-dnssec-check-3154689b89`
and `20261207T181712Z-dnssec-check-8428ad7f0b`; the resolver ran with `-q`, so those archives hold no resolver log).
The mechanism was reproduced afterwards by the committed script `scripts/hickory_wildcard_dnssec.py`; its retained run
is `data/pilot/raw/20261207T183431Z-hickory-wildcard-dnssec` (manifest.json with sha256 of every file). It reuses the
clean signed zones of the archived signed pilot `20261206T052744Z-signed-rate-calibration-3f4f6fb408` and runs the
official image and source-default with `RUST_LOG=warn,hickory_net::dnssec=debug`.

Verified (from that run):
- Sentinel `firewall.home.lan` with +dnssec: NOERROR with AD, in both images.
- The namespaced benign wildcard name `b0.b-...-u000007-b.home.lan` (zone answer A 127.0.0.212): SERVFAIL, without
  AD, in both images, also with +cd and with +dnssec. The resolver logs three times
  `nsec1 proof for <name>, returning Bogus: no NSEC record matches or covers the wildcard name` and
  `returning Nsec error ... Bogus`.
- The same name asked straight of the authority with +dnssec: NOERROR, answer RRSIG with labels field 3 (the name has
  4 labels, so a wildcard expansion), and the authority section carries `*.b-...-u000007-b.home.lan. NSEC dhcp5.home.lan.`
  with its RRSIG (`zone-nsec-around-wildcard.txt` shows the chain).
- The served zone verifies with BIND 9.16.6 `dnssec-verify` (`dnssec-verify-served-authority-zone.txt`, and the archived
  signing run's `dnssec-verify` calls for both zones returned 0).
- The same wildcard is validated by the other families: in the archived signed study analyses
  (`data/study/processed/*-signed-campaign-*-analysis-*`, baseline phases that issue only the benign namespace) the
  minimum valid-answer success is 1.0 for bind-9.18 (16 pairs), bind-9.20 (17), unbound (20), powerdns (15) and
  knot-6 (6).
- Source location of the log text in the tag: `crates/net/src/dnssec/mod.rs:2020` (v0.26.4).

Inferred, not verified: an RFC 4035-valid wildcard expansion proof (the covering NSEC for the query name is present) is
rejected because the expansion branch at `mod.rs` lines ~1976-1990 calls `find_nsec_covering_record(&wildcard_name, ..)`,
which requires strict coverage of a name that exists as a wildcard owner. Not tested: any newer code. `git log
v0.26.4..origin/main` on the upstream repository (main HEAD c20491bdf8e5, fetched 2026-12-07) shows wildcard-related
NSEC commits that are not in the tag (`eb3c719ad` "Verify wildcard expansion for all RRsets", `d394caf0a` "Clean up old
positive response wildcard checks", and a later move of the logic into `crates/net/src/dnssec/nsec.rs`). Their effect on
this case is unknown, and an unreleased commit is not built for the study.

Decision: a validator failure on a valid wildcard answer means the owned-signed arm is not measurable for Hickory
0.26.4 (a finding, like BIND 9.16.2). No signed pilots were run.

## Capacity pilots (unsigned, isolated sink, 10 s, benign 5 QPS)

Single pairs per cell; they are not repetitions. Evidence directories are under `data/pilot/raw/` and
`data/pilot/processed/` (names in the ADR amendment). Upstream queries are namespace-tagged counts per attack input.

| Cell | QPS | Upstream/in | Root/in | Benign success | dCPU resolver | Interval max CPU |
| --- | --- | --- | --- | --- | --- | --- |
| hickory default | 25 | 5.416 | 4.200 | 1.00 | +0.042 | 0.20 |
| hickory-src default | 25 | 5.416 | 4.200 | 1.00 | +0.040 | 0.19 |
| hickory-src tightened (2) | 25 | 3.016 | 1.800 | 1.00 | +0.034 | 0.16 |
| hickory-src relaxed (20) | 25 | 17.416 | 16.200 | 1.00 | +0.066 | 0.32 |
| hickory default | 1000 | 0.224 | 0.142 | 1.00 | +0.235 | 1.00 |
| hickory-src default | 1000 | 0.158 | 0.107 | 0.98 | +0.132 | 0.74 |
| hickory-src tightened | 1000 | 0.209 | 0.053 | 0.96 | +0.218 | 1.00 |
| hickory-src relaxed | 1000 | 0.991 | 0.462 | 0.30 | +0.822 | 1.00 |

Interpretation limits: at 25 QPS the primary knob clearly binds (root queries per input follow 2/5/20 at roughly
0.8x) and source-default equals the official image exactly. At 1,000 QPS the single worker saturates; source-default
and official differ (0.158 vs 0.224 upstream/in), so one pair cannot establish equivalence at that rate. All
pilots passed delivery, headroom and quiescence checks as defined (sampled, bounded); the relaxed 1,000 QPS pair
has 30% legitimate-client success and about 1.5 GB sampled memory, which are outcomes, not infrastructure failures.
