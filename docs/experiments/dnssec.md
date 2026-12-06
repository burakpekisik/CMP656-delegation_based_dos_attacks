# Owned-root DNSSEC functional validation

`dnssec-check` is a distinct functional diagnostic. It signs the original owned root/authority
zones, enables native validation with an owned root DS anchor, and checks packet-backed positive,
bogus, checking-disabled and distinct-negative controls. It runs no original attack/benign input
stream and collects no CPU/memory cost measurements:

```bash
make plan EXPERIMENT=delegation-dnssec-check > .tmp/dnssec-plan.json
make experiment-dnssec-check PLAN=.tmp/dnssec-plan.json PAIR_ID=<default-pair-id>
```

The plan keeps unexecuted stream rates absent and at least five planned repetitions. Individual
component checks do not complete scientific repetitions. Both prepared phases retain all original
50 × 1,500 delegation NS records and all original query files; their diagnostic probes are separate.
The distinct archive kind is `paired-dnssec-check`, with `workload_executed=false`. Native probing
and its outputs are explicit, rather than described as no DNS traffic.

## Original records, native interpretation and signing

The pinned original image provides BIND 9.16.6 `dnssec-keygen`, `dnssec-signzone`, `dnssec-dsfromkey`
and `dnssec-verify`, with NSD 4.5.1 as the actual authoritative parser. A temporary network-none,
unprivileged tool container uses one signing worker, ECDSA P-256 KSK/ZSK pairs, SHA-256 DS records,
one-hour inception allowance and seven-day signature validity. Actual versions, image inspection,
commands, timestamps, stdout/stderr, keys and hashes remain in each phase's signing evidence.
Private keys stay under a mode-0700 directory outside every native config mount; native containers
receive only public signed zones and their public root anchor.

The original root has no `$TTL`. Actual parser interpretations differ: NSD uses 3,600 seconds for
omitted TTLs, the BIND signer initially used the SOA minimum 86,400, and a different host parser
propagated the later explicit 172,800. Signing therefore starts from `nsd-checkzone -p` output with
native TTLs explicit. Original raw bundle bytes remain untouched. The signed record set must contain
every native original owner/type/TTL/RDATA unchanged; permitted additions are DNSSEC records, the
child DS and the separate control below. The initial incompatible derivation failed its preservation
guard and remains retained. The canonical output is a derived interpretation, not a replacement for
original-source provenance.

An additional `bogus` owner inside the phase's benign namespace is signed with A213, then only its A
RDATA is changed to A214 while its RRSIG remains. The pristine signed zone still passes the native
cryptographic verifier. Signed/served/canonical/original hashes remain separate. This deliberately
corrupted control is confined to this diagnostic. The separate
[signed measurement pilot](signed-measurements.md) requires a clean derivation with no additional
bogus owner; its served records must equal the pristine verified signed set.

## Native validation treatment

| Family | Explicit lab validation setting |
| --- | --- |
| BIND | `dnssec-validation yes` and one static root DS; public-root automatic trust is unused. |
| Unbound | `validator iterator` with the read-only owned `trust-anchor-file`. |
| Knot | Manager DNSSEC enabled with a read-only owned anchor; final Lua removes the root keyset and reloads the owned file. |
| PowerDNS | `dnssec.validation=validate` and an explicit root `trustanchors` entry replacing bundled root anchors. |

Root hints and all network endpoints stay owned/internal. Existing native query budgets, localhost
protections and full referral shape remain. These are controlled validating lab configurations,
not a claim of full factory defaults. In particular PowerDNS's `process` factory mode validates
only clients requesting AD/DO; forcing validation is an explicit treatment. Native version/config
snapshots preserve the chosen mode and anchor alongside the original native budget settings.

Native interfaces are checked against the [BIND guide](https://bind9.readthedocs.io/en/stable/dnssec-guide.html),
[Unbound configuration reference](https://www.nlnetlabs.nl/documentation/unbound/unbound.conf/),
[Knot 6.5.1 schema](https://raw.githubusercontent.com/CZ-NIC/knot-resolver/dc7030fd6bf93e22feb52f8956477f8c55626441/python/knot_resolver/datamodel/dnssec_schema.py)
and [PowerDNS settings](https://docs.powerdns.com/recursor/yamlsettings.html#dnssec-trustanchors).
Binary acceptance, raw running/config evidence and actual native DNS behavior remain necessary.

The signed Knot cold preflight has one external completion plus an observed internal resolution.
Its native request/answer counters are reconciled at both endpoints; every completed answer must
have zero cached-flag increment for the cold proof. Warm proofs still require exactly one answer
and one cached increment. Mixed cached internal work is ambiguous. This accounting closes the
observed counter bracket only; it does not establish full future/background drain. Two rejected
preflight attempts remain archived with their native counter evidence.

## Controls and capture evidence

Each phase verifies the original A207 sentinel and the namespaced A212 wildcard with DO set and
AD unset in queries. Replies require the expected A content, correct owner/class, positive TTL,
RRSIG and native AD. The corrupted control must return SERVFAIL without an answer/AD. Its separate
CD query must return A214 with the retained signature and no AD, showing reachable signed data
rather than an unavailable authority. CD is used only for this explicit negative control.

The native client records its actual socket tuple, request/response wire, affinity and wall/monotonic
brackets. Every datagram must occur exactly once in independent client/resolver captures; raw packet
timestamps must lie inside the native brackets with the explicit five-millisecond allowance.
Complete three-point capture shutdown/cardinality/zero-drop evidence stays mandatory. Sink captures
can legitimately be empty. No resource omission is reported as zero CPU/memory.

After an explicit native cache reset, two fresh absent names outside the benign wildcard require
NXDOMAIN, AD, NSEC and its RRSIG. The first denial must contain a positive-TTL NSEC interval covering
both distinct owners. A first probe with upstream transport records followed by zero such records
for the second probe is labeled observed distinct-name aggressive-cache behavior. Whole-probe
intervals include a conservative clock allowance and all outgoing UDP/TCP records to the owned
root/authority, including transport bookkeeping. Missing first-path or common-NSEC evidence stays
`not-established`; it is not forced into cache success or a resolver failure.

This is a bounded validating/cache capability check. It does not measure attack protection,
mitigation cost, profile trade-offs or a calibrated campaign. Clean signed measured-run integration
now has its own pilot path; per-arm/profile calibration and protocol/target/version freeze remain work.
The ordinary offline measured-run analyzer does not accept this diagnostic archive kind or pretend
that derived signed served zones equal their original unsigned bundle bytes.

## Local validation on 2026-12-06

509 tests pass on Python 3.11/3.13 with lint/config/package checks. Five completed native pairs
provide ten phases and thirty zero-drop captures. Twenty expected signed A answers, ten native
bogus-signature rejections, ten CD accessibility controls and twenty authenticated negative answers
are independently reconstructed. All five selections show the bounded distinct-name NSEC behavior
in both phases. The audit recomputes DS records from actual KSKs, checks pinned tool images and
private-key permissions, compares original native records with pristine/served signed sets,
verifies all 75,000 delegation records and packet/clock/native evidence, and leaves 1,302 raw files
unchanged. Scoped container/network cleanup is complete. No measured campaign or cost claim follows.

| Selection | Completed raw pair under `data/pilot/raw/` |
| --- | --- |
| bind-9.20 | `20261206T013147Z-dnssec-check-c50ad310a2` |
| bind-9.18 | `20261206T013633Z-dnssec-check-b1b03beb6c` |
| unbound | `20261206T013812Z-dnssec-check-54cc38cd98` |
| powerdns | `20261206T013954Z-dnssec-check-4456cd0ec9` |
| knot-6 | `20261206T014740Z-dnssec-check-2f7dc0ffc5` |
