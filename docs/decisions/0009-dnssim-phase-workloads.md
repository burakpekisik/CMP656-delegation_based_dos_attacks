# ADR 0009 — Namespaced phase workloads from pinned dnssim inputs

Status: accepted for offline preparation and bounded functional validation, 2026-12-05.

## Context

Proposal sections 2/3 require extending dnssim's own workload generation and unique query names per
run. Its checked-in reproduction files contain 10,000 queries per stream, reusing 50 names 200 times;
the authority contains 50 referral owners with 1,500 NS records each. Running the historical scripts
directly would overwrite files; `genNamesToCheck.py` also fails Python 3 compilation with mixed-tab/
space indentation. `genAttackers.py` compiles, but neither script needs execution to adapt the data.

## Decision

Read the original generated files and generator source from a clean, exact pinned checkout. Record
their byte hashes, without executing or modifying upstream scripts. Preserve query order/multiplicity,
query type and referral fan-out. Consume exactly one supported planned phase and reject stale plan
inputs, pin/network mismatches, forged unsupported profiles and inconsistent query/referral structure.

Insert each stream's phase namespace below `home.lan` in query names. Match attack NS owners to
those query names; add the attack namespace to each NS target's original `fakeN` TLD, preserving
its three-label shape and avoiding cross-phase negative-cache reuse at the original TLD. Move the
original authority wildcard to the benign namespace, preserving its A answer `127.0.0.212`.
Retain fixed control records such as `firewall.home.lan A127.0.0.207`, and remap only exact server IPs.

Both baseline and loaded zones contain all 75,000 referrals with distinct phase names. The baseline
gets an empty attack query file; benign order/distribution and zone fan-out remain matched. Fresh
names do not imply every query within a phase is cold: original repeats remain, as does the required
cache-reset step before each measured phase.

Write a new bundle directory only, with output/source hashes and a final materialization manifest.
Never overwrite or resume an existing bundle, and never emit a completed manifest after a partial
file-write failure. Preparation launches no containers or DNS traffic. Its manifest claims neither
native zone validation nor measurement readiness; independent validation evidence remains separate.

## Consequences

The actual query/zone namespace adaptation is implemented. Names are longer than the historical
workload, so this is not byte-for-byte wire reproduction; account for byte-layer differences in pilot
calibration and historical controls. Namespace separation does not eliminate the need for cache reset,
traffic attribution or outstanding-work drain.

The root wildcard `127.0.0.89` is intentionally preserved. Its loopback/listener/capture implications
remain unresolved as Q04, rather than hidden behind an invented sink. Native parsing and direct
authoritative probes can verify structure without starting recursive attack traffic. The full
campaign still requires Q01/Q02/Q03/Q04 and the executor/measurement implementation.

See [workload preparation](../experiments/workloads.md) and [proposal compliance](../planning/proposal-compliance.md).
