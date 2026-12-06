# ADR 0022: Verify owned DNSSEC validation before measuring signed workloads

Status: accepted for the bounded functional diagnostic; campaign DNSSEC treatment remains unfrozen.

## Context

The proposal discusses DNSSEC-validated aggressive caching. Existing unsigned/DNSSEC-off checks
cannot establish that mechanism. Public-root trust would not authenticate the owned isolated root.
Signing the historical root text directly can also change authoritative TTL semantics because its
omitted TTLs are interpreted differently by NSD, BIND tools and a host parser.

## Decision

Retain the unsigned reproduction and add a separate signed functional check. Derive signing input
from the pinned native NSD parser, preserve original records/TTLs, sign with the pinned original
BIND tools in a network-none container, and configure only the owned root trust anchor. Keep native
budget protections and full original delegation structure. Store private keys outside config mounts.

Prove actual validation with expected signed A answers/AD plus a deliberately corrupted additional
A RRset: CD-off rejects it, CD-on reveals its signed but invalid data. Corruption is confined to the
diagnostic and prohibited from ordinary workload execution. Distinct authenticated negative owners,
a common NSEC proof and independent packets can establish bounded cache synthesis behavior.
Record unsupported or missing synthesis honestly rather than changing protections to force it.

Signed Knot cold probes expose one native internal answer alongside the external client answer.
Preserve `request.internal`, `request.total4/total6/total` and `answer.total/cached` separately.
A cold proof requires closed request/answer counts at both snapshots, exactly one external request,
all extra completions reconciled to internal requests, and zero cached-answer increase across all
completed work. A warm proof still needs exactly one answer/cache increment; mixed internal hits
are not assigned to the client. This refines accounting without disabling native DNSSEC controls
or claiming full future drain. Unsigned historical probes retain their existing strict contract.

## Consequences

The check resolves functional validating-lab capability separately from performance or attack
protection. Native DNSSEC modes and factory defaults remain distinct. Signed measured workloads
will require uncorrupted zones, explicit hashed experiment treatment, adapted served-zone provenance
and fresh calibration before the repeated mitigation-cost campaign. See the
[functional protocol](../experiments/dnssec.md).
