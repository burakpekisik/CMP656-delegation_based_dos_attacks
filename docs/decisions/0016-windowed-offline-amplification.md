# ADR 0016: Analyze immutable bounded evidence with explicit capture boundaries

Status: accepted for implementation on 2026-12-05 under the owner's continuation authorization.

## Context

The proposal requires tcpdump-derived amplification alongside legitimate-client cost. Native
outgoing traffic includes both UDP and TCP, with retransmission and kernel capture coalescing.
Counting packets as queries or combining capture points would change the denominator. Existing
short archives are useful for parser validation but have no verified outstanding-work drain.

## Decision

Add an offline analyzer for completed isolated-sink bounded pairs. Verify whole-archive byte
inventory, parent/attempt/bundle/native identities, independent PCAP/native counters, correct client
answers and available raw resources. Separate historical experiment provenance from actual analysis
source/runtime provenance. Publish new processed outputs with a completion manifest last; never
overwrite raw evidence or an existing derived directory.

Use observed attack inputs and explicit namespace/role directions. Count UDP attempts and TCP DNS
messages separately, reconstructing bounded sequence streams without duplicate retransmission
queries. Keep request gaps explicit and shared TCP transport unattributed. Corroborate sink UDP
queries without adding capture points. Distinguish logical query, outgoing capture packet and
IPv4-byte factors. Preserve native protections and all original workload records.

The [analysis guide](../experiments/amplification.md) specifies inclusion rules and validation.
Windowed tagged subsets, partial coverage and capture-point packet semantics remain explicit;
neither complete amplification nor campaign validity is inferred. Native drain, sustained validity,
offload/physical-wire comparison and the open protocol questions remain subsequent work.
