# ADR 0010 — Bounded resolver-local transport audit before comparison measurements

Status: accepted for diagnostics, 2026-12-05; a common campaign target treatment is not frozen.

## Context

The pinned dnssim root wildcard maps out-of-zone NS names to 127.0.0.89. After separating resolver
containers, that destination is resolver-local. A timeout alone cannot establish comparable behavior:
it may reflect a closed port, a received reply rejected for its source, or an outbound address policy.
The proposal's identical comparison conditions and capture-based amplification require explicit evidence.

## Decision

Add a reusable `lab audit-loopback` command using pinned images and unchanged default-profile native
configs. Start only the resolver in network-none mode. Share its inspected namespace with diagnostic
and capture containers; publish no ports and run no authoritative server or load stream.

After readiness, record binary/config/image provenance, four raw proc socket tables and the host
kernel/tool versions. Parse only IPv4 port-53 bindings and TCP listen states; preserve IPv6 tables
without claiming they establish IPv4 behavior. Send one unique no-RD A query for each UDP/TCP ×
127.0.0.1/.89 pair. The .1 positive controls must return matching no-RD DNS responses. Preserve native
REFUSED/no-RD protections; do not turn them off to force responses.

Capture once on any with immediate mode, DNS/ICMP filtering and complete packet retention. Require
matching UDP name/identifier/source evidence, one copy of each tagged UDP query, captured TCP attempts
and handshakes for accepted TCP responses. Require complete nonempty shutdown counters, zero reported
kernel drops and decoded packet cardinality matching the captured counter. Keep other counters and
their scope distinct; do not infer loss by subtracting received-by-filter and captured totals.

Inspect the configured/running Unbound localhost-query guard and retain raw PowerDNS outgoing
denylist evidence. Label outbound-policy coverage incomplete: client probes do not exercise actual
delegation-triggered resolver egress. Preserve failures and always attempt every owned-container
removal even when log reads time out; verify no audit-labelled containers remain.

## Consequences

The .89 transport outcomes differ across the pinned implementations. The common wildcard is not
currently an established equivalent attack destination. Native upstream address restrictions also
need separate treatment; turning off Unbound's guard would change a protection rather than merely
normalize an incoming socket. No such override or wildcard remap is made in this decision.

The audit is not a benchmark or generic packet-amplification parser. The next intervention must define
and verify a controlled shared destination/transport and retain original-loopback reproduction as an
explicit control if the wildcard target changes. Actual iterative-path validation, full capture
attribution and Q01/Q02/Q03 remain necessary before study data collection. See
[audit results](../experiments/loopback-audit.md) and [Q04](../open-questions.md).
