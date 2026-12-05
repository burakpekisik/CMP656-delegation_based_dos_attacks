# ADR 0011 — Explicit historical and controlled delegation target treatments

Status: accepted for materialization and bounded path verification, 2026-12-05.
The campaign protocol and workload rates are not frozen by this decision.

## Context

The original root wildcard A127.0.0.89 does not establish equivalent destinations after splitting
resolver containers. Listener behavior differs, and Unbound's localhost-query guard is enabled.
The proposal's comparison under common conditions requires an explicit experimental treatment,
while retaining the historical input behavior and native protections.

## Decision

Keep `original-loopback` as the experiment default. Add an opt-in `isolated-sink` treatment, whose
address is offset 6 in the configured internal lab subnet. No public or arbitrary target address is
accepted by the plan/configuration interface. Use a separate `delegation-sink-pilot` draft spec.
Record the chosen mode, original/effective addresses and sink role in plans and materialized bundles.
Reject plans whose target policy differs from their hashed experiment configuration.

In the controlled treatment, change only the original root wildcard A target. Preserve all other
zone data, query order/multiplicity and full 50×1,500 referral shape in materialization. The original
checkout is never edited. The sink is another container from the pinned dnssim image, running only
sleep on the internal network. Its DNS port must be closed; no custom DNS server is introduced.
Do not disable native localhost filtering or change swept limits to make this destination reachable.

Add `lab verify-delegation` as a separate functional diagnostic. It takes the first original referral
and serves exactly one NS record, keeping source-shape provenance distinct from the served probe.
First require the namespaced benign A212 response. Then validate sink sockets and independent
UDP/TCP closed-port controls, send one recursive delegation query, and retain the root/referral/target
path. Correlate actual delegated UDP requests between resolver and sink captures, including retries;
require ICMP port-unreachable evidence at both observation points. Never sum the two captures.

The diagnostic has a 12-second client DNS deadline and two-second post-query observation interval;
it does not assert all outstanding work drained. A client timeout remains missing completion rather
than zero latency. Original-loopback diagnostics may observe no delegated UDP requests when native
policies reject that destination; report observations without guessing a causal mechanism.

## Consequences

The controlled arm is a disclosed address/transport refinement of the original lab. It is not an
exact historical reproduction or proof that all factory defaults are preserved. Extra bridge traversal,
kernel ICMP limits and target capacity require pilot assessment. Preserve the original-loopback arm
as an explicit control if this treatment is used in the campaign.

Single-referral reachability does not validate the complete 1,500-NS workload, load capacity, capture
attribution or mitigation-cost results. Q01/Q02/Q03 and measured-run lifecycle/affinity/collectors
remain pending. See [target verification](../experiments/delegation-targets.md) and
[proposal compliance](../planning/proposal-compliance.md).
