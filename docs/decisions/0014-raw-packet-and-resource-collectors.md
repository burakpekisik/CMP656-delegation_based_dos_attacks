# ADR 0014: Preserve raw native packet and per-role resource observations

Status: accepted for implementation on 2026-12-05 under the owner's continuation authorization.

## Context

Proposal sections 2/3 require amplification from tcpdump and resolver CPU/memory from container
statistics, alongside concurrent attack/benign streams. A completed dnsperf process alone establishes
neither correct answers nor these metrics. Captures can drop packets, a benign baseline can have no
sink traffic, and a client timeout does not establish recursive drain.

## Decision

Extend the bounded exercise activity with supervised tcpdump in the existing reserved resolver/sink
observers and a local Docker Unix Engine stats sampler. Verify observation namespaces/task masks,
retain every role's raw statistics separately, bracket the entire observation interval and archive
actual engine identities. Compute cumulative CPU deltas and sampled raw-cgroup memory maxima with
explicit units/window boundaries; defer send-window attribution and study validity.

Use full-snapshot all-IPv4 captures, explicit 65,536-KiB buffers, ready/stop handshakes and zero-drop
native shutdown proof. Validate complete classic-PCAP records and counter cardinality before accepting
capture evidence. Allow a structurally valid zero-packet sink observation; keep the resolver and older
single-probe diagnostic expectations strict. Independently stop both collectors and preserve failures.

## Consequences

The [observation command](../experiments/observations.md) creates raw packet/resource evidence without
calling it a scientifically valid run. Two seconds after client generators is a disclosed observation
interval, not drain proof. Native RRset/query protections remain intact even if they prevent sink
traffic; record dominant other limits when interpreting a mitigation sweep. Full DNS attribution,
valid-answer client timing, physical capture semantics, drain and capacity still need validation.
