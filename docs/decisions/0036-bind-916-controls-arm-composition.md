# ADR 0036: bind-916-controls arm composition

Status: accepted (2026-12-07)

## Decision

The `bind-916-controls` protocol arm (kind `mitigation-cost-historical-protocol`) covers every
historical BIND 9.16 version and DNSSEC arm that passed its capacity pilot, default profile only,
five repetitions each:

- 9.16.6 unsigned and owned-signed
- 9.16.33 unsigned and owned-signed
- 9.16.2 owned-signed

That is 5 cells, 25 pairs. The frozen 130-pair study and its configs are untouched.

## 9.16.2 unsigned is not measurable under the validity rules

At 1000 QPS the 9.16.2 unsigned pilot answered the control plane after 3.2 s, but native
pending-work gauges stayed non-idle for the whole 15 s quiescence budget. Quiescence and drain
criteria were deliberately not weakened, so the attempt is invalid and retained. At 25 QPS the
cell passes. This is reported descriptively as an observed historical behaviour, not as a
measured mitigation cost. The omission is recorded in the protocol as an unavailable cell.

## Consequences

Late-reply ICMP and the bounded control-plane wait (ADR 0035) apply to this arm only.
