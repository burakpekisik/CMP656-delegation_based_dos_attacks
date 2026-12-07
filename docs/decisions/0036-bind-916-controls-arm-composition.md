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

## Amendment (2026-12-07): 9.16.2 owned-signed is not measurable either

During collection a planned pair for 9.16.2 owned-signed (repetition 4) failed all three attempts
because the named process stopped serving or answering control commands under load: an rndc
`recursing` read timed out, the socket snapshot found no live DNS listeners, and an rndc `status`
call timed out after 3 s. This is the resolver's own behaviour under load, not a Docker/host fault
(other pairs ran cleanly on the same host), and no validity criterion was weakened. All attempts and
the single valid 9.16.2 signed pair are retained and reported descriptively.

The cell is declared not measurable under the validity rules. The remaining four cells (9.16.6 and
9.16.33, unsigned and signed; 20 pairs) are completed by a finite continuation
(`scripts/continue_bind916.py`, ADR0032 pattern, at most three native batches, identical frozen
protocol and source) that skips the excluded cell. The combined report lists the excluded cell and
its retained pairs separately; it does not count them toward coverage.
