# ADR 0037: original-loopback topology extension arm

Status: accepted (2026-12-07)

## Decision

An extension arm `original-loopback` re-measures the 13 supported unsigned native cells (BIND 9.18
and 9.20, Unbound, PowerDNS with three profiles each, Knot default) with the original
`127.0.0.89` root-wildcard targets left unmodified and no sink container. Five repetitions give 65
pairs. The frozen isolated-sink study is untouched; this arm tests how sensitive its conclusions
are to the sink substitution (open question Q04).

- Native localhost guards stay enabled. Unbound's and Knot's refusal to query loopback targets is a
  measured outcome, not a failure.
- Observation: the existing resolver capture (`tcpdump -i any`) already records the resolver
  namespace's loopback together with its lab interface. The analyzer counts target queries from
  the packet direction of that single capture (emitted = outgoing, received = host-incoming) and
  cross-checks them. The two directions of one packet are never summed; no second capture exists.
- Kernel observation: with no sink, the actual ICMP parameters are read from the capture
  container, which shares the resolver network namespace, before the final reset and observers
  (`loopback-kernel`, key `loopback_kernel`). Paired and campaign-wide equality rules are unchanged.
- Resource roles: six roles (no `sink`, `sink-capture`).
- Unsigned only; signed arms and Knot source variants are out of scope.

## Limits

Native loopback delivery is not wire traffic; TCP loopback segments are only counted. Packet
direction bookkeeping depends on Linux cooked-capture metadata and is validated empirically in the
pilots. Results do not replace the sink-based study.

## Pilot reconciliation with the single-referral diagnostic (2026-12-07)

Raw pcaps of the 13 loopback pilots (all interface records, 127.0.0.0/8 and port 53, both directions,
packet types) show the analyzer's loopback attribution matches the packets, and the earlier
single-referral diagnostic (docs/experiments/delegation-targets.md) differs from full 1,500-NS load for
explainable reasons:

- BIND 9.18/9.20: no packet to 127.0.0.89 at all at load (the only 127/8 traffic is rndc on
  127.0.0.1:953). The BIND log shows 300 `error adding ... (cache): too many records (must not exceed
  100)` lines at load, the Q05 RRset ceiling, and none in the single-referral run, where BIND sent one
  A query to 127.0.0.89 that drew ICMP port unreachable. The frozen isolated-sink study also shows zero
  tagged target queries for BIND 9.20, so the loopback zero is consistent, not an artefact.
- Unbound: no loopback packet at all (localhost egress guard), as in the diagnostic.
- PowerDNS: 50 tagged UDP queries to 127.0.0.89:53 with 50 replies from 127.0.0.89:53 (its own
  wildcard listener answering), as in the diagnostic.
- Knot: differs from the diagnostic (zero attempts, SERVFAIL). At load 963 tagged UDP queries go to
  127.0.0.89:53, answered by its own listener from source 127.0.0.1 (wrong source, discarded), with 963
  ICMP errors and TCP connections to 127.0.0.89:53 answered correctly (1,815 client-to-target and 1,857
  reply segments). The TCP segments are real connection attempts to the target address, counted as
  transport segments only, not as DNS queries. The reason Knot sends at load but not in the single
  referral is not established.

Loopback targets are the resolver itself, so these counts are self-directed attempts, not external
amplification. Packets appear once on `lo` (host-incoming); there is no duplicate observation.
