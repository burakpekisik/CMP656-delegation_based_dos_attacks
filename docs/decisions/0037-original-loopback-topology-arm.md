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
