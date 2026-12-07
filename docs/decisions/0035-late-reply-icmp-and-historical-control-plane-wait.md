# ADR 0035: Late-reply ICMP as client failure evidence; bounded control-plane wait for historical BIND

Status: accepted for new analyses. Archived analyses keep their archived contracts.

## Context

Historical BIND 9.16.2 and 9.16.6 answered some benign queries after the two-second client deadline.
The native client had already closed its socket, so the kernel returned ICMP port-unreachable to the
resolver. The client validator rejected any non-UDP peer packet, so a legitimate client failure
invalidated the whole pair. In the 9.16.2 1,000-QPS pilot the resolver also did not answer bounded
`rndc status` calls during post-load quiescence (3 s RPC bound inside a 15 s poll budget).

## Decision

1. `measurements/client.py` accepts only ICMP type 3 code 3 sent by the benign client address to the
   resolver that quotes a complete resolver-to-client UDP DNS reply (source port 53, matching client
   port, DNS ID and question) which was also captured as a reply after its query's two-second
   deadline. Each ICMP packet matches one captured late reply. Such requests are reported in the
   separate failure category `late_reply_after_deadline` (never success, never dropped), and
   `late_reply_icmp_matched` counts them. Unmatched, foreign-code, truncated or query-quoting ICMP
   still invalidates the pair. Foreign addresses stay outside the client boundary as before. Results
   without ICMP keep the archived output shape. Late replies without ICMP remain `timeout`.
2. Only resolvers whose adapter declares `control_plane_wait_seconds` (the historical BIND 9.16
   controls, 60 s) first wait for the native status command to answer, retrying with every attempt
   logged with wall/monotonic clocks in `evidence/quiescence/manifest.json`. If it does not answer
   within the bound, the attempt fails with `control-plane unresponsive after load` and is retained.
   The sampled idle/quiescence policy and its criteria are unchanged and start only afterwards.

## Consequences

Frozen study and Knot extension archives are read with their archived contracts; new analyses use the
new parser, so older capacity evidence becomes stale for prospective protocol building and is
re-analyzed from immutable raw files. The decision does not weaken drain or quiescence proof.
