# ADR 0007 — PowerDNS native profiles and cache evidence

Status: accepted for functional checks, 2026-12-05.

## Context

PowerDNS Recursor is a required family in the proposal. Its native query budget and its record/packet
caches require their own configuration and verification rather than translation into BIND controls.

## Decision

Use the official digest-pinned `powerdns/pdns-recursor-54` image inspected from tag `5.4.9`, with exact
running version verification and preserved binary build diagnostics. Keep the image's non-root `pdns`
user. Render native YAML using JSON syntax, and use a container-private control socket under `/tmp`.
Require ping replies from the single recursive worker, TCP worker and task thread before proceeding.

Sweep `outgoing.max_qperq` only. Leave it unset for default and observe its binary default through
`rec_control get-default-parameter`; inspect the active value with `get-parameter`. Initial tightened
25 and relaxed 200 values bracket the observed default 50 but require pilot calibration. Preserve
the other observed query limits and reject mismatches. Do not equate this knob to other families' budgets.

Use lab-only root hints, IPv4, one recursive worker and one TCP worker. Clear the private-upstream
denylist so the resolver can query the lab's RFC1918 authorities. Disable security polling and DNSSEC
validation for these unsigned functional zones. Default names only the swept setting's native default;
it does not claim factory-default operation or validating protections.

After a valid recursive answer, require a complete native record-cache dump: sequential shard headers,
size/shard footer and final dump acknowledgment. A positive **remaining** TTL proves the known answer
is live; the separate original TTL cannot establish that. Flush the root subtree via native
`wipe-cache .$`, passed as an argument without shell expansion. Require no live known record and zero
packet-cache entries before accepting reset, then require successful recursive refill and packet evidence.

## Consequences

All required resolver families now have functional default adapters. BIND, Unbound and PowerDNS have
three functional profiles; Knot's non-default outgoing-budget intervention remains unresolved.
The PowerDNS evidence proves the known response was removed and the packet cache emptied alongside
native cache-wipe success; it does not inspect every internal structure or drain outstanding work.
The research run engine must handle those lifecycle conditions before measured runs.

The unsigned smoke does not demonstrate DNSSEC mitigation behavior. Resolve the
[methodology questions](../open-questions.md) and construct the common run engine before a controlled
attack/benign workload campaign. See [PowerDNS support](../resolvers/powerdns.md) for commands and evidence.
