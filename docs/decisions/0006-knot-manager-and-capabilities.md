# ADR 0006 — Knot Resolver 6 manager integration and explicit capabilities

Status: accepted for the default functional profile, 2026-12-05.

## Context

Knot Resolver 6 uses a manager with declarative configuration, a management API and supervised worker
processes. The proposal requires this resolver family, but its public configuration does not expose
the same outgoing-query budgets used by the implemented BIND and Unbound profiles.

## Decision

Use the official digest-pinned `cznic/knot-resolver` image inspected from tag `v6.5.1`. Record manager
package version 6.5.1 and exact worker build `6.5.1.dev1+80609f` separately. Do not silently present
that worker build as a plain release string. The resolver spec pins the exact worker identity.

Run the manager with one worker, a container-private Unix management socket and JSON declarative
configuration. Preserve the manager's live configuration, installed schema and generated worker Lua.
A small declared Lua addition loads the hints module and replaces root hints with the local lab root;
it does not change compiled work limits or invent a new DNS server.

Implement only the verified default profile. Non-default profiles must fail explicitly. Do not replace
an outgoing-query budget with UDP response rate limiting, TCP prioritization, glue-policy changes or
a guessed Lua/FFI write. This leaves a proposal requirement unresolved until the experiment protocol
establishes a valid Knot-specific intervention. See [open questions](../open-questions.md).

Preserve the default refusal of no-RD queries. Instead, prove caching through native `answer.total`
and `answer.cached` counter deltas around a single known recursive query. Require exactly one observed
answer and a valid expected A record. A warm probe increments both counters; an uncached probe after
reset increments only the total. Reject stale, missing, reset, multi-worker or ambiguous counters.

Clear the whole cache using `kresctl cache clear --json`. A valid count and no asynchronous continuation
flag are required before accepting reset; bounded retries handle incomplete clearing. Preserve the
acknowledgments and verify the following query is uncached and returns the correct answer.

## Consequences

Default Knot support is functional; tight/relaxed query-budget sweeps are not implemented or claimed.
Schema defaults for rate limiting, defer and TCP pipeline are recorded with their provenance; these
are not presented as compiled outgoing-query limits. Worker and manager build identities stay visible.

Unsigned-zone functional checks disable DNSSEC, as in the other adapters. That does not validate
DNSSEC aggressive-cache protections. The campaign must define validating baselines before making
claims about default defenses. No attack workload or mitigation-cost experiment runs in this step.
