# Open research and implementation questions

These issues must remain visible when freezing the experiment matrix. A functional smoke check is
not evidence that the complete proposal methodology has been implemented.

## Q01 — Knot Resolver 6 mitigation intervention

Status: unresolved. The pinned 6.5.1 manager schema has no verified adjustable outgoing-query budget
comparable in purpose to the native BIND/Unbound knobs. The current adapter supports only `default`
and rejects `tightened`/`relaxed`. UDP response rate limiting addresses a different mechanism; it
must not be silently substituted and described as a delegation query-budget sweep.

Next investigation: inspect the pinned worker's source and documented control interfaces for a
suitable native intervention. If none exists, explicitly refine the protocol with a default-only Knot
comparison plus clearly scoped alternative mitigation experiments, or justify controlled source-built
variants. Record the scope decision before collecting study data. Preserve current defaults meanwhile.

## Q02 — DNSSEC and default protection claims

Status: unresolved for the campaign. Current functional zones are unsigned and validation is disabled
in the adapters. The proposal specifically discusses DNSSEC-validated aggressive caching for Knot.
An unsigned smoke cannot test that protection. Define signed lab zones/trust anchors and validating
baseline arms, or limit claims explicitly; never call the current setup full factory defaults.

## Q03 — Campaign freeze and pilot calibration

Status: pending pilot. BIND/PowerDNS 25/200 and Unbound 16/128 are functionality settings, not final research
treatments. Freeze exact image/build identities, native knob semantics, workload rates, CPU affinity,
baseline pairing and repeat counts after validation. Knot's image contains a suffixed worker build;
retain that identity and assess its suitability before freezing the study versions.

The [draft planner](experiments/planning.md) keeps uncalibrated rates/durations null, unsupported
profiles visible and execution readiness false. A schedule is not evidence that these questions have
been resolved or that repetitions, baselines, affinity or workload collection have actually run.

## Q04 — Original wildcard targets, listener behavior and capture coverage

Status: diagnosed; comparable treatment remains unresolved before recursive attack measurements.
The pinned root zone has `* IN A 127.0.0.89`.
Consequently, out-of-zone NS names in the original referral workload receive that loopback address.
The materializer preserves the record; it changes names, not the address or target-service behavior.

The [bounded loopback audit](experiments/loopback-audit.md) now verifies the current default-profile
listeners and transport in isolated resolver namespaces. BIND binds assigned loopback address
127.0.0.1 and port .89 is closed. Unbound/Knot bind all IPv4 addresses and reply to the UDP probe from
127.0.0.1, which the dig client rejects; TCP reaches their listener. PowerDNS replies from .89 on
both transports. Socket tables, unique UDP requests/replies, ICMP and TCP handshake/reset evidence
corroborate these distinctions. Eth0-only smoke capture cannot establish loopback coverage.

Incoming transport is not the complete resolver-to-upstream path. Unbound's configured and running
`do-not-query-localhost` are both yes, while the PowerDNS lab deliberately clears `outgoing.dont_query`.
Other outbound address policies and actual delegation-triggered attempts still need verification.
Do not interpret client-side timeouts, incoming REFUSED replies or these policy snapshots as an
amplification measurement or proof of the actual iterative resolver's handling of a referral.

Before a campaign, establish and document a controlled, comparable destination/transport behavior,
then choose capture points that include the intended traffic without double counting. If changing
the original target is needed, retain the historical behavior as a separate reproduction control
and disclose the intervention. Do not silently redirect the wildcard or claim current packet captures
measure all attack amplification. [Workload preparation](experiments/workloads.md) preserves this gap.
