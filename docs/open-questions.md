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

Status: unresolved before recursive attack measurements. The pinned root zone has `* IN A 127.0.0.89`.
Consequently, out-of-zone NS names in the original referral workload receive that loopback address.
The materializer preserves the record; it changes names, not the address or target-service behavior.

With separate resolver containers this destination is inside the resolver's own network namespace.
Whether it reaches a resolver listener, receives a local refusal or times out can depend on that
resolver's actual bind configuration. These are hypotheses requiring socket/traffic verification,
not equivalent conditions established by the benign smoke. Existing smoke captures on `eth0` also
cannot establish coverage of loopback DNS attempts.

Before a campaign, audit the original image and every selected resolver's actual listeners and
loopback traffic. Establish and document a controlled, comparable destination/transport behavior,
then choose capture points that include the intended traffic without double counting. If changing
the original target is needed, retain the historical behavior as a separate reproduction control
and disclose the intervention. Do not silently redirect the wildcard or claim current packet captures
measure all attack amplification. [Workload preparation](experiments/workloads.md) preserves this gap.
