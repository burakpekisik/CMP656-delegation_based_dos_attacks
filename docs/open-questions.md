# Open research and implementation questions

These issues must remain visible when freezing the experiment matrix. A functional smoke check is
not evidence that the complete proposal methodology has been implemented.

## Current status (2026-12-08)

The per-question "Status" lines below were written before the campaign and are kept as history; this table supersedes them.
No question blocks the completed study. What remains are disclosed interpretation limits.

| Question | Current status | Evidence |
| --- | --- | --- |
| Q01 Knot intervention | Resolved by scope: official image default-only; tightened/relaxed only as lab-built source variants (30 of 30 pairs, not factory binaries). The literal three-profile gap for the official image stays disclosed. | [ADR 0023](decisions/0023-default-only-knot-intervention.md), [ADR 0033](decisions/0033-source-built-knot-budget-variants.md), [extension results](results/extension-arms-2026-12-07.md) |
| Q02 DNSSEC | Resolved for the study scope: the owned-root validating arm was calibrated, frozen and collected (13 signed cells within the 130 pairs). Signed/unsigned differences are descriptive; no DNSSEC caching mechanism is established causally. Hickory owned-signed is not measurable on 0.26.4. | [ADR 0024](decisions/0024-clean-signed-rate-pilots.md), [ADR 0025](decisions/0025-evidence-bound-short-window-protocol.md), [final results](results/study-2026-12-06.md), [ADR 0039](decisions/0039-hickory-dns-extension.md) |
| Q03 Campaign freeze and calibration | Resolved: capacity evidence for all 26 cells, frozen protocol, 130 of 130 valid pairs as an annotated combination of finite continuation batches. The pilot first-pass selection rule was not written down before use; the audit is published. Rates stay provisional short-window settings, not capacity claims. | [ADR 0025](decisions/0025-evidence-bound-short-window-protocol.md), [ADR 0032](decisions/0032-finite-study-continuation-batches.md), [pilot selection audit](results/pilot-selection-audit.md) |
| Q04 Target treatment | Resolved: isolated sink is the primary treatment; the original-loopback topology was collected as a separate arm (65 of 65 pairs) with the same legitimate-client outcome. Open limit: Knot's full-load loopback emission is unexplained. | [ADR 0025](decisions/0025-evidence-bound-short-window-protocol.md), [ADR 0037](decisions/0037-original-loopback-topology-arm.md) |
| Q05 Dominant native RRset limits | Interpretation limit, not a blocker: native guards stayed enabled; repeated results exist, and budget-profile differences are reported descriptively without crediting the swept knob or the record guard causally. | [ADR 0025](decisions/0025-evidence-bound-short-window-protocol.md), [final results](results/study-2026-12-06.md) |

## Q01 — Knot Resolver 6 mitigation intervention

Status: resolved by the explicit default-only scope refinement in [ADR 0023](decisions/0023-default-only-knot-intervention.md).
The original three-profile coverage gap remains disclosed. The pinned 6.5.1 manager schema has no verified adjustable outgoing-query budget
comparable in purpose to the native BIND/Unbound knobs. The current adapter supports only `default`
and rejects `tightened`/`relaxed`. UDP response rate limiting addresses a different mechanism; it
must not be silently substituted and described as a delegation query-budget sweep.

Extension (2026-12-07): the controlled source-built variants named below were built and collected
(ADR 0033, 30 of 30 pairs): lab-built Knot 6.5.1 varying compile-time `KR_COUNT_NO_NSADDR_LIMIT`
(default 5, tightened 2, relaxed 20). They are not factory binaries and do not replace the default-only
official-image result; the `KR_ITER_LIMIT` knob proved non-binding. See
[extension results](results/extension-arms-2026-12-07.md).

Reopen criteria: inspect the pinned worker's source and documented control interfaces for a
suitable native intervention. If none exists, explicitly refine the protocol with a default-only Knot
comparison plus clearly scoped alternative mitigation experiments, or justify controlled source-built
variants. Record the scope decision before collecting study data. Preserve current defaults meanwhile.

## Q02 — DNSSEC and default protection claims

Status: bounded validating capability and clean signed measurement integration implemented;
per-arm/profile calibration and campaign claims remain unresolved.
The [owned-root DNSSEC diagnostic](experiments/dnssec.md) now signs full original zones, configures
owned root anchors and verifies actual AD/content plus rejection of a deliberately corrupted
additional RRset. Distinct authenticated negative owners and shared NSEC/capture evidence establish
bounded cache reuse. The ordinary reproduction remains unsigned/DNSSEC-off. A diagnostic is not
an attack-protection measurement. The [clean signed pilot](experiments/signed-measurements.md) now
binds uncorrupted signed zones and native validation evidence to hashed experiment configuration;
calibrate each arm/profile and freeze claims before a campaign.
In particular PowerDNS validate mode is an explicit lab choice, not its process factory mode.
Never call all of these controlled configurations full factory defaults.

## Q03 — Campaign freeze and pilot calibration

Status: evidence-bound protocol rules implemented; complete native capacity coverage and actual
campaign execution remain pending. [ADR 0025](decisions/0025-evidence-bound-short-window-protocol.md)
accepts a short-window interpretation and requires matching immutable per-cell capacity evidence
before the [protocol](experiments/protocol.md) can become frozen. The candidate recipes alone do
not enable execution. BIND/PowerDNS 25/200 and Unbound 16/128 are functionality settings, not final research
treatments. Freeze exact image/build identities, native knob semantics, workload rates, CPU affinity,
baseline pairing and repeat counts after validation. Knot's image contains a suffixed worker build;
retain that identity and assess its suitability before freezing the study versions.

Bounded client checks now validate expected answers and client latency, but three sends per phase
cannot support tail claims or calibrated comparisons. Host memory/swap pressure and intermittent
Docker metadata/statistics failures have been observed; preserve rejected attempts and verify a
healthy resource-observation environment before accepting campaign evidence. A client-only check
explicitly omits resources and is not a completed campaign repetition.

The [draft planner](experiments/planning.md) keeps uncalibrated rates/durations null, unsupported
profiles visible and execution readiness false. A schedule is not evidence that these questions have
been resolved or that repetitions, baselines, affinity or workload collection have actually run.

## Q04 — Original wildcard targets, listener behavior and capture coverage

Status: controlled treatment verified for bounded default-profile paths; full-load validation and
campaign treatment freeze remain pending.
ADR0025 now selects the isolated sink as the candidate short-window study treatment, retaining
original-loopback as a historical control. Full profile/arm capacity checks are in progress.
Older capacity phases lack actual sink ICMP sysctl metadata; campaign execution must collect
unchanged native defaults before observers and enforce paired/campaign equality rather than
retroactively fill that missing evidence.
The [common pre-stream kernel observation](experiments/sink-kernel.md) now supplies actual reads,
native identity/clock proof and offline paired equality for new phases. Campaign-wide consistency
and the completed repeated measurement remain executor work; older capacity metadata stays absent.
The pinned root zone has `* IN A 127.0.0.89`.
Consequently, out-of-zone NS names in the original referral workload receive that loopback address.
The default materializer preserves that record. The separate opt-in `isolated-sink` treatment now
remaps only this wildcard to a fixed lab-owned address; it does not alter the original source checkout.

Extension (2026-12-07): the original-loopback topology was collected as a separate arm (ADR 0037, 13
unsigned cells, 65 of 65 pairs). BIND and Unbound emit no tagged target traffic at full load; PowerDNS and
Knot do, as self-directed attempts. Knot's full-load emission differs from the single-referral diagnostic
and is unexplained. The sink treatment stays the primary study; the loopback arm and a 60 s sensitivity
arm (ADR 0038) are comparisons, not replacements.

The [bounded loopback audit](experiments/loopback-audit.md) now verifies the current default-profile
listeners and transport in isolated resolver namespaces. BIND binds assigned loopback address
127.0.0.1 and port .89 is closed. Unbound/Knot bind all IPv4 addresses and reply to the UDP probe from
127.0.0.1, which the dig client rejects; TCP reaches their listener. PowerDNS replies from .89 on
both transports. Socket tables, unique UDP requests/replies, ICMP and TCP handshake/reset evidence
corroborate these distinctions. Eth0-only smoke capture cannot establish loopback coverage.

Incoming transport is not the complete resolver-to-upstream path. Unbound's configured and running
`do-not-query-localhost` are both yes, while the PowerDNS lab deliberately clears `outgoing.dont_query`.
The [single-referral verification](experiments/delegation-targets.md) now observes actual iterative
requests in both target modes. All six default selections reach the separate closed-DNS sink, with
matching resolver/sink packet evidence and ICMP errors. In original-loopback mode, Unbound/Knot show
no tagged delegated UDP request in the bounded window, while the three BIND selections and PowerDNS
do. This does not identify every implementation's exact rejection mechanism, and the diagnostic
counts are not an amplification or mitigation-effectiveness measurement.

The fixed sink has verified closed UDP/TCP behavior; native localhost guards stay enabled. Original
loopback remains the plan default and an explicit historical control. This resolves the bounded
reachability portion of Q04 without freezing a primary campaign arm. Before a campaign, validate the
full 1,500-NS workload, target/kernel ICMP capacity and capture attribution at pilot rates, alongside
Q03. Keep capture observation points separate and do not sum duplicate observations. See
[ADR 0011](decisions/0011-explicit-delegation-target-treatments.md) for the disclosed address refinement.

## Q05 — Dominant native RRset limits and intervention interpretation

Status: observed during bounded full-referral execution; interpretation accepted in ADR0025,
with actual repeated native results still pending. Preserve dominant guards and report a
budget-insensitive result when appropriate; do not credit the swept budget for another guard.
BIND 9.20.31 logs reject each 1,500-NS referral cache insertion with a maximum of 100 records.
The evidence is preserved with [collector validation](experiments/observations.md). Its first loaded
packet capture had drops and is not a valid amplification measurement; the native log separately
establishes the record-limit rejection, without proving every subsequent implementation path.

Retain all original referral records and native default protections. Do not disable a record ceiling
to make the historical fan-out appear. A max-recursion-queries sweep may remain dominated by another
cap; report that interpretation rather than crediting the swept knob for every result. Before freezing
treatments, verify effective record-limit defaults and any proposed alternative native intervention
from the pinned binary/source. Keep a refined workload/intervention arm explicit if justified; it
must not silently replace the original proposal workload or establish cross-resolver equivalence.
