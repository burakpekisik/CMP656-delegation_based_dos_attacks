# Proposal compliance and development checkpoints

Source of truth: the owner's original `.tmp/N26120408_AliBurakPekisik.pdf`, three pages, reviewed
directly on 2026-12-05. SHA-256:
`08b5d5561ff10c8c8140b44ae6ee55599ec88f23380d34eb2af44bc4a0a3254d`.
The PDF is local/ignored; this map records its requirements without replacing or modifying it.
Section references below use the proposal's numbered sections, not repository document headings.

## Coverage

| Proposal requirement | Current evidence | Status and remaining work |
| --- | --- | --- |
| Sections 1/3: mitigation cost to legitimate clients is the main contribution. | [Protocol draft](experiment-protocol-draft.md), paired baseline/load plan. | Research objective preserved; no success/latency/cost measurements yet. |
| Sections 2/3: extend original dnssim and use its published image. | [Lab smoke](../lab-smoke.md), source/image pins and original NSD zones. | Functional topology verified; original attack/benign generators still need per-run adaptation. |
| Sections 2/3: BIND 9.18/9.20, Knot 6, Unbound, PowerDNS. | [BIND](../resolvers/bind.md), [Knot](../resolvers/knot.md), [Unbound](../resolvers/unbound.md), [PowerDNS](../resolvers/powerdns.md). | All five required selections have verified default functional support; patch/build freeze remains pending. |
| Section 3: default/tightened/relaxed native limits. | BIND/Unbound/PowerDNS profiles and explicit unsupported Knot cells in the plan. | Partial. Knot intervention Q01 is unresolved; no unrelated limit is substituted. |
| Sections 1/3: contain attack amplification and CPU cost with current protections. | Native settings captured during functional checks; [open questions](../open-questions.md). | No attack or efficacy measurements. Unsigned DNSSEC-off smoke cannot test validated-cache protection (Q02). |
| Sections 1/3: isolated Docker, separate resolver containers on a shared network. | Internal network, no published ports, explicit lab root/authority packet evidence. | Functional isolation verified. Original loopback addresses were adapted to internal RFC1918 addresses because loopback is container-local; [ADR 0003](../decisions/0003-dnssim-smoke-topology.md). |
| Section 3: containers pinned to separate CPU cores. | Planner marks core topology/affinity unimplemented. | Pending; worker-count settings are not CPU affinity. |
| Section 3: concurrent controlled attack and low-rate benign dnsperf streams. | Planned loaded phases preserve separate stream/rate fields; original scripts inspected. | Execution and rate calibration pending. Missing rates remain null. |
| Section 3: success/latency relative to an idle baseline. | Every planned loaded condition has an adjacent baseline with equal benign parameters. | Scheduling verified; neither baseline nor load is executed by the planner. |
| Section 3: unique query names per run, caches flushed between runs. | Distinct per-phase/stream namespace tokens; native cache proof in adapters. | Partial. Actual query/zone adaptation and per-phase reset/drain orchestration pending. |
| Section 3: each configuration repeated at least five times. | Config rejects fewer than five; planner preserves all cells/repetitions. | Scheduling verified; no repeated research campaign has run. |
| Sections 2/3: amplification from tcpdump; CPU/memory from container statistics. | Functional packet captures exist. Planner marks collectors unimplemented. | Research parsers, traffic attribution, capture validity and resource sampling pending. |
| Section 3: extended lab offered upstream; optional Hickory/CacheFlush. | Local committed reusable adapters and planner. | Upstream delivery pending. Optional extensions remain outside the required first campaign. |

## Per-step review rule

For every meaningful development step:

1. Read the relevant original PDF section and identify the requirement before editing.
2. Compare the resulting code/configuration with that requirement after the step.
3. Check observable behavior with appropriate tests or local evidence, and record what is still absent.
4. Update this map when coverage changes, append local evidence to `.tmp/proposal-checks.jsonl`,
   and preserve the next-step context in `.tmp/SESSION.md`.

Unit tests establish their specific invariants, not semantic equivalence of resolver protections or
completion of the scientific methodology. Functional smoke runs are not campaign repetitions.
Recheck the original PDF if its hash changes; do not carry this review forward silently.

## Latest development review: paired planner

Compared against section 3's planned technique: minimum five repetitions, matched idle baseline,
fresh run names and the full required resolver/profile selection. The default draft emits 75 planned
pairs/150 phases, including unsupported Knot cells, with explicit uncalibrated workload fields and
`execution_ready=false`. The [scheduling tests](../../tests/experiments/test_planning.py) cover pairing,
seeded order, uniqueness, unknown values, capability
gaps, strict configuration and absence of lab execution. This advances scheduling only; the table's
measurement, DNSSEC, workload and affinity gaps remain open.

Local validation: 146 tests pass on Python 3.11/3.13; both CLI runtimes produce the same seeded
condition order with fresh plan identities. Lint, configuration validation, package build and modified
documentation links pass. The PDF hash above was rechecked after implementation and validation.
