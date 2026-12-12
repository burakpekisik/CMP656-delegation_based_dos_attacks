# CMP656: Delegation-Based Amplification Attacks on DNS Recursive Resolvers

Research code for Ali Burak Pekışık's CMP656 proposal, **"Delegation-Based Amplification Attacks on DNS Recursive Resolvers:
A 2026 Cross-Version and Cross-Implementation Measurement Study."** It extends the isolated `dnssim` lab to measure the cost of
resolver mitigations to legitimate clients, alongside amplification and resolver resource use, under controlled delegation-based
attack workloads. The Python package is `dns_mitigation_lab` (`src/dns_mitigation_lab/`, command `dns-lab`).

## Safety boundary

All experiments run in an isolated local Docker lab with only lab-owned DNS servers and root hints. The lab network is internal.
Attack traffic must terminate inside it: the default treatment sends the original root-wildcard targets to a closed DNS sink on a
lab-only address (isolated sink), and the original-loopback treatment keeps the historical `127.0.0.89` targets inside the resolver's own
container namespace. Both are self-contained; neither reaches a public or third-party resolver, and native localhost guards are not
weakened. Never point a workload at public or third-party resolvers, and do not start lab runs while foreign containers are running.
See [target treatments](docs/experiments/delegation-targets.md) and [loopback audit](docs/experiments/loopback-audit.md).

## Getting started

Requirements: uv, Make and Python 3.11 or newer; Docker only for lab runs. Commands that exist now are listed in
[getting started](docs/getting-started.md); the basic checks are:

```bash
make setup
make lint test check
uv run --locked dns-lab --version
uv run --locked python -m dns_mitigation_lab config validate
```

## Results

The results documents are the only source for claims about measured behaviour:

- [Final study, 2026-12-06](docs/results/study-2026-12-06.md): 130 distinct valid paired observations, five per supported cell, with
  rejected attempts, unsupported profiles and interpretation limits visible.
- [Extension arms, 2026-12-07](docs/results/extension-arms-2026-12-07.md): Knot source variants, historical BIND 9.16 controls,
  original-loopback topology, a 60 s sensitivity arm and the Hickory DNS arm, plus the p95 tail-latency sections.
- [CacheFlush extension, 2026-12-07/08](docs/results/cacheflush-extension-2026-12-07.md): cache-eviction cost to a warmed legitimate set for
  four resolvers at two cache sizes, 40 valid pairs (annotated combination with a 38-pair sensitivity line), plus separately labelled
  uncredited descriptive rows for the 12 failed PowerDNS and Hickory pilot attempts (not valid repetitions, never pooled).
- [Portable report](docs/results/published/report.md) and its figures in `docs/results/published/`.
- [Query-budget diagnostics, 2026-12-12](docs/results/query-budget-diagnostics-2026-12-12.md): separate low-rate
  PowerDNS/Unbound binding probes, including an explicit Unbound global-quota follow-up; no concurrent attack-cost claim.
- [Joint native budget mitigation cost, 2026-12-12](docs/results/native-budget-cost-2026-12-12.md): 30 separate
  paired attack/legitimate observations. PowerDNS low budget reduces tagged upstream queries with direct legitimate
  loss; Unbound low global quota shows direct legitimate loss without a lower median attack-query factor.

Results are descriptive, from short bounded windows; they do not establish sustained capacity or general attack immunity.

## Why the study is built this way

[Methodology rationale](docs/planning/methodology-rationale.md) lists each measurement and phase with its reason and the decision
record. Decisions are in `docs/decisions/` (the index is at the end of the rationale document, ADR 0001 to 0044).
[Proposal compliance](docs/planning/proposal-compliance.md) compares each step with the original proposal.

## Working on the project

[AGENTS.md](AGENTS.md) is the canonical project context and workflow (`.claude/CLAUDE.md` imports it); [CONTRIBUTING.md](CONTRIBUTING.md)
holds branch and commit conventions. Large raw archives under `data/` are ignored and not committed.
