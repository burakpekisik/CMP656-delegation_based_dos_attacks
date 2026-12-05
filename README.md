# CMP656 DNS Delegation Attack Measurement Lab

Research code for the CMP656 project **“Delegation-Based Amplification Attacks on DNS Recursive Resolvers: A 2026 Cross-Version and Cross-Implementation Measurement Study.”**

The project extends the isolated `dnssim` lab to measure resolver amplification, resource use, and benign-client outcomes under controlled delegation-based attack workloads. Experiments are restricted to an isolated Docker network on loopback; live and third-party resolvers are out of scope.

## Current stage

Project foundation and experiment design. See [CLAUDE.md](CLAUDE.md) for persistent project context and `.tmp/PLAN.md` for the task plan. No experiment harness has been implemented yet.

## Proposed layout

```text
configs/                 versioned experiment and resolver settings
src/dns_delegation_lab/  Python orchestration, workloads, capture and analysis
  common/                 shared Docker, process and measurement helpers
  resolvers/              resolver adapters and configuration generation
  workloads/              benign and attack query generation
  experiments/            run orchestration and repetition management
  analysis/               packet, resource and latency metrics
tests/                    unit and integration tests
data/<stage>/             generated inputs and processed measurements
validation/               run checks and manual spot checks
reports/                  experiment summaries, figures and tables
docs/                     protocol, decisions and task specifications
external/                 pinned or documented third-party sources
.tmp/                     local planning and source proposal (not versioned)
```

## Safety boundary

All attack traffic must terminate inside the isolated lab. Before any workload starts, verify the resolver and authoritative services are attached only to the lab network and the configured destination addresses are loopback or private lab-only addresses. Never point the workload at public or third-party resolvers.
