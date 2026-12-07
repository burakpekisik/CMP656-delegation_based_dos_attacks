# ADR 0042: Native lab runs are serialized; builds and offline work have explicit resource rules

- Status: accepted operating rule (owner request, 2026-12-07)
- Related: [ADR 0012](0012-paired-preflight-and-affinity.md), [ADR 0027](0027-immutable-study-registration-and-checkpoints.md), [ADR 0033](0033-source-built-knot-budget-variants.md), [ADR 0039](0039-hickory-dns-extension.md)

## Context

All measurements share one VM and one Docker engine; resolver, generators and observers sit on singleton physical cores
(ADR 0012) and cgroup CPU/memory are sampled (ADR 0014). CPU, memory or I/O pressure from another job can change the measured
resolver cost or the infrastructure-headroom gates, and a registered campaign already enforces a common-worktree lab lock
(ADR 0027). During the study the host came under pressure and WSL was restarted (study results, operational provenance); a
parallel source build during the Hickory work was a likely cause of a later WSL crash. The owner then set explicit limits.

## Decision

- Native lab runs (smoke, diagnostics, pilots, campaigns) are strictly serialized and never overlap builds or heavy test
  runs. Before any lab run, `docker ps` is checked for foreign containers (for example `experitrade-*`); if any run, they are not touched and no
  lab run starts.
- Offline work (documents, ADRs, analysis, ordinary tests) may run in parallel with builds, but not with a native run when it is heavy.
- Source builds may use up to `CARGO_BUILD_JOBS=8` and about 10 GB of memory; 4 jobs when less than 8 GB is available; concurrent
  variant builds only when more than 4 GB stays available. The job count is recorded in the image provenance.
- Python 3.11 and 3.13 test runs are executed sequentially, because they share one virtual environment (a parallel run raced on it);
  pytest-xdist is not a locked dependency.

## Consequence

Measurement validity is protected from self-inflicted interference; the cost is longer wall-clock time. This is an operational rule, not a
change to any frozen measurement source or threshold.
