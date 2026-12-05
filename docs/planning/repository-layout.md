# Proposed repository and code layout

Status: initial organization accepted in [ADR 0002](../decisions/0002-python-foundation.md) following
the owner's instruction to continue on 2026-12-05. The complete tree remains a target design;
modules are created only as their tasks are implemented. Measurement details are still in draft.

## Organization

Use Python with uv for orchestration and analysis, Docker Compose for the local lab, TOML for
experiment parameters, and native configuration templates for each resolver. Start with a command-line
pipeline; the proposal does not require a UI, web service or database.

```text
AGENTS.md                         canonical persistent project context
.claude/CLAUDE.md                 imports AGENTS.md for Claude sessions
.claude/settings.json             disables Claude commit/PR attribution
CONTRIBUTING.md                   branch, commit and verification conventions
pyproject.toml / uv.lock          package metadata and locked environment
Makefile                         short, discoverable pipeline commands
.github/workflows/ci.yml          lint and unit checks without load experiments
configs/
  study.toml                     metric definitions, seed, repetitions, run phases
  lab.toml                       local topology, affinity and resource budgets
  resolvers/<resolver>.toml       image pins, versions and native profile parameters
  experiments/<experiment>.toml  matrix selections and workload parameters
lab/
  compose.yaml                   shared internal network and service templates
  dnssim/                        small documented adaptations of the upstream lab
  resolvers/<resolver>/           native config templates and image recipes if needed
src/dns_mitigation_lab/
  __init__.py
  cli.py                         dispatches explicit pipeline commands
  config.py                      parses and validates TOML in one place
  models.py                      experiment spec, run identity and status records
  common/                        subprocess, filesystem and logging helpers
  lab/                           compose lifecycle, topology checks, readiness
  resolvers/                     common adapter contract and native implementations
  workloads/                     dnssim workload integration and run-specific names
  experiments/                   matrix expansion, scheduling and run lifecycle
  measurements/                  packet, workload and resource-log parsing
  analysis/                      aggregation, comparisons and uncertainty
  reporting/                     reproducible tables, figures and report generation
tests/                           mirrors package areas; small evidence fixtures
docs/
  planning/                      current proposals and source inspection
  decisions/                     accepted architecture decisions, when agreed
  protocol.md                    frozen measurement protocol, after discussion
  tasks/                         stable implementation task specifications, if useful
external/dnssim/                  pinned upstream checkout; ignored
data/<stage>/raw/<run-id>/        manifests, captures, rendered configs and tool logs
data/<stage>/processed/           reproducible tabular metrics
reports/<stage>/generated/       generated figures, tables and machine summaries
graphify-out/                    generated project graph; ignored
.tmp/                            proposal, local roadmap and session notes; ignored
```

Create modules when a task needs them, rather than adding empty scaffolding. Package name
`dns_mitigation_lab` is accepted. Initial stages are `smoke`, `pilot` and `study`; one engine will handle
all three so pilot and final metrics cannot drift. Data lives by stage/run, not inside source folders.
Raw/processed/generated outputs are initially ignored; agree a compact evidence bundle or archive
policy before final delivery so results remain available beyond a single machine.

## Module boundaries

| Area | Owns | Boundary |
| --- | --- | --- |
| config/models | validated specifications, paths, run IDs and states | No containers launched while importing modules. |
| lab | local services, readiness, capture placement and cleanup | Does not decide resolver-native settings. |
| resolvers | render config, report version, reset cache, verify readiness | Preserve native limit semantics; report unsupported operations explicitly. |
| workloads | inputs and distinct attack/benign identities | Adapt original dnssim generators before introducing new implementations. |
| experiments | lifecycle, baseline pairing, repeats and manifests | Calls adapters and collectors; does not parse metrics itself. |
| measurements | raw evidence to per-run observations | Pure parsers where possible; retain missing/invalid observations. |
| analysis/reporting | estimates, uncertainty, plots and traceable summaries | Consume measurements rather than executing experiments. |

Adapters need only a small shared contract initially: render native config, identify actual binary,
wait for readiness and reset/verify cache state. Add methods only when a second implementation
needs the abstraction. Use explicit injection of run specs and paths rather than mutable global state.
Use the Docker CLI through subprocess initially; a Docker SDK can be evaluated if the need arises.

## Decisions to settle before implementation

1. Accept the src package name and TOML/Compose/Makefile approach.
2. Confirm stage/run output organization and the evidence archive policy.
3. Agree the first vertical slice: one dnssim authority, one BIND resolver, benign-only resolution,
   reproducible configuration and successful cleanup before adding attack traffic.
4. Freeze exact image versions after a compatibility spike, not from the proposal's historical labels.
5. Choose an integration branch. None is configured and the repository currently has no remote.

See [the project brief](project-brief.md) and [the protocol draft](experiment-protocol-draft.md).
