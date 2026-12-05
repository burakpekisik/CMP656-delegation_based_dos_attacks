# CMP656 project context

## Read first

- Proposal: `.tmp/N26120408_AliBurakPekisik.pdf`; extracted text: `.tmp/proposal-extracted.txt`.
- Scope and evidence: [project brief](docs/planning/project-brief.md).
- Proposed architecture: [repository layout](docs/planning/repository-layout.md).
- Measurement decisions: [protocol draft](docs/planning/experiment-protocol-draft.md).
- Local progress: `.tmp/PLAN.md`, `.tmp/TASKS.md`, `.tmp/SESSION.md` (ignored; may be absent in a fresh clone).
- Workflow: [CONTRIBUTING.md](CONTRIBUTING.md).

## Objective and current phase

Implement Ali Burak Pekışık's CMP656 proposal, **Delegation-Based Amplification Attacks on DNS
Recursive Resolvers: A 2026 Cross-Version and Cross-Implementation Measurement Study**.
The main contribution is the cost of resolver mitigations to legitimate clients, measured alongside
amplification and resolver resource usage. Extend dnssim rather than replace the original testbed.

Current phase: planning. The owner wants architecture and code organization clarified before
implementation. The layout and protocol documents are proposals, not accepted decisions.
No experiment harness or resolver configuration has been implemented yet. Do not interpret the
roadmap alone as authorization to run the complete experimental campaign.

Required families: BIND 9.18 and 9.20, Knot Resolver 6, Unbound, PowerDNS Recursor.
Keep the original BIND 9.16 variants as historical reproduction controls. Exact patch releases,
image availability, digests and supported settings must be verified before freezing the matrix.
Hickory and CacheFlush are optional extensions, after the main study works.

## Working conventions

- Speak Turkish with the owner; write code, comments, filenames and repository documents in English.
- Use `/home/ali_burak/Projects/CMP672` as a read-only style reference: src package, uv, TOML,
  Makefile entry points, pytest/ruff, protocol and decision records. Do not inherit its study definitions
  or its requirement to stop after every task.
- Use a new branch for every independent development. Follow the owner's exact branch conventions
  in CONTRIBUTING.md; do not default to `codex/` or reuse a completed feature branch.
- Commits may be made autonomously: one English Conventional Commit sentence, without AI attribution
  or co-author trailers. `.claude/settings.json` disables Claude commit/PR attribution for this repo.
- Preserve pre-existing changes. In the initial session, root `CLAUDE.md`, `README.md` and
  `docs/decisions/0001-project-layout.md` were already deleted in the working tree. Do not restore
  them or include their deletion in a commit unless the owner requests it.
- Record accepted architectural decisions in `docs/decisions/` when the discussion resolves them.
  Keep proposals clearly marked until then. Add executable commands only when they exist.

## Research and execution rules

- All experiments belong to the isolated local Docker lab in the proposal, with only lab-owned DNS
  servers and root hints. Account for per-container loopback when splitting dnssim across containers.
- Pin source revisions and image digests. Record actual binary versions, effective configuration,
  CPU affinity, thread counts, compiler settings when known, tool versions and workload parameters.
- At least five repetitions per configuration; concurrent controlled attack and low-rate benign
  streams; idle baselines; fresh query names and verified cache resets between runs.
- Keep raw evidence immutable and trace every result to a run manifest. Never invent measurements.
  Distinguish planned, completed, failed and invalid runs, and leave missing metrics missing.
- Measure resolver resources separately from workload generators and authoritative servers.
  Keep attack and benign traffic distinguishable in captures and summaries.
- Resolver settings with similar names may have different semantics. Preserve native names and units;
  do not imply that equal numeric settings establish equivalent protections.
- Test meaningful behavior: parsing, configuration validation, metric denominators, lifecycle cleanup
  and small lab smoke checks. No full load experiments in ordinary unit-test CI.

## Graphify workflow

- Use Graphify to inspect current dependencies before nontrivial changes; confirm findings in source.
- Refresh after each coherent change and before completing the work:
  `graphify update . --no-cluster`, then `graphify cluster-only . --no-label`.
- Outputs live in ignored `graphify-out/`: `graph.json`, `GRAPH_REPORT.md`, `graph.html`.
  Generated data, external code and local planning files are excluded via `.graphifyignore`.
- Local Git hooks are installed with `graphify hook install`; verify with `graphify hook status`.
  A fresh checkout needs hook installation again. Explicitly refresh after uncommitted edits too.
- During planning the graph represents real document structure and links, not unimplemented modules.
  AST/document-structure extraction does not establish semantic correctness.
