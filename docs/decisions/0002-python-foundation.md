# ADR 0002 — Python foundation and experiment organization

Status: accepted for initial implementation, 2026-12-05.

## Context

The owner instructed us to continue after reviewing the proposed architecture and development
sequence. CMP672 supplies a useful organizational precedent; DNS orchestration needs its own package.
The earlier ADR 0001 was already deleted by the owner and is not restored by this change.

## Decision

Use the `dns_mitigation_lab` src package, Python >=3.11, uv with a committed lockfile, a standard-library
CLI, TOML configuration and Makefile entry points. Default local Python is 3.13; CI checks 3.11 and
3.13. Add runtime dependencies only when a concrete task requires them.

Keep lab assets in `lab/`, source in `src/`, tests in `tests/`, and data by `smoke`/`pilot`/`study` stage
and run identity. Separate the lab lifecycle, native resolver adapters, workloads, measurements and
analysis as those capabilities are implemented. Use Docker Compose for the initial local topology.

Configuration is loaded explicitly from a project root, with no import-time service launch or output
creation. Reject unknown settings rather than silently running an unintended experimental condition.
Record seed 656 and a minimum five campaign repetitions; do not infer rates or versions from these
initial files. Keep the experimental metric definitions in draft until the pilot validates them.

Ignore generated evidence locally during development. Before final delivery, define an archived
evidence bundle with manifests and checksums; merely ignoring outputs is not an evidence retention
solution. No integration branch or remote is invented: local feature branches remain stacked until
the owner establishes an integration workflow.

## Consequences

Unit tests and CI do not require Docker, upstream source or attack traffic. The first lab slice will
adapt dnssim for benign-only BIND resolution. Exact image pins, mitigation settings, CPU allocation,
data export implementation and the final experiment matrix remain work for their dedicated tasks.
