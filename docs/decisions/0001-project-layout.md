> Status: Superseded by ADR 0002 (accepted foundation); historical record. The package became `dns_mitigation_lab` and the `reports/` and `validation/` directories were not adopted as proposed.

# Decision 0001: Project layout

Date: 2026-12-05
Status: Proposed for review

## Context

CMP656 starts as an empty repository. CMP672 provides a useful precedent: Python package under `src/`, focused configuration files, task specifications and decision records under `docs/`, and data separated by lifecycle stage. The CMP656 proposal is a reproducible experiment extension to an existing Docker lab.

## Decision

Use a stage-based Python project layout. Keep source code in `src/dns_delegation_lab/`, experiment configuration in `configs/`, task specs and decisions in `docs/`, raw and processed outputs separated under `data/`, validation artifacts under `validation/`, and generated research outputs under `reports/`. Keep the proposal and working plan in ignored `.tmp/`.

## Consequences

This separates experiment implementation from generated evidence and makes it possible to reproduce reports from recorded inputs. Exact stage names, storage formats, orchestration dependencies, and whether the lab is container-per-resolver or uses a shared dnssim container remain open until the protocol is reviewed.
