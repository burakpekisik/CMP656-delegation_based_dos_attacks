# DNS Mitigation Lab

Research tools for Ali Burak Pekışık's CMP656 proposal on the cost of DNS resolver mitigations.
The implementation currently provides configuration validation and Python development tooling.
The experiment harness and resolver comparison campaign are not implemented yet.

## Setup and checks

Requirements: uv, Make and Python >=3.11 (local default: 3.13). Docker is needed for later lab tasks,
not for the unit tests or configuration checks below. Dependencies are pinned in `uv.lock`.

```bash
make setup
make lint test check
uv run --locked dns-lab --version
uv run --locked python -m dns_mitigation_lab config validate
make build
```

`dns-lab config validate --root /path/to/CMP656` works from any working directory. It returns JSON
with the study parameters, internal network and output paths. Invalid configuration returns exit
code 2 and a message on stderr. Validation does not create output folders or start services.
Configs are supplied by the project checkout; they are not embedded into an installed wheel.

## Configuration

- `configs/study.toml`: study ID, deterministic scheduling seed, minimum five campaign repetitions
  and project-relative artifact directories. These are initial settings, not a frozen experiment matrix.
- `configs/lab.toml`: an internal RFC1918 IPv4 subnet. Host network collision checks belong to the
  compatibility step; static validation alone cannot prove network isolation.
- The loader rejects missing/unknown keys, unsupported schema versions and overlapping/escaping
  artifact paths. `smoke`, `pilot` and `study` use separate output trees.

Run `make graph` after coherent edits; install local hooks with `graphify hook install` once per
checkout. The interactive graph is generated at `graphify-out/graph.html` and is not committed.

## Project references

- [Project brief](planning/project-brief.md)
- [Repository organization](planning/repository-layout.md)
- [Protocol draft](planning/experiment-protocol-draft.md)
- [Architecture decision](decisions/0002-python-foundation.md)
- [Contribution rules](../CONTRIBUTING.md)

The package uses the [uv build backend](https://docs.astral.sh/uv/concepts/build-backend/).
CI follows the [official uv integration](https://docs.astral.sh/uv/guides/integration/github/), with
lint, unit tests, config validation and package builds; it never launches a load campaign.
