# CMP656 Project Context

## Project

Course: CMP656 – Advanced Computer and Network Security, Hacettepe University.
Student: Ali Burak Pekışık (N26120408).
Proposal: “Delegation-Based Amplification Attacks on DNS Recursive Resolvers: A 2026 Cross-Version and Cross-Implementation Measurement Study.” The proposal PDF is kept locally at `.tmp/N26120408_AliBurakPekisik.pdf` and is intentionally not tracked.

## Goal and research question

Extend the open-source `dnssim` isolated lab to compare current recursive resolvers against delegation-based amplification attacks. The main contribution is mitigation cost: test whether resolver limits contain attack amplification while shifting cost onto benign clients, measured as success rate and latency. Also measure amplification and resolver CPU/memory across versions and implementations. No live or third-party resolver may be targeted; experiments run only in an isolated Docker lab on loopback/private lab-only addresses.

## Proposed experiment

- Start from the published dnssim Docker image; the proposal notes that upstream submodule definitions are incomplete.
- Existing baseline includes a client, BIND 9 resolver, and NSD root/authoritative servers; image includes BIND 9.16.2, 9.16.6, and 9.16.33.
- Planned additions: BIND 9.18 and 9.20, Knot Resolver 6, Unbound, PowerDNS Recursor; Hickory DNS is optional.
- Put each resolver on a shared isolated Docker network with dnssim servers; pin containers to separate CPU cores where feasible.
- Run concurrent high-rate attack and low-rate benign dnsperf streams. Compare benign success and latency to an idle baseline.
- Compute amplification from tcpdump captures; read CPU and memory from container statistics.
- Use unique query names per run, flush caches between runs, and repeat each configuration at least five times.
- Sweep resolver limits (e.g. BIND `max-recursion-queries`) at default, tightened, and relaxed values. Plot amplification against benign success/latency.
- CacheFlush is an optional extension only after core work is complete.

## Repository conventions

- Mirror the stage-based Python structure in `/home/ali_burak/Projects/CMP672`: package code under `src/`, configuration in `configs/`, task specifications in `docs/tasks/`, decision records in `docs/decisions/`, generated data split under `data/<stage>/raw` and `processed`, checks in `tests/`, and reports separated from code.
- Keep raw experiment evidence immutable and reproducible; derived tables/figures must be regenerable from raw files and recorded configuration.
- Record image digests, resolver versions, host/tool versions, workload parameters, CPU allocation, and run seeds with every experiment.
- Keep the attack generator rate-bounded and guarded by an explicit lab-target allowlist. Add a dry-run/config validation path before any load is generated.
- Do not claim a resolver/version comparison when its image/version or configuration cannot be verified.
- Use English for code, comments, filenames, and reports. Explain research decisions in `docs/decisions/` and uncertainties in `reports/open_questions.md`.
- Work task-by-task from `.tmp/PLAN.md`; summarize produced files and notable questions at each milestone.

## Git conventions

- New independent work starts on a new branch.
- Branch names: `feature/ali.pekisik/YYYY.MM.DD-feature-name` and `bugfix/ali.pekisik/YYYY.MM.DD-bugfix-name`.
- Prefer one-sentence conventional commits.
- Do not add a Claude co-author trailer to commits.

## Current status

Only the project foundation is being prepared. The experiment design and tooling choices are not yet implemented. Confirm open design decisions with the student before locking the protocol or writing attack-generation code.
