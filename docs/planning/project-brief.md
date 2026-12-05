# CMP656 project brief

Status: proposal interpretation with initial implementation notes, 2026-12-05. No research
measurements have been collected; the benign-only compatibility check has passed.

## Source of truth

Ali Burak Pekışık, N26120408, CMP656 — Advanced Computer and Network Security,
Prof. Ahmet Burak Can. Proposal: **Delegation-Based Amplification Attacks on DNS Recursive Resolvers:
A 2026 Cross-Version and Cross-Implementation Measurement Study** (October 2026).
The supplied PDF lives at `.tmp/N26120408_AliBurakPekisik.pdf`; `.tmp/` is intentionally ignored.

The main question is whether resolver limits prevent delegation-based amplification or transfer its
cost to legitimate clients through failed or slower resolution. The study compares amplification,
resolver resource consumption and benign success/latency relative to idle baselines.

## Scope from the proposal

| Priority | Deliverable |
| --- | --- |
| Main | Quantify mitigation cost under default, tightened and relaxed native limit settings. |
| Required | Compare BIND 9.18/9.20, Knot Resolver 6, Unbound and PowerDNS Recursor under the same workload conditions. |
| Required | Extend dnssim to drive separate resolver containers over a shared local Docker network. |
| Historical controls | Reproduce relevant behavior of dnssim's BIND 9.16.2, 9.16.6 and 9.16.33 variants. |
| Optional | Hickory DNS and related attacks such as CacheFlush, after the main contributions. |

Use the published dnssim image as the starting point. The proposal calls for separate CPU affinity,
concurrent attack/benign dnsperf streams, capture-derived amplification, CPU/memory monitoring,
unique run query names, cache flushing and at least five repetitions per configuration.

The proposal's release and support statements are historical claims, not verified current version
selections. Freeze exact releases and image digests after checking official upstream sources.
Do not substitute another resolver family or drop a required family silently if packaging is difficult.

## Findings from source inspection

- CMP672's actual code uses an installable `src/agents_in_the_wild/` package, uv lockfile,
  shared/stage TOML configs, Makefile entry points, pytest/ruff and decision records.
  Reuse this organizational approach, not its research-specific code or approval gates.
- [Dnssim README](https://github.com/ShaniBenAtya/dnssim) documents the published
  `shanist/dnssim:latest` image and a single-container loopback topology. It also documents modified
  BIND root-server selection, disabled optimization and thread-related modifications. Historical and
  modern builds therefore need a recorded build/thread comparison before CPU results are interpreted.
- [Dnssim .gitmodules](https://github.com/ShaniBenAtya/dnssim/blob/master/.gitmodules) uses SSH URLs
  and does not provide a complete portable checkout recipe for every resolver directory copied by the
  [Dockerfile](https://github.com/ShaniBenAtya/dnssim/blob/master/Dockerfile). Image-first reproduction
  is the proposal's starting strategy; image contents and availability still need inspection.
- Loopback belongs to each container. A separate resolver cannot reach dnssim's `127.0.0.2` root
  through a shared bridge without updating listeners, root hints and zone address records. This is
  the first feasibility check, not a reason to build a replacement DNS lab.

These were preparation observations on 2026-12-05. The subsequent implementation has pulled and
inspected the pinned image and validated separate-container resolution; see [lab smoke](../lab-smoke.md).

## Environment observed locally

Docker client and daemon respond (29.6.2); Compose responds (v5.3.1). There are 16 reported logical
CPUs and approximately 842 GiB available on the project filesystem. uv, Python 3 and Graphify are
available. Host tcpdump, tshark and dnsperf were not found on PATH; the image's tools still need
inspection. CPU numbering, SMT, affinity availability and image platform remain to be checked.

Implementation update: the pinned image is linux/amd64 and reports BIND 9.16.6 / NSD 4.5.1.
The local CPU topology reports eight cores with two logical CPUs each. CPU pinning and performance
calibration remain later tasks; the current smoke only verifies functionality.

## Next documents

- [Proposed layout](repository-layout.md)
- [Experiment protocol draft](experiment-protocol-draft.md)
- [Shared agent context](../../AGENTS.md)
- [Contribution workflow](../../CONTRIBUTING.md)
