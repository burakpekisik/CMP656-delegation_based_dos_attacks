# Knot Resolver 6 support

## Scope and selected build

The [pinned spec](../../configs/resolvers/knot-6.toml) selects the official `cznic/knot-resolver` image
by digest, inspected from `v6.5.1`. The manager package reports **6.5.1** and the worker binary reports
**6.5.1.dev1+80609f**. Both identities are retained; the suffixed worker version is not shortened into
a plain stable-release claim. The project identifies its official images in the
[download documentation](https://www.knot-resolver.cz/download/).

**Only the default profile is supported.** The inspected manager schema has no verified adjustable
outgoing-query budget for tight/relaxed sweeps. `--profile tightened` and `--profile relaxed` fail
before launching the lab. Response rate limiting is not used as a replacement. This is an explicit
gap against the full proposal matrix, tracked in [Q01](../open-questions.md#q01--knot-resolver-6-mitigation-intervention).

```bash
make setup
make check
make lab-prepare RESOLVER=knot-6
make lab-smoke RESOLVER=knot-6 PROFILE=default
```

The direct equivalent is `uv run --locked dns-lab lab smoke --resolver knot-6`. No additional host
dependencies or runtime Python packages are needed; `kresctl` and the manager are inside the image.

## Native configuration and readiness

The adapter starts the version-6 manager and supervises one worker through it. JSON is a supported
form of its [declarative configuration](https://www.knot-resolver.cz/documentation/v6.5.1/config-overview.html).
Management stays on `/run/knot-resolver/kres-api.sock` inside the container. The manager's live
configuration must match the rendered file; actual DNS resolution verifies that a worker serves
the expected answer. Native validation, schema and converted worker Lua are saved for inspection.

The local root is installed with an explicit Lua addition that loads the hints module and reads the
lab root-hints file. Upstream IPv6 is disabled, the network stays internal and no host DNS port is
published. The default no-RD refusal, UDP rate-limiting disabled state and enabled defer are preserved.
The worker count is one. DNSSEC is disabled solely for the unsigned functional lab. The separate
[owned-root diagnostic](../experiments/dnssec.md) enables validation and observes bounded distinct-
name NSEC reuse; attack protection and signed performance have not been measured. See [Q02](../open-questions.md#q02--dnssec-and-default-protection-claims).

Recorded schema defaults include rate-limiting enable=false, defer enable=true and TCP pipeline=100.
These are manager-schema settings, not a full inspection of compiled work budgets. Native source
review and a defensible mitigation intervention remain necessary for the research matrix.

## Cache evidence

The adapter leaves no-RD refusal enabled. A known recursive probe is bracketed by native metrics from
the single worker. For unsigned probes and warm proofs, exactly one new answer is required; `answer.cached` must
increase by one for a warm hit. Signed cold validation can complete an additional internal request.
That case requires closed native request/answer accounting at both snapshots, exactly one new IPv4
external request, no IPv6 request and a fully reconciled internal-answer delta. Zero cached-answer
increase across all completed work then proves the known client did not increment the native cached
flag. Mixed cached internal answers remain ambiguous and cannot pass. Both probes must return the expected
`firewall.home.lan A 127.0.0.207`. Missing or reset counters and extra answers invalidate the proof.
The meanings of the counters are documented by the
[statistics collector](https://www.knot-resolver.cz/documentation/v6.5.1/dev/modules-stats.html).

The entire cache is cleared with `kresctl cache clear --json`. The adapter checks the removal count
and waits through bounded retries if `chunk_limit` indicates asynchronous work. A success exit code
alone is not accepted as completion. The following uncached probe proves that the known answer
needed fresh resolution; the lab's final recursive lookup must also succeed. See the
[manager cache API](https://www.knot-resolver.cz/documentation/latest/manager-api.html#cache-clearing-api).

## Verified local checks on 2026-12-05

| Check | Local run ID |
| --- | --- |
| Knot default | `20261205T074052Z-51832d01` |
| Unbound regression | `20261205T074105Z-d5a28169` |
| BIND 9.18 regression | `20261205T074114Z-9d0e6814` |
| BIND 9.20 regression | `20261205T074121Z-2779ed13` |
| Historical BIND regression | `20261205T074127Z-b256c73c` |

All five checks completed with successful cleanup. In the Knot run, the warm probe increased the
cached counter from 0 to 1; the post-clear probe left it at 1 while adding one answer. The clear
acknowledgment reported nine removals. Packet evidence showed queries to both the lab root and
authority. These are functional observations, not amplification or latency research results.

Evidence is under `data/smoke/raw/<run-id>/`, ignored by Git. Native files include
`resolver-manager-version.txt`, `resolver-version.txt`, `resolver-schema.json`,
`resolver-live-config.json`, `resolver-generated.lua`, `resolver-settings.json` and JSON cache probes
in `cache-before.txt` / `cache-after.txt`. See [ADR 0006](../decisions/0006-knot-manager-and-capabilities.md).

Knot intervention scope is explicitly default-only under [ADR 0023](../decisions/0023-default-only-knot-intervention.md). Unsupported profiles stay visible; the literal three-profile
coverage gap is disclosed. All other native selections retain their own budget sweeps.

## Lab-built Knot budget variants (extension arm)

The extension resolver `knot-6-src` ([ADR 0033](../decisions/0033-source-built-knot-budget-variants.md),
including its amendment) uses `lab/knot/Dockerfile` to rebuild kresd, libkres and modules from the
v6.5.1 tag over the pinned official image. The collected variants change only
`KR_COUNT_NO_NSADDR_LIMIT` (default 5 = unmodified source-default control, tightened 2, relaxed 20),
with `KR_ITER_LIMIT` left at 100. The guard is compiled into libkres (`iter_choose_transport`).
The earlier `KR_ITER_LIMIT` 50/100/400 builds remain as pilot-only `knot-6-iter`, because twelve
pilots showed no profile effect; they are not collected. These are lab builds, not factory
binaries; official `knot-6` cells and the frozen study are unchanged and must not be pooled.

Each image carries `/usr/share/knot-resolver-lab-provenance` (source commit, patched defines,
objdump compare immediates, package versions, logs, hash manifest). The adapter verifies kresd and
libkres sha256, the commit, the define and the compare immediate before measurement. Apt packages are
not version-pinned; exact build package versions are recorded in `build-packages.txt`. Rebuilt
binaries were byte-identical across builds. Build with
`docker build -f lab/knot/Dockerfile --build-arg NSADDR_LIMIT=<n> -t cmp656/knot-ns-<profile>:lab lab/knot`;
the toml pins the local image IDs.
