# Paired experiment preflight

This command prepares one supported pair from a draft plan, proving full input integration, native
cache reset and observed CPU affinity before workload execution is implemented. It starts only
bounded benign readiness/cache queries. Attack and benign dnsperf streams, packet collectors,
resource sampling, outstanding-work drain and scientific measurements remain absent.

```bash
make plan EXPERIMENT=delegation-sink-pilot > .tmp/preflight-plan.json
# Inspect schedule and choose a supported pair_id, for example an Unbound/default cell:
uv run --locked python -c 'import json; p=json.load(open(".tmp/preflight-plan.json")); print(next(u["pair_id"] for u in p["schedule"] if u["resolver"]=="unbound" and u["profile"]=="default"))'
make experiment-preflight PLAN=.tmp/preflight-plan.json PAIR_ID=<pair-id>
# Equivalent CLI:
uv run --locked dns-lab experiment preflight --plan .tmp/preflight-plan.json --pair-id <pair-id>
```

Prepare the pinned source and selected resolver image with `lab prepare` first, as described in
[getting started](../getting-started.md). Preflight uses cached images only. Both target modes are
supported; the [original-loopback default and opt-in sink](delegation-targets.md) remain explicit.
Eight distinct kernel-reported physical cores are required for sink mode; original mode needs six.
Insufficient or inconsistent topology fails rather than sharing SMT siblings across roles.

## Identity and inputs

The source/configuration/Compose hashes, native selection, target policy, seed, repetition count
and selected phase identities must match the checkout. Old plans lacking a Compose hash are rejected.
The parent file is read without modification. Each invocation allocates fresh attempt identities and
stream names while preserving the parent's condition order, including when retrying the same pair.
The retained attempt plan identifies its parent; exact parent bytes are also archived as
`parent-plan.json`, and the outer manifest records their byte hash.
It still has `execution_ready=false` and the purpose `paired-preflight-only`.

Baseline and loaded preparation run sequentially in separate Compose projects. Each serves the full
original 50-owner × 1,500-NS referral structure from the verified materialized bundle, with native NSD
zone validation and served-byte hash checks. Both have 10,000 benign rows; only the loaded phase has
10,000 attack rows. Query files are mounted read-only into separate idle generator roles. No attack
query is issued. The baseline name denotes its intended measurement phase; no idle-baseline
measurement is collected here. See [workload preparation](workloads.md).

## Placement and cache evidence

A transient network-none helper in the pinned dnssim image reads the Docker host's allowed CPUs,
package/core IDs and SMT sibling sets. Roles receive one logical CPU from distinct physical cores:
resolver, attack client, benign client, root, authority and resolver observer, plus sink and its
observer for sink mode. Compose `cpuset` enforces the assignment. Docker documents the underlying
[CPU placement control](https://docs.docker.com/engine/containers/resource_constraints/#cpu).

For every running role, the observed Docker cpuset must match. Another network-none helper joins
only that role's PID namespace and reads every live native task's `Cpus_allowed_list`, including
PID 1 and worker threads. It works with images that contain no shell. Helpers are constrained to the
observed role's CPU, exclude their own process from the snapshot and are removed immediately.
They are transient preflight work, never a concurrent measurement workload. Capture roles reserve
cores but remain idle; no capture capability or losslessness is established by this command.

The recorded topology is what the Docker kernel exposes. On a VM/WSL host it does not establish
exclusive host hardware, eliminate other host processes or prove sustained placement/headroom during
load. Those checks remain required for measurement validity.

Every phase records native versions, settings, image details, tool versions and live affinity. The
cache sequence is a valid recursive control, native warm proof, reset, native miss proof and valid
refill. Because a probe can repopulate caches (notably Knot's counter-based probe), a final native
reset follows **all** observing DNS queries. Its acknowledgement is recorded; no later DNS probe
warms the cache. This is not proof that outstanding recursive work has drained. Resolver-native
proofs and mitigation semantics remain distinct.

## Evidence and failure handling

Evidence is stored under `data/smoke/raw/<UTC>-preflight-<attempt>/`, explicitly separate from study
results. It includes `attempt-plan.json`, `docker-host-topology.json`, `summary.json` and one directory
per phase, containing the workload manifest, served zones, resolved Compose, network/container
inspection, `affinity/*.json`, native settings and cache proofs, logs and cleanup results.

Manifests always retain `workload_executed=false` and `execution_ready=false`. A failed baseline
blocks loaded preparation; its status remains `not-started`. Log collection and teardown are separate
cleanup attempts. Final checks reject remaining project containers or networks. Failed evidence is
preserved; retries create new directories and namespaces. These are preflight records rather than
completed measurement manifests or campaign repetitions.

The [compliance map](../planning/proposal-compliance.md) records local validation and proposal gaps.
[ADR 0012](../decisions/0012-paired-preflight-and-affinity.md) records the decision. Q01/Q02/Q03 and
Q04's full-load target/capture capacity and treatment freeze remain open.

## Local validation on 2026-12-05

251 unit tests pass on Python 3.11 and 3.13, covering SMT separation, invalid topology/task affinity,
fresh attempts, stale/altered plans and bundles, native-cache ordering, baseline failure and
independent cleanup despite log timeout/nonzero exit, teardown failure or remaining networks.
Lint, configuration checks, package builds and documentation links pass.

Seven final functional pairs (14 phase preparations, 108 role-affinity snapshots) completed:

| Resolver | Profile | Target mode | Local evidence directory under `data/smoke/raw/` |
| --- | --- | --- | --- |
| knot-6 | default | isolated-sink | `20261205T125633Z-preflight-8fd9bcf478` |
| bind-9.18 | default | isolated-sink | `20261205T125729Z-preflight-5dbd75bc1c` |
| bind-9.20 | default | isolated-sink | `20261205T125807Z-preflight-398c4f44fb` |
| unbound | default | isolated-sink | `20261205T125846Z-preflight-54f0c23a66` |
| powerdns | default | isolated-sink | `20261205T125931Z-preflight-d258d3a597` |
| bind-9.20 | tightened | isolated-sink | `20261205T130022Z-preflight-b1ef08c815` |
| powerdns | relaxed | original-loopback | `20261205T130118Z-preflight-f8ffd60790` |

All final source/configuration/Compose hashes matched the validation checkout; served bytes match the bundles,
each phase retains 75,000 referral records, observed limits match selected native profiles, every
role's task/cpuset evidence matches its distinct core and all project containers/networks/helpers
were removed. The extra tightened/relaxed checks exercise plumbing, not a protection comparison.

The deliberately interrupted earlier Unbound attempt
`20261205T125516Z-preflight-8e9ced0408` preserves a completed baseline, failed loaded preparation
(`Interrupted`) and successful cleanup for both projects. It is excluded from the seven final pairs.
Its local index/log/parent plan are retained separately; no raw evidence was overwritten.

These checks serve full zones and issue benign control queries; they do not recursively exercise
the full attack workload or establish high-rate capacity. Neither the completed preparations nor
the 14 phase directories count toward the proposal's five measured repetitions per configuration.
