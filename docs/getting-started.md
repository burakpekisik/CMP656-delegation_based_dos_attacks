# DNS Mitigation Lab

The completed bounded study and portable figures are available in
[final results](results/study-2026-12-06.md). It contains 130 distinct valid pairs, five per supported
cell, across explicitly declared continuation batches; unsupported profiles and limitations remain
visible. The execution commands below remain available for reproduction.

Research tools for Ali Burak Pekışık's CMP656 proposal on the cost of DNS resolver mitigations.
The implementation provides pinned native BIND 9.18/9.20, Unbound, Knot and PowerDNS adapters,
cache and placement checks, original dnssim workloads, registered paired execution, independent
raw observations, immutable offline analysis and scientific reports. Native query budgets retain
their implementation-specific semantics. Knot has only its verified default profile; unsupported
tightened/relaxed interventions remain explicit. Draft planning and functional/pilot commands
remain separate from completed scientific observations. The final study contains five valid
paired repetitions per supported cell under its documented bounded protocol and continuation
amendment; it does not establish sustained capacity or general attack immunity.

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
  smoke execution step; static validation alone cannot prove network isolation.
- `configs/upstream.toml`: dnssim source revision and published image digest, validated by lab commands.
- `configs/resolvers/*.toml`: exact resolver binary versions, image digests and native profiles;
  these and upstream pins are checked by config validation too.
- The loader rejects missing/unknown keys, unsupported schema versions and overlapping/escaping
  artifact paths. `smoke`, `pilot` and `study` use separate output trees.

Run `make graph` after coherent edits; install local hooks with `graphify hook install` once per
checkout. The interactive graph is generated at `graphify-out/graph.html` and is not committed.

For the optional local integration check, run `make lab-prepare lab-smoke` after setup. This starts
only a bounded benign lookup and removes its lab resources afterward. See [lab smoke](lab-smoke.md)
for requirements, evidence paths and the verified result. Unit-test CI does not run this command.
For modern BIND, use `make lab-prepare lab-smoke RESOLVER=bind-9.20 PROFILE=default`; see
[BIND support](resolvers/bind.md) for the other version/profiles and cache proof.
Use `make lab-prepare lab-smoke RESOLVER=unbound PROFILE=default` for [Unbound](resolvers/unbound.md).
The shared adapter contract preserves resolver-native startup, control and evidence differences.
Use `make lab-prepare lab-smoke RESOLVER=knot-6` for [Knot's default profile](resolvers/knot.md).
Use `make lab-prepare lab-smoke RESOLVER=powerdns PROFILE=default` for [PowerDNS](resolvers/powerdns.md).
Read [open methodology questions](open-questions.md) before treating functional checks as study data.

`make plan` prints a draft JSON schedule without Docker or workload execution. It includes the
requested full matrix, paired idle/loaded phases and missing capabilities; it remains non-executable.
See [experiment planning](experiments/planning.md) and [proposal compliance](planning/proposal-compliance.md).

`dns-lab workload materialize --plan <plan.json> --run-id <phase-run-id>` prepares one phase's
namespaced original dnssim inputs without starting DNS traffic. See [workload preparation](experiments/workloads.md)
for source verification, immutable bundle files and the unresolved root-wildcard issue.

`make lab-audit-loopback RESOLVER=unbound` inspects actual DNS sockets and four bounded no-RD probes
inside an isolated resolver namespace. See [loopback audit](experiments/loopback-audit.md) for all
six selections, transport differences, packet evidence and the remaining Q04 treatment decision.

`make lab-verify-delegation RESOLVER=unbound TARGET_MODE=isolated-sink` verifies a single original
referral through a separate closed-DNS target. Use `TARGET_MODE=original-loopback` for the retained
control. Plans default to original-loopback; the alternate `delegation-sink-pilot` spec opts into
the sink treatment. See [target treatments and verification](experiments/delegation-targets.md).

`make experiment-preflight PLAN=<plan.json> PAIR_ID=<supported-pair-id>` prepares both phases with
fresh attempt names, full served zones, verified task affinity and native cache reset. It requires
sufficient distinct cores and cached images. It sends bounded benign control queries only; generators
and observers stay idle. See [paired preflight](experiments/preflight.md).

`make experiment-exercise PLAN=<plan.json> PAIR_ID=<pair-id>` runs a bounded pilot-only benign
baseline followed by concurrent attack/benign dnsperf processes. Generate its explicit low-rate plan
with `make plan EXPERIMENT=delegation-exercise`. See [bounded streams](experiments/streams.md) for
limits, process evidence and missing measurement validity.

The bounded exercise also collects [raw packets and per-role resources](experiments/observations.md).
Collection integrity is checked; client validation and offline attribution are separate stages.
Native drain and campaign validity remain pending.

`make experiment-client-check PLAN=<json> PAIR_ID=<pair-id>` validates native benign completion,
expected answer content and client latency from independent client packets while explicitly omitting
resource sampling. Full exercise still requires resources. See [client validation](experiments/client-metrics.md);
both modes remain bounded pilot checks with campaign validity false.

`make experiment-analyze EVIDENCE=<completed-raw-pair>` derives scoped UDP/TCP query, outgoing capture
packet/IPv4-byte factors and paired descriptive client results without Docker. Outputs are new
processed artifacts with separate parser provenance; raw files remain unchanged. See
[windowed analysis](experiments/amplification.md) for definitions, validation and coverage limitations.
It also reports [bounded wire pacing and overlap](experiments/delivery.md), separately from analysis
completion and campaign validity; native reply waits are not the send-duration denominator.
Paired preparation and stream checks also retain [native activity snapshots](experiments/native-activity.md)
outside capture/resource windows. These native gauges advance lifecycle evidence; complete drain
remains unverified.

`make experiment-quiescence-check PLAN=<json> PAIR_ID=<pair-id>` adds bounded native/kernel queue
polling and captured endpoint checks after closing the main resource window. It uses the same
low-rate isolated-sink plan and requires resource collection. See [quiescence](experiments/quiescence.md)
for its separate windows, TCP closure diagnostics and remaining complete-drain limitations.

`make plan EXPERIMENT=delegation-runtime-check` prepares the explicit six-second task-placement
diagnostic. Run it with `make experiment-runtime-check PLAN=<json> PAIR_ID=<pair-id>`. Its read-only
static observer is built with the pinned dnssim GCC toolchain, mounted into existing roles and
sampled during send windows. [Runtime affinity](experiments/runtime-affinity.md) documents the
instrumentation CPU included in role totals and the remaining capacity/continuous-affinity limits.

## Project references

- [Project brief](planning/project-brief.md)
- [Repository organization](planning/repository-layout.md)
- [Protocol draft](planning/experiment-protocol-draft.md)
- [Architecture decision](decisions/0002-python-foundation.md)
- [Dnssim topology decision](decisions/0003-dnssim-smoke-topology.md)
- [Contribution rules](../CONTRIBUTING.md)

The package uses the [uv build backend](https://docs.astral.sh/uv/concepts/build-backend/).
CI follows the [official uv integration](https://docs.astral.sh/uv/guides/integration/github/), with
lint, unit tests, config validation and package builds; it never launches a load campaign.

The separate [rate pilot](experiments/calibration.md) executes candidate 25–1,000-QPS attack
streams with a five-QPS benign stream, full original inputs, independent captures/resources and
bounded quiescence. `make experiment-calibrate PLAN=<plan> PAIR_ID=<pair>` uses a plan from
`delegation-rate-pilot`. The [clean signed arm](experiments/signed-measurements.md) uses the same
commands with `delegation-signed-rate-pilot` and explicit native owned-root validation evidence.
Offline analysis keeps actual pacing and provisional infrastructure
headroom separate from campaign validity. Ordinary bounded commands keep their existing limits.

The [owned-root DNSSEC diagnostic](experiments/dnssec.md) signs full original zones with the
pinned native tools and checks AD/content, bogus/CD and distinct-negative NSEC behavior. Use
`make plan EXPERIMENT=delegation-dnssec-check` and `make experiment-dnssec-check PLAN=<plan>
PAIR_ID=<pair>`. It runs no workload streams or resource-cost measurements. Its corrupted additional
control is confined to the diagnostic and is prohibited from clean signed measurement zones.

The [evidence-bound protocol](experiments/protocol.md) binds candidate study recipes to actual
native profile/arm capacity evidence. `make experiment-protocol ANALYSES="<derived-directory> ..."`
writes a new artifact under study processed storage. Missing/invalid/stale evidence leaves it draft;
the protocol command starts no DNS and does not execute scientific repetitions.

[Campaign registration/checkpoints](experiments/campaign-checkpoints.md) bind a frozen protocol to
an interleaved immutable schedule. `dns-lab campaign register --protocol <directory>` creates control
files, and `dns-lab campaign status --campaign <directory>` inspects progress.
`dns-lab campaign run --campaign <directory> --max-attempts 1` explicitly dispatches a whole native
pair, with archived study classification and a campaign-wide pre-stream kernel binding.
`dns-lab campaign recover --campaign <directory>` resolves one interrupted or unclean owned attempt
with a separate processed diagnostic; unresolved attempts block subsequent dispatch. Registration
alone does not execute observations, and no native study repetition is claimed by control tests.

The [campaign aggregator](experiments/aggregation.md) verifies immutable study evidence and
publishes paired-run JSON/CSV with explicit missing repetitions:
`dns-lab campaign aggregate --campaign <directory>`. Partial evidence stays incomplete; repeated
native measurements remain pending. The [scientific renderer](experiments/reporting.md) exports
the verified aggregate as standalone figures and an English report:
`uv run --locked --group report dns-lab campaign render --aggregate <directory>`.

The [native study validation](experiments/native-study-validation.md) records the frozen26-cell
capacity protocol and actual setup interruption/recovery/fresh-pair/publication check. It remains
separate from the required main130-pair study and does not supply its repetitions.
