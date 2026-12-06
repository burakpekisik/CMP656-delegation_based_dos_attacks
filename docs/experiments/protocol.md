# Evidence-bound short-window study protocol

The two `study` recipes are candidate conditions, not authorization by themselves to execute a
campaign. They request unsigned/owned-signed arms, the five pinned selections, native three-profile
sweeps with explicitly default-only Knot, 1,000 attack QPS, five benign QPS and ten-second send
windows. At five repetitions, the supported matrix requires 130 paired observations / 260 phases.
Four unavailable arm/profile cells remain unsupported rather than becoming failures or zeros.

Construct a protocol without starting Docker, DNS or a workload:

```bash
make experiment-protocol
make experiment-protocol ANALYSES="<derived-capacity-directory> <another-directory>"
dns-lab experiment protocol --analysis <derived-capacity-directory> --output <new-study-processed-directory>
```

The default output is a new content-identified directory under `data/study/processed/`. A protocol
without complete evidence is `draft` with explicit missing cells/runtime inputs. The command may
publish this draft for review; its execution flag remains false. Existing outputs are never
overwritten. `manifest.json` is the publication endpoint after the complete protocol, a second
input/evidence check and its checksum. Interrupted directories without it are incomplete.

## Capacity evidence and version binding

Every supported resolver/profile/arm needs at least one actual matching native capacity pair. This
is feasibility evidence; it does not replace the subsequent minimum five scientific repetitions.
The reader verifies the completed derived report checksum, complete unchanged raw inventory,
actual analyzer source provenance, original scenario, matched phases, declared DNSSEC mode,
owned target/upstream pins, observed generator conditions, resource roles and passed
delivery/headroom/quiescence/DNSSEC checks. Invalid but completed analysis stays visible and leaves
its cell missing. Corrupt or inconsistent archives fail explicitly. The same native attempt cannot
be counted twice under different derived directories.

All recorded analyzer core files must match current sources and the current core inventory must
be complete. The CLI and protocol builder do not participate in the direct offline analyzer and
are excluded only from this compatibility comparison. Changed measurement/parser code needs a
fresh offline analysis of immutable raw evidence, not automatic new DNS traffic. A resulting
protocol binds the complete current package inventory, including these entry points, along with
study/lab/upstream/resolver/recipe TOMLs, `uv.lock`, `pyproject.toml`, Compose and the C probe source.
Changes stale the protocol. Reloading verifies supporting evidence again; a stale/draft/partial
protocol cannot be used as a frozen execution gate.

Native version/image/platform, process user, one worker, CPU pinning and complete observed native
limits remain explicit. Baseline/load identities cannot differ. Knot retains its separate manager
version and exact suffixed worker version. Unknown compiler/source-build fields remain unknown;
an image digest is not proof that a reference source tag exactly matches its binary. The protocol
also binds actual Engine/kernel/accounting metadata, observed topology and placement. Incompatible
capacity environments cannot be silently combined into one matrix. This is a virtualized host and
does not establish exclusive bare-metal ownership or continuous affinity.

## Operational scope

The ten-second condition uses one pass of the original 10,000-row attack file at 1,000 QPS. It
preserves the original fifty names repeated 200 times and every 50 × 1,500 referral record. Fifty
benign sends per phase use one cycle of names; their A212 content/deadline and failures remain
independently checked. Fresh namespaces and native cache proofs remain, without claiming every
attack request misses cache or all implementations retain identical internal validation/trust state
after their different reset interfaces.

This measures short controlled attack windows, not sustained long-duration DDoS resistance.
Resolver saturation and valid legitimate-client failures remain outcomes. Generator/authority/
observer headroom is a separate eligibility condition: every non-resolver role must stay at or below
70% in each observed complete CPU interval, with at least three intervals, 80% common-window
coverage and no gap over 1.5 seconds. Actual clock/pacing bounds remain five/ten milliseconds with
first-ingress send anchoring, a separate 100-ms startup bound and exact input counts. These are
sampled provisional criteria, not continuous host-capacity guarantees.

Primary target treatment is the owned isolated closed-DNS sink. Original-loopback remains an
explicit historical control; its different listener/localhost behavior cannot be pooled into this
arm. Per-phase sink ICMP sysctls are missing from the older capacity archives. The protocol
therefore requires actual default ICMP settings before observers in each campaign phase and
paired/campaign equality, without changing the kernel defaults or native protections. The campaign
runner/validator must enforce this rule; earlier missing metadata is not retroactively supplied.
The [common sink kernel observation](sink-kernel.md) now supplies per-phase evidence and paired
equality; campaign-wide enforcement remains part of the executor.

Native BIND RRset-record ceilings can dominate a 1,500-NS referral before the swept budget matters.
Preserve them and report an observed budget-insensitive result rather than crediting that budget
for another guard's effect. Equal BIND/Unbound/PowerDNS numeric settings are not equivalent work
limits. Knot's unsigned/signed default behavior remains comparable, while its budget sweep is
unavailable. Bounded NSEC reuse demonstrates capability, not protection against this workload.

Amplification remains a tagged capture-window subset with DNS messages, transport records and IPv4
bytes reported separately. TCP retransmissions are not additional DNS messages; shared attribution
stays unknown. Resolver/sink captures are not summed or labeled established physical-wire counts.
Main resource intervals end before later native quiescence controls, while captures continue.
Consecutive native/kernel idle samples, conservative spans/guard and captured DNS silence establish
bounded sampled quiescence, not all future/background drain. Memory maxima remain sampled cgroup
accounting rather than RSS/true peaks. Exact numeric validity policies are stored in the protocol.

Report paired run-level client success/failure and latency together. Planned descriptive latency
summaries use nearest-rank p50/p95 with at least twenty valid successes for p95; missing success
latency stays missing. Fifty sends per phase and five repetitions do not support a robust p99
claim. Campaign aggregation must preserve run-level variation, denominators and failure categories
rather than pool every packet as independent replication. Per-run client tails remain absent in
the current bounded analyzer until the separate campaign reporting implementation supplies them.

The protocol freezes rules and evidence references; `campaign_complete` remains false. A resumable
executor, actual repeated observations and processed reports are separate work. See
[ADR 0025](../decisions/0025-evidence-bound-short-window-protocol.md),
[profile calibration](profile-calibration.md) and [proposal compliance](../planning/proposal-compliance.md).
