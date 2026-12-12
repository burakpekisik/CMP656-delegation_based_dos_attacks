# CMP656 project context

## Read first

- Proposal: `.tmp/N26120408_AliBurakPekisik.pdf`; extracted text: `.tmp/proposal-extracted.txt`.
- Scope and evidence: [project brief](docs/planning/project-brief.md).
- Proposed architecture: [repository layout](docs/planning/repository-layout.md).
- Measurement decisions: [protocol draft](docs/planning/experiment-protocol-draft.md).
- Local progress: `.tmp/PLAN.md`, `.tmp/TASKS.md`, `.tmp/SESSION.md` (ignored; may be absent in a fresh clone).
- Workflow: [CONTRIBUTING.md](CONTRIBUTING.md).

## Objective and current phase

Current result (2026-12-06): the bounded study is complete at 130 distinct valid pairs, five per
supported native/profile/DNSSEC cell. Read [final results](docs/results/study-2026-12-06.md) and
the [portable report](docs/results/published/report.md). All three native registrations remain
individually incomplete; the explicitly amended combined study has complete supported coverage.
Rejected attempts, unavailable Knot profiles and interpretation limits remain visible. No further
native worker needs resuming for this completed study. The paragraphs below retain historical
implementation milestones; their earlier pending/draft statements are not the current result.

Extension arms (2026-12-07, separate from the 130-pair study): lab-built Knot source variants (30 pairs),
historical BIND 9.16 controls (20 pairs; 9.16.2 not measurable), original-loopback topology (65 pairs), a
60 s six-pass sensitivity arm (65 pairs) and the Hickory DNS arm (unsigned, 15 pairs; source-built relaxed and owned-signed declared not
measurable, ADR 0039/0041). Results docs now also report p95 tail latency of successful answers (ADR 0040), and every decision is
listed with its reason in [methodology rationale](docs/planning/methodology-rationale.md). Read [extension results](docs/results/extension-arms-2026-12-07.md),
ADR 0033 to 0038 and their limits (self-directed loopback targets; Knot loopback emission unexplained).
CacheFlush extension (2026-12-07/08, ADR 0044): 90-NS delegation flood against a warmed 100-name legitimate set at the native default and a
calibrated reduced cache size, four measurable resolvers (BIND 9.18/9.20, Unbound, Knot 6; PowerDNS and Hickory declared not measurable), 40 of 40
valid pairs as an annotated combination of the original registration (38) and a post-crash continuation (2) with a 38-pair sensitivity line.
The owner accepted the annotated continuation (Amendment 14). The 12 failed PowerDNS/Hickory pilot attempts are summarized offline as
separate rows labelled "uncredited: failed quiescence, not valid repetitions" (ADR 0041, Amendment 15; no new runs, never pooled, selection bias
stated). Read [CacheFlush results](docs/results/cacheflush-extension-2026-12-07.md) and [operations](docs/experiments/cacheflush.md).
Current main: 847 tests pass on Python 3.11/3.13; `make lint` also covers `scripts/`.

Separate query-budget diagnostics (2026-12-12, ADR 0045): 13 settings and 195 native UDP probes.
Low PowerDNS max_qperq and Unbound max-global-quota can reject valid cross-zone CNAME chains;
Unbound max-sent-count does not bind these paths. The quota-16 follow-up is explicitly adaptive.
Read [diagnostic results](docs/results/query-budget-diagnostics-2026-12-12.md). No concurrent
attack/CPU-cost or new main-study repetition is claimed; all setup failures remain separate.

Joint native budget cost (2026-12-12, ADR 0046): 30 valid paired attack/legitimate runs (six settings,
five each), one pacing-rejected study attempt retained. PowerDNS max_qperq 5 reduces median tagged
upstream queries/input by 70.04% against default 50, with success 34% versus 100%; Unbound global
quota 16 has success 68% versus 100% without a lower median query factor. The same losses occur at
idle: direct restriction cost, not extra attack loss. The new legitimate CNAME mix 0/4/8 (17/17/16)
and Unbound global knob are separate from previous studies. Source frozen at `1cd2433`; 859 tests
pass on Python 3.11/3.13.
Read [joint cost results](docs/results/native-budget-cost-2026-12-12.md). No isolated patch-cost,
representative-deployment or general safe-budget claim is made.

Implement Ali Burak Pekışık's CMP656 proposal, **Delegation-Based Amplification Attacks on DNS
Recursive Resolvers: A 2026 Cross-Version and Cross-Implementation Measurement Study**.
The main contribution is the cost of resolver mitigations to legitimate clients, measured alongside
amplification and resolver resource usage. Extend dnssim rather than replace the original testbed.

Current phase: initial implementation, authorized by the owner's "devam et" after the preparation
summary. [ADR 0002](docs/decisions/0002-python-foundation.md) accepts the initial package/tooling
organization. Read [getting started](docs/getting-started.md) for commands that exist now.
The measurement protocol and full campaign parameters remain drafts. The benign-only dnssim/BIND
slice is implemented and validated; read [lab smoke](docs/lab-smoke.md) and
[ADR 0003](docs/decisions/0003-dnssim-smoke-topology.md). Native BIND 9.18.50/9.20.31 support,
readiness, cache reset and three profiles are validated; read [BIND support](docs/resolvers/bind.md)
and [ADR 0004](docs/decisions/0004-native-bind-adapters.md). Unbound 1.26.2, its native profiles and
cache proof are now validated too; read [Unbound support](docs/resolvers/unbound.md) and
[ADR 0005](docs/decisions/0005-unbound-and-native-adapter-contract.md). Knot's default profile is
validated too: [Knot support](docs/resolvers/knot.md), [ADR 0006](docs/decisions/0006-knot-manager-and-capabilities.md).
Its tight/relaxed query-budget profiles remain unsupported; [open questions](docs/open-questions.md)
track that proposal gap and the required DNSSEC baseline decision. PowerDNS Recursor 5.4.9 and its
three native profiles are validated: [PowerDNS support](docs/resolvers/powerdns.md),
[ADR 0007](docs/decisions/0007-powerdns-native-evidence.md). The bounded common run engine and
clean signed measurement arm are implemented below; next calibrate arms/profiles and freeze the
remaining protocol conditions before the repeated measurement campaign.
The [experiment planner](docs/experiments/planning.md) now builds seeded, paired baseline/load
schedules with at least five repetitions, disjoint run namespace tokens and explicit missing
capabilities. It does not execute workloads. Check [proposal compliance](docs/planning/proposal-compliance.md)
after each meaningful step; the original PDF remains the source of truth.
The [dnssim materializer](docs/experiments/workloads.md) now prepares one phase's original query and
zone files with matching namespaces, hashes and no-overwrite protection. It sends no DNS traffic.
Original root wildcard loopback targets introduce an additional unresolved comparability/capture
question (Q04). The [loopback audit](docs/experiments/loopback-audit.md) now verifies distinct
socket/transport outcomes for all six pinned default selections, plus Unbound's outgoing localhost
restriction. [Explicit target treatments](docs/experiments/delegation-targets.md) now retain original-loopback
as the plan default and add an opt-in isolated closed-DNS sink. A bounded single-referral check verifies
the actual iterative path. This does not freeze Q04's full-load treatment or resolve Q01/Q02/Q03;
the campaign is not ready.
The [paired preflight](docs/experiments/preflight.md) now joins full hashed zones/query bundles,
fresh attempt identities, distinct kernel-reported physical cores and live native task affinity,
plus per-phase native cache warm/reset/miss/refill/final-reset proof. Generators/observers stay idle;
outstanding-work drain and load-time affinity/headroom remain unverified. ADR0012 records this slice.
The [bounded stream exercise](docs/experiments/streams.md) now adds short native dnsperf execution
after paired preparation: a benign baseline and synchronized attack/benign processes in separate
containers. It uses provisional low rates, full referral zones and the original query files.
The [raw collectors](docs/experiments/observations.md) now add independent resolver/sink pcaps and
per-role Engine CPU/memory samples with strict integrity checks. [Client validation](docs/experiments/client-metrics.md)
now joins independent client packets with native completions for expected answers and client latency.
Client-only checks explicitly omit resources. The [offline analyzer](docs/experiments/amplification.md)
now verifies immutable archives and derives namespace-scoped UDP/TCP query counts, separate outgoing
capture packet/IPv4-byte factors and paired descriptive client results. TCP retransmissions are not
extra DNS messages; shared flows remain unattributed. These are observation-window tagged subsets,
not complete amplification or established physical-wire packet counts. Native drain, sustained
validity and the calibrated campaign remain pending; ADR0016 records this boundary.
The [wire delivery check](docs/experiments/delivery.md) also verifies bounded input counts/pacing,
native wall/monotonic clock consistency and common send windows from immutable archives. Analysis
completion, bounded-delivery validity and campaign validity are separate. Native reply waits,
packet spans and nominal send duration remain distinct; high-rate calibration is still pending.
The [native activity snapshots](docs/experiments/native-activity.md) now add strict per-family pending
work gauges outside measurement windows, before streams and after collector shutdown. Native names
and BIND format differences remain explicit; sampled zeros still do not prove full drain. Knot uses
its actual single numeric worker socket/PID with native binary framing and peer credential checks.
The [bounded quiescence check](docs/experiments/quiescence.md) now closes main resources before repeated
native/kernel queue polling while retaining all three captures. It requires consecutive idle samples,
a conservative span/guard and independent DNS data/setup/error silence. Empty TCP ACK/FIN records
remain explicit transport bookkeeping. This is sampled bounded quiescence; full future/background
drain and campaign validity remain unverified. Old archives keep missing quiescence missing.
The [runtime placement audit](docs/experiments/runtime-affinity.md) now adds a distinct instrumented
six-second diagnostic with a read-only static task observer built using the pinned original dnssim
GCC toolchain. It samples all eight roles and actual dnsperf PIDs in the common send window.
Observer CPU stays included in role totals with explicit self-time evidence; this is not clean cost
or capacity calibration, continuous affinity or exclusive hardware proof. Older archives keep missing
runtime evidence missing. See ADR0020 for the cross-image/static observer decision.

The [rate pilot](docs/experiments/calibration.md) now provides an explicit candidate attack-rate
ladder without task-census probes. It retains original one-pass inputs, low-rate benign completion
matching, native generator queue evidence and clock-aligned in-send infrastructure CPU intervals.
Its provisional headroom and pacing assessments are separate from execution/analysis completion
and campaign validity. ADR0021 records this boundary; calibration results and methodology gaps
must be checked before freezing parameters.

The [owned-root DNSSEC diagnostic](docs/experiments/dnssec.md) signs original records using the
pinned native NSD interpretation and original BIND tools, then checks AD/content, bogus/CD and
distinct-negative NSEC behavior with independent packets. It runs no workload or resource-cost
measurement; its deliberately corrupted additional RRset is confined to the diagnostic. Signed
per-arm/profile calibration and campaign interpretation remain separate work. ADR0022 records this choice.
The [clean signed measurement pilot](docs/experiments/signed-measurements.md) now binds explicit
hashed DNSSEC policy, original record/TTL preservation, native mode/owned-anchor evidence and an
authenticated observing probe before the final cache reset. Offline analysis verifies the clean
derivation, actual version outputs, KSK-derived DS and native clock/identity ordering. Five default
signed 25-QPS pairs pass delivery/headroom/quiescence; 574 tests pass on Python 3.11/3.13 and
1,764 raw files remain unchanged. These are individual pilot cells, not five scientific repetitions.
PowerDNS returns nested YAML; Knot may promote DS to a validated root DNSKEY, which must rederive
the owned SHA-256 DS. Retain the two initial failed format checks. ADR0024 records this integration.
The [study protocol builder](docs/experiments/protocol.md) now binds candidate short-window recipes
to actual per-cell capacity archives, compatible analyzer provenance, runtime/config inputs and
native/Docker/kernel/topology identities. Missing/invalid/stale evidence leaves a draft; a complete
conditional protocol is separate from campaign completion. ADR0025 accepts explicit short-window
and dominant-guard interpretation limits. 599 tests pass on Python 3.11/3.13. The isolated profile
calibration worktree keeps fixed producer code while main development proceeds. Next implement
the serialized resumable campaign executor, actual per-phase sink ICMP defaults/equality checks
and aggregate reports, then collect the minimum five valid paired observations per supported cell.
The [sink kernel observations](docs/experiments/sink-kernel.md) now archive actual ICMP defaults,
native image/runtime/kernel/namespace/CPU identities and RPC clocks before the final reset and
all observers. Offline analysis verifies role/capture/image/Engine/cutoff evidence and paired
parameter/kernel equality. Client-only Engine corroboration remains not requested; older archives
keep missing data missing.632 tests pass on Python3.11/3.13; a fresh pair passes, two older signed/
unsigned reports remain byte-identical and837rawfiles are unchanged. One clock-invalid attempt
is retained failed under the unchanged5ms bound. ADR0026 records this observation boundary.
The [campaign registration/checkpoints](docs/experiments/campaign-checkpoints.md) now create hashed
plans and a combined seeded arm order, allocate fresh attempt/raw identities, retain immutable
hash-chained event files and enforce common-worktree lab locks, cleanup/retry guards and the
three-attempt budget. Only matching current-protocol study analyses can count valid; pilot data
cannot.649tests pass on Python3.11/3.13 using synthetic control fixtures, not native study data.
ADR0027 records this foundation. Native dispatch/recovery, campaign-wide kernel equality and
actual repetitions/aggregate reporting remain work; no campaign-run command exists yet.

Required families: BIND 9.18 and 9.20, Knot Resolver 6, Unbound, PowerDNS Recursor.
Keep the original BIND 9.16 variants as historical reproduction controls. Exact patch releases,
image availability, digests and supported settings must be verified before freezing the matrix.
Hickory and CacheFlush are optional extensions, after the main study works.

## Working conventions

Final verification: 724 tests pass on Python 3.11/3.13; lint/config/package checks pass. The accepted
study contains 13,000/13,000 validated expected benign answers and 1,300,000 observed attack inputs,
with 20 invalid and 10 failed attempts retained separately. Raw manifests cover 38,900 files and 780
pcaps. All 53 pre-restart valid pairs were preserved; 77 subsequent pairs completed after native
environment revalidation. Measurement package/config/lock stayed frozen throughout collection.
Portable figures and actual results are versioned in `docs/results/`; large raw/local generated
archives remain ignored. The owner prefers quiet background work and notifications only for
actual problems/completion or direct status questions.

The first main registration has44 valid pairs and stopped at its native three-attempt cap after
infrastructure failures. [ADR0032](docs/decisions/0032-finite-study-continuation-batches.md) declares
a finite standalone continuation: preserve those44, run only86 missing pairs, at most three native
batches overall, unchanged frozen measurement source/protocol/thresholds. Individual registrations
remain incomplete; only the explicitly annotated combined study may claim complete130-pair
coverage. Read [continuation](docs/experiments/continuation.md). The owner requests quiet background
execution, no periodic model messages, and permits native computation regardless of model quota.

All26 native/DNSSEC capacity cells now have fresh current-parser positive evidence and a frozen
protocol. Actual setup interruption, scoped recovery, a fresh whole study diagnostic pair and
JSON/CSV/PDF/SVG/PNG publication are validated; read
[native study validation](docs/experiments/native-study-validation.md). Diagnostic credit remains
separate from the main130-pair campaign. Package/config/lock inputs must remain frozen through
native collection; changes require explicit fresh evidence and registration rather than mixed runs.

Offline [campaign aggregation](docs/experiments/aggregation.md) now publishes verified paired-run
JSON/CSV and explicit missing/unsupported repetitions. Retrospective reads use archived protocol
contracts; prospective dispatch remains current-source bound. Run-level equal-weight summaries
retain failure denominators and missing conditional latency. Read
[ADR0030](docs/decisions/0030-paired-run-aggregation-and-explicit-missingness.md). Actual repeated
supported-cell coverage is complete in the annotated combined study. The [scientific renderer](docs/experiments/reporting.md)
now exports verified aggregate observations as PDF/SVG/PNG and a readable report; read
[ADR0031](docs/decisions/0031-standard-scientific-exports-and-report-provenance.md). Plot dependencies
are optional and locked; changing the lock stales plans. Synthetic previews are not study results.

Registered study dispatch now shares the native paired measurement pipeline while keeping pilot
and study evidence separate. Read [campaign checkpoints](docs/experiments/campaign-checkpoints.md)
and [ADR0028](docs/decisions/0028-native-study-dispatch-and-archived-validity.md). Kernel settings
are bound from actual prepared native evidence before the first observer window. Archived study
classification uses its copied protocol; prospective dispatch still requires current-source inputs.
Explicit scoped recovery now preserves partial raw files and appends cleanup proof under both
locks; read [ADR0029](docs/decisions/0029-scoped-interrupted-attempt-recovery.md). Native
setup-interruption validation and the combined study are complete; universal recovery from every
possible failure point is not claimed.

- Speak Turkish with the owner; write code, comments, filenames and repository documents in English.
- Use `/home/ali_burak/Projects/CMP672` as a read-only style reference: src package, uv, TOML,
  Makefile entry points, pytest/ruff, protocol and decision records. Do not inherit its study definitions
  or its requirement to stop after every task.
- Use a new branch for every independent development. Follow the owner's exact branch conventions
  in CONTRIBUTING.md; do not default to `codex/` or reuse a completed feature branch.
- The owner authorizes continuing successive independent development steps after concise progress
  reports; do not stop after each step to request routine continuation. Keep proposal checks and
  separate feature branches/commits. Campaign readiness still requires actual methodology validation.
- Commits may be made autonomously: one English Conventional Commit sentence, without AI attribution
  or co-author trailers. `.claude/settings.json` disables Claude commit/PR attribution for this repo.
- Preserve pre-existing changes. Owner decision 2026-12-07 on the three files deleted in the working tree
  at the start: root `CLAUDE.md` stays deleted on purpose (stale foundation-day content that would conflict with
  `.claude/CLAUDE.md`); `README.md` was rewritten to describe the current project; `docs/decisions/0001-project-layout.md`
  was restored unchanged and marked superseded by ADR 0002. Other unrelated working-tree changes are still left alone.
- Record accepted architectural decisions in `docs/decisions/` when the discussion resolves them.
  Keep proposals clearly marked until then. Add executable commands only when they exist.

## Research and execution rules

- After each meaningful development step, compare the result with the original proposal PDF, not
  only this summary. Record the relevant section, validation evidence and remaining gaps in the
  proposal compliance document and local session/check log. A passing test is not proof that the
  whole proposal is fulfilled. Preserve this owner instruction in future continuations.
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
- For BIND, default leaves the swept knob unset. Observe binary defaults with `named -C` and explicit
  canonical config with `named-checkconf -p -x`; do not describe these as a full running-state dump.
  Initial 25/200 query-limit profiles still need pilot calibration. Preserve all other observed limits.
- Unbound uses native max-sent-count (observed default 32, provisional 16/128 profiles), not a BIND
  equivalent. Require complete cache dumps and positive TTLs for cache evidence. Its pinned image is
  community-maintained klutchell/unbound; preserve image labels and actual binary/build output.
- Knot uses its v6 manager, native schema and counter-based cache probes without disabling no-RD refusal.
  Preserve manager 6.5.1 and worker 6.5.1.dev1+80609f separately. Only default is verified; do not invent
  tight/relaxed query limits or substitute UDP response rate limiting. Never infer DNSSEC protection
  results from the current unsigned functional lab; resolve Q01/Q02 before the campaign.
- PowerDNS uses native outgoing.max_qperq (observed default 50; provisional 25/200 profiles), with
  active/default values from rec_control. Preserve its non-root pdns user and separate UDP/TCP/task
  readiness replies. Cache dumps have original and remaining TTL columns: require positive remaining
  TTL, complete shard coverage/footer, then no live sentinel and zero packet-cache entries after reset.
  Private upstream ACL removal, IPv4, DNSSEC-off and disabled security polling are explicit lab choices.
- Workloads adapt pinned reproduction files; never run the original file-overwriting generators
  in the checkout or replace them with an unrelated workload. Preserve query sequence/multiplicity
  and 50 x 1500 referral structure. Namespace query owners AND external NS target TLDs. Benign workload
  wildcard A212 differs from the fixed smoke sentinel A207. Both phase zones retain referral records;
  only loaded phases receive attack query rows. Scope the wildcard to the benign namespace.
- Loopback audits use network-none resolver containers, namespace-sharing diagnostics/capture and
  four unique no-RD probes. A client timeout is not proof of no DNS reply: Unbound/Knot can reply
  from the wrong source. Require matching socket/client/wire evidence. Capture on any with immediate
  mode, validate UDP uniqueness, TCP attempts and shutdown/drop counters. This is not a general
  amplification parser or proof of actual iterative queries; Unbound's localhost egress guard stays on.
- Target policy is explicit and bound to hashed experiment config. Keep original-loopback default;
  isolated-sink uses only subnet offset6, remapping just the root wildcard. Preserve native guards.
  verify-delegation serves exactly one original NS referral, not the full workload. Correlate resolver/
  sink pcaps without summing them, retain retries/timeouts and record ICMP sysctls. This bounded path
  check does not establish high-rate capacity or completed drain. ADR0011 records the refinement.
- Paired preflight is not a measured run. Keep fresh retry namespaces without reordering conditions;
  verify singleton cpusets and every native task on distinct physical cores. Do not treat SMT siblings
  as separate cores, VM topology as exclusive hardware, or a final cache-reset acknowledgement as
  completed outstanding-work drain. All observing DNS queries precede the final native reset.
- Prepare Engine/host metadata before activating observers; start resource sampling after capture
  readiness. Metadata preparation is once per phase and does not start a sampler thread.
- Raw observers keep all IPv4 (including fragments), zero-drop shutdown proof and complete PCAP
  cardinality. A structurally valid empty sink is allowed; never weaken native protections to force
  target traffic. CPU deltas cover their recorded observation interval; sampled cgroup memory maxima
  are not true peaks/RSS. Q05 records the observed native BIND RRset-record ceiling.
- Client validation requires actual A212 content, tuple/ID/question association and native completion;
  NOERROR alone is insufficient. Preserve legitimate failure categories and reject ambiguous/missing
  evidence. Client capture shares the benign container CPU; its overhead is not isolated DNSperf cost.
  Atomic release/local leads avoid stale readiness-relative start times. Resource omission in the
  distinct client-check mode is not zero CPU/memory or campaign validity. Lockfile changes stale plans.
- Test meaningful behavior: parsing, configuration validation, metric denominators, lifecycle cleanup
  and small lab smoke checks. No full load experiments in ordinary unit-test CI.
- Offline analysis must retain raw byte inventory and old experiment provenance separately from
  actual parser source/runtime hashes. Package-import source inventories are checked before plan
  validation and analysis publication; use a fresh interpreter after source edits, never identify
  already-loaded code solely by later on-disk hashes. Publish new processed outputs only, with completion manifest
  last. Observed input counts define denominators; TCP messages, transport records and IP bytes are
  distinct. Preserve unknown/shared attribution, partial coverage, offload and unverified drain limits.
- Bounded delivery uses actual input timestamps and explicit provisional pacing/clock bounds.
  Average QPS and process overlap alone are insufficient. Keep invalid pacing visible; a passed
  low-rate check is not high-rate capacity, sustained affinity, drain or campaign proof.
- Native activity snapshots preserve exact counter semantics, raw commands/hashes and RPC brackets.
  Control helpers consume resolver-container CPU, so current snapshots stay outside measured windows.
  Never turn sampled zero gauges into complete drain proof or omit missing native worker evidence.
- Quiescence controls run after the main resource cutoff, with captures still active. Reparse raw
  native/kernel samples and clock/namespace/CPU identities, verify conservative sample/guard spans
  and capture endpoints. Retain TCP closure bookkeeping separately; never label the shorter CPU
  interval as total resource cost through the longer capture window or declare full future drain.
- DNSSEC diagnostics preserve the pinned NSD parser's original RR/TTL interpretation (`nsd-checkzone
  -p`), not a different parser's omitted-TTL default. Keep original/canonical/pristine/served hashes
  separate and private signing keys outside native config mounts. Require expected AD/RRSIG/content,
  native rejection of corrupted data and an explicit CD accessibility control. Diagnostic corrupted
  records must never enter measured workloads. Distinct-name NSEC observations are not attack
  protection results; signed measurement modes need explicit policy/provenance and new calibration.
- Rate pilots keep original one-pass query rows, benign <=10 QPS and the native two-second timeout.
  Preserve explicit generator outstanding limits, wall/monotonic RPC brackets and actual packet pacing.
  CPU headroom uses complete clock-aligned intervals inside common send windows; retain failed
  infrastructure criteria and resolver saturation separately. Do not silently promote pilot rates
  to final campaign settings or mix instrumented task-census cost into clean mitigation cost.
- Runtime task probes are read-only, image/source/compiler/binary pinned and mounted read-only.
  Require complete native task/PID/CPU/clock coverage in the real send window. Preserve vanished
  tasks and helper overhead; never silently subtract self CPU or promote instrumented diagnostics
  into clean mitigation-cost/headroom measurements or continuous-placement proof.

## Graphify workflow

- Use Graphify to inspect current dependencies before nontrivial changes; confirm findings in source.
- Refresh after each coherent change and before completing the work:
  `graphify update . --no-cluster`, then `graphify cluster-only . --no-label`.
- Outputs live in ignored `graphify-out/`: `graph.json`, `GRAPH_REPORT.md`, `graph.html`.
  Generated data, external code and local planning files are excluded via `.graphifyignore`.
- Local Git hooks are installed with `graphify hook install`; verify with `graphify hook status`.
  A fresh checkout needs hook installation again. Explicitly refresh after uncommitted edits too.
- The graph represents real source/document structure and links, not unimplemented modules.
  AST/document-structure extraction does not establish semantic correctness.

Knot intervention scope is explicitly default-only under [ADR 0023](docs/decisions/0023-default-only-knot-intervention.md). Unsupported profiles stay visible; the literal three-profile
coverage gap is disclosed. All other native selections retain their own budget sweeps.
