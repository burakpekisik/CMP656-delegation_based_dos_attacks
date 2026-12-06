# Provisional rate and infrastructure pilot

The `calibrate` command extends the pinned original dnssim streams to an explicit candidate rate
ladder. It keeps ordinary exercise commands limited to their existing 1–10 bounds:

```bash
make plan EXPERIMENT=delegation-rate-pilot > .tmp/rate-plan.json
make experiment-calibrate PLAN=.tmp/rate-plan.json PAIR_ID=<supported-pair-id>
make experiment-analyze EVIDENCE=<completed-rate-pair-directory>
```

The supplied candidate ladder is 25/100/500/1,000 attack QPS, five benign QPS and ten seconds, with
all five default selections. An explicit [owned signed arm](signed-measurements.md) uses
`delegation-signed-rate-pilot` with clean signed original zones and native validation controls.
The planner retains at least five repetitions, but executing individual
pilot cells does not complete those repetitions or freeze campaign parameters. The runner accepts
only pilot/isolated-sink plans, matched baseline/load pairs, 10–30 seconds, benign rates at most ten
and attack rates at most 1,000, with at most 10,000 nominal inputs per stream. Other profiles may be
planned only where the native adapter supports them; equal knob numbers are not equal protections.

## Original inputs and native generator capacity

Both original query files contain 10,000 rows: fifty names recur cyclically two hundred times. The
full sequence and 50 × 1,500 referral records remain intact, with fresh phase namespaces. `dnsperf
-n 1` permits only one input-file pass; no replacement workload or automatic recycling is introduced.
The benign name cycle takes at least five seconds at the permitted rates, longer than the native
two-second reply timeout. Actual packet/native association still rejects ambiguous active reuse.
A bounded cyclic workload does not establish that every request misses cache.

The archived native command retains one client, one thread, UDP, verbose completions and a
two-second timeout. Its outstanding-query limit is `max(64, 4 × QPS)`, allowing two full timeout
windows rather than silently imposing the old 64-outstanding generator ceiling. This changes the
load generator's queue, not any resolver protection. Native binary/help, command, CPU mask,
completion and packet evidence remain required. A larger queue does not itself prove capacity.

## Packet delivery and resource intervals

The independent resolver capture must contain exactly the nominal input count, with valid clocks,
common windows and start synchronization. Pilot policy `first-ingress-anchored-v1` uses the first
observed resolver-ingress query as its explicit send epoch, not the wrapper timestamp before
`Popen`. Startup delay from that wrapper clock is independently limited to 100 milliseconds.
Subsequent schedule error is bounded provisionally at ten milliseconds, stricter than the short
exercise's 100 milliseconds. The requested window starts at that packet and spans the configured
duration; it is not an observed internal dnsperf start clock. Equal average rates or total
counts do not make burst delivery valid. Zero capture drops, complete native shutdown, expected
benign answer validation and the existing post-resource quiescence check remain required.

Resource RPCs now retain wall and monotonic brackets. The daemon's raw statistics timestamp must
lie within the API wall bracket, allowing five milliseconds; API/native wall-minus-monotonic offsets
must agree within that same bound. Only complete adjacent CPU intervals wholly inside the common
nominal send window enter the pilot headroom assessment. The full observation-window resource
summary is retained separately; it includes startup gates, reply waits and the post-load interval.

Every role needs at least three in-window CPU intervals, at least 80% window coverage and no gap
over 1.5 seconds. The provisional infrastructure criterion is at most 70% of one assigned CPU in
every sampled interval for every role other than the resolver. Resolver saturation remains a
measured outcome, not an infrastructure rejection. Sampled memory usage remains cgroup accounting,
not RSS or a true peak. These thresholds are explicit pilot policies, not established physical-host
capacity or continuous instantaneous CPU bounds.

Runtime task-census probes are omitted from this mode; their diagnostic CPU cost is not subtracted
from clean runs. Generator verbose output, supervisors, native authoritative services, tcpdump and
resource observation still have costs. Benign-role CPU includes its client capture. Cores are pinned
according to kernel-reported physical topology, without asserting exclusive bare-metal ownership.

Completed raw execution, completed offline analysis, valid delivery, provisional headroom and
scientific campaign validity are separate states. Invalid pacing/headroom stays visible in derived
results. A failed quiescence/capture/native lifecycle retains a failed raw attempt. Do not continue a
rate ladder beyond an invalid infrastructure condition without diagnosing and recording it. The
pilot never resolves DNSSEC, Knot intervention, dominant RRset limits or target semantics by itself.

See [delivery](delivery.md), [observations](observations.md), [runtime placement](runtime-affinity.md)
and [open questions](../open-questions.md).

## Initial timing-policy diagnostic

The first process-anchored BIND 9.20 100-QPS pilot delivered all 1,000 attack inputs but failed the
initial ten-millisecond combined startup/pacing bound: 10.243256 ms maximum versus 5.253256 ms
first-input delay. The original invalid analysis remains immutable at
`20261206T005818Z-rate-calibration-7836ba869a-analysis-3408019f8a`. The revised explicit ingress
epoch separates wrapper/process startup from wire schedule jitter rather than silently raising
the jitter threshold. New derived results record the policy and original wrapper clock; they do
not overwrite or retroactively freeze the initial diagnostic as campaign evidence.

## Local component validation on 2026-12-06

474 tests pass on Python 3.11/3.13 with lint/config/package checks. Fourteen completed pilot pairs
provide twenty-eight phases, eighty-four zero-drop pcaps, 1,400 expected benign answers and 40,250
attack inputs. A fresh-process audit confirms 3,162 raw files unchanged and checks parser source
files before import and after analysis. All five defaults pass 25 QPS; Knot/PowerDNS additionally
pass 100/500/1,000 QPS, BIND 9.20 passes 100 QPS and Unbound passes 100/500 QPS under the recorded ingress policy.
This is component/rate coverage, not five campaign repetitions for any configuration.

Three overlapping local orchestrator attempts were rejected before traffic; failed raw attempts
remain. The local runner now serializes through a file lock. The initial Unbound 500-QPS in-process
derived output is excluded because parser files changed after import; accepted fresh-process
outputs preserve actual parser provenance separately from historical experiment source hashes.
The [loaded-source guard](amplification.md#loaded-parser-source-identity) now rejects this import/edit
boundary and requires a fresh interpreter. See the compliance log.
