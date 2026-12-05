# Validated benign answers and client latency

Bounded exercise now validates benign responses against independent client-namespace packet evidence
and native dnsperf application completions. This advances the proposal's main mitigation-cost
measurement building blocks; a three-second functional check is not a calibrated comparison.

```bash
make plan EXPERIMENT=delegation-exercise > .tmp/client-plan.json
# Choose a supported pair_id from the schedule.
make experiment-exercise PLAN=.tmp/client-plan.json PAIR_ID=<pair-id>
# Separate component check with resource sampling explicitly omitted:
make experiment-client-check PLAN=.tmp/client-plan.json PAIR_ID=<pair-id>
```

Both commands enforce the same pilot-only sink/rate/duration bounds, full original workload/zone
shape, native profile, cache lifecycle, fresh names and physical-core placement. Full `exercise`
requires resource collection. `client-check` records resources as `not-requested`, uses the distinct
`paired-client-check` kind and stores evidence in `data/pilot/raw/<UTC>-client-check-<attempt>/`.
It never invents zero CPU/memory values or declares the research campaign valid.

## Observation boundary and overhead

A third native tcpdump runs inside the existing benign client container, alongside dnsperf on that
container's reserved CPU. Resolver and sink observers retain separate cores. This preserves eight
physical-core roles while recording actual client-boundary traffic. The client capture requests
8,192 KiB of buffer for its low-rate traffic; resolver/sink captures retain 65,536 KiB. Full snapshots,
all-IPv4 filtering, ready/stop handshakes, zero-drop counters, complete-PCAP cardinality and checksums
apply to all three points. Packet observations are correlated rather than summed.

Client cgroup resources include dnsperf, its supervisors and tcpdump. They are not isolated dnsperf
CPU/memory measurements. Capture overhead and generator headroom still need calibration; the current
host's other services and observed memory/swap pressure preclude a calibrated performance claim.
Native resolver resources remain in their separate container/accounting boundary.

## Input and completion validation

The native generator remains dnssim's dnsperf 2.11.2. Host-side DNS parsing uses locked **dnspython
2.9.2** and its [strict wire decoder](https://dnspython.readthedocs.io/en/stable/message-make.html#dns.message.from_wire),
rather than a replacement DNS client. The lockfile and package configuration now join source/config/
Compose hashes in plans; changing the decoder pin makes a plan stale.

The parser checks complete classic PCAP, Ethernet (including up to two VLAN tags), Linux cooked
SLL/SLL2, IPv4 and complete unfragmented UDP. Unsupported client peer traffic, malformed outgoing
queries or inconsistent lengths fail validation. Fragment/TCP support for general amplification is
separate work; the current client deliberately sends small IPv4/UDP A queries.

Observed client queries must follow the original benign file prefix and match native sent counts.
Responses match resolver/client addresses, UDP ports, DNS ID and the full question. DNS names are
compared case-insensitively. Packet timestamps order the observations; active question-name reuse
within the two-second deadline is rejected when native verbose records would be ambiguous.

Every on-time wire response must reconcile with a native completion of the same question/RCODE.
A valid expected answer requires NOERROR, normal QUERY opcode, recursive flags, no truncation and
the exact generated wildcard A212 answer. NOERROR with missing/wrong content is an explicit benign
failure, not success. SERVFAIL/REFUSED/other RCODEs remain separate failures. Malformed/unmatched,
duplicate and late packets remain visible without inflating the denominator or success count.

A successful sample includes native application latency and client-boundary wire latency. The
validator checks their consistency with a 1-ms timestamp/rounding tolerance and the nominal native
two-second deadline. Missing native/wire evidence fails validation instead of returning success or
latency zero. A captured reply alone does not establish application completion.

`evidence/client-validation.json` retains sent/completed/lost counts, valid expected-answer success,
failure categories, sample identities/timestamps and the median for valid application completions.
With no valid answers, latency is null. Tail quantiles remain null because this bounded sample and
the tail-latency protocol are not sufficient/frozen. Native completion throughput includes post-send
waits and is not reported as delivered QPS. Every result has `campaign_valid=false`.

## Start protocol and infrastructure evidence

Workers wait for a single atomically published release file, then apply a 50-ms local lead and record
their own scheduled/actual Docker-host monotonic start. Start skew remains at most 100 ms; native
process overlap must cover at least 80% of send duration. This replaces the readiness-relative future
time, which could already be past when a delayed coordinator finally published it. Native process
checks alone are not packet-level attack/benign rate/overlap attribution.

Native workers start using the already inspected container IDs through direct Docker exec. A failed
or ambiguous detached-start response triggers cancellation and terminal-confirmation checks even
when no ready file exists; enclosing Compose cleanup remains the fallback. Metadata setup has a
separate 15-second request budget; measured stats requests keep their bounded timeout. Failed
initialization does not start new sample work during teardown. Engine cgroup/CPU/memory metadata and
an explicitly labeled API-host load/memory snapshot are retained when resources are requested.

Retained failed attempts include an Unbound detached-start/API timeout
`20261205T140631Z-exercise-b80311eaa3`, a readiness-relative gate published 1.617 seconds after ready
`20261205T141244Z-exercise-7866c12dc3` (actual start 0.633 seconds late), and metadata API timeouts
`20261205T163540Z-exercise-555d13ca46` / `20261205T164241Z-exercise-2b6eab4c75`.
They are infrastructure/validity failures, not resolver protection outcomes. Raw evidence and cleanup
are preserved; retries use new identities. Full resource-enabled validation remains subject to a
healthy engine/host; the client-only component check is labeled distinctly. Metadata is now prepared
before capture activation; the [ordering regression](observations.md) verifies full BIND/Unbound
resource-enabled integration after this correction.

## Validation scope

Unit tests cover expected/wrong content, RCODE/flag/truncation failures, late/duplicate/malformed or
wrong-source/question replies, missing/ambiguous evidence, native counter reconciliation, dependency
staleness and delayed gate publication. Supervisor tests use harmless local processes without DNS.
315 tests pass on Python 3.11/3.13, with lint/config/package-build and updated documentation links
checked. Five final client-only pairs completed ten phase validations, thirty complete zero-drop
pcaps and thirty expected application-confirmed benign answers from thirty sends. Independent
client/resolver datagram multisets match; native counters, packet/input/dependency hashes, gate
bounds and cleanup were audited. Resources are explicitly not requested for these component checks.
Full resource-enabled checks remain separate; their earlier metadata/API failures are not relabeled
as successful campaign runs.

See [ADR 0015](../decisions/0015-valid-client-observations.md), [raw observations](observations.md),
[the protocol draft](../planning/experiment-protocol-draft.md) and the
[proposal compliance map](../planning/proposal-compliance.md). Full amplification, verified native
drain, sustained capacity and Q01/Q02/Q03/Q04/Q05 remain unresolved.

Final component evidence under `data/pilot/raw/`:

| Resolver | Evidence directory |
| --- | --- |
| bind-9.20 | `20261205T165145Z-client-check-b434b05487` |
| unbound | `20261205T165250Z-client-check-bab051404c` |
| knot-6 | `20261205T165525Z-client-check-0184b2070b` |
| powerdns | `20261205T165719Z-client-check-bca38feebd` |
| bind-9.18 | `20261205T165830Z-client-check-30ba80a60b` |
