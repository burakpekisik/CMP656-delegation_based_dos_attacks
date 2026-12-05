# Bounded native, socket and capture quiescence

The distinct resource-enabled component check extends the short isolated-sink exercise:

```bash
make plan EXPERIMENT=delegation-exercise > .tmp/quiescence-plan.json
make experiment-quiescence-check PLAN=.tmp/quiescence-plan.json PAIR_ID=<supported-pair-id>
make experiment-analyze EVIDENCE=<completed-quiescence-pair-directory>
```

The same original full referral/query inputs, native protections, physical-core roles, native cache
proof and low rate/duration bounds apply. The raw pair kind is `paired-quiescence-check`; this is
neither a calibrated campaign nor a new attack workload. Ordinary `exercise`, `client-check` and
preflight retain their existing behavior. Old archives report quiescence as `not-recorded`.

## Separate observation windows

After generators finish and the existing two-second post-generator interval ends, all main resource
samples stop. Capture continues. The coordinator records the resource cutoff in its monotonic/wall
clocks, then polls native gauges and namespace socket queues. No new DNS control queries are sent.
The final independent PCAP check runs after captures stop. Every collector is stopped on failure;
resources are never stopped twice or restarted for a failed poll.

The resource interval still includes gate lead, generator reply waits and the fixed post interval.
It excludes native polling and later drain/transport cost. CPU/memory values cannot be relabeled as
total cost through the final capture endpoint, or divided by the extended capture duration. Poll
helpers consume resolver CPU; their omission from the main resource window is explicit, not zero
resource usage. The socket reader runs on the existing resolver observer's reserved CPU, which is
also outside the closed main resource window. This leaves eight physical-core roles unchanged.

## Native and kernel samples

Each round retains [native activity](native-activity.md) plus all four Linux `/proc/net/{udp,udp6,tcp,tcp6}`
tables from the observer sharing the inspected resolver network namespace. Resolver/observer IDs,
namespace identity and the observer CPU mask remain bound to the evidence. Required DNS UDP/TCP
listeners prevent a missing/stopped service or empty table from becoming an idle result. Native
worker identity must remain stable, including Knot's PID/Unix-socket peer association.

All namespace UDP queue fields are inspected, including unconnected ephemeral upstream sockets.
TCP coverage includes endpoints with port 53. Nonzero queues, retransmit/zero-window probe timers
and unfinished connection states block a candidate. Idle established pools and TIME_WAIT records
remain visible. The queue/state fields retain their raw native units; they are not DNS message
counts, application bytes or physical packets. See the
[kernel TCP table description](https://docs.kernel.org/networking/proc_net_tcp.html) and
[proc_pid_net reference](https://man7.org/linux/man-pages/man5/proc_pid_net.5.html).

The provisional component policy has a 15-second budget, at least three consecutive idle rounds,
a conservative span of at least two seconds (`last RPC start - first RPC end`), a requested 250-ms
poll gap and a 500-ms guard followed by another complete native/kernel sample. Busy samples reset
the candidate. Deadline/errors fail the phase with partial evidence retained; no forced flush,
counter omission or protection change is used to manufacture an idle result.

## Captured endpoint and transport bookkeeping

The quiet interval starts at the first candidate's native socket timestamp and ends with its final
guard sample. Those clocks are from the Docker kernel. Queue and capture wall-minus-monotonic
offsets must agree within 5 ms; coordinator wall time is not assumed to be the Docker clock. All
three complete zero-drop captures must cover that interval through shutdown. Native sample/command
hashes, strict counter reparsing, kernel table reparsing, ordered rounds and the guard are verified
again during offline analysis. Raw resource request end times must precede the resource cutoff and
the first polling RPC in the coordinator's own monotonic clock.

UDP DNS traffic, TCP DNS data/new SYN/reset activity, ICMP and IPv4 fragments block the candidate.
An empty TCP ACK or FIN/ACK is retained separately as connection bookkeeping; it carries no DNS
message. Other TCP flags and all data remain conservative blocking evidence. Packet counters are
kept independently per capture point, never added across points. A late DNS response still fails
even if all sampled native/queue summaries say idle.

The initial BIND pair `20261205T184506Z-quiescence-check-552e25eb95` remains failed and cleaned under
the first stricter transport rule. Its loaded candidate contained three empty FIN/ACK/ACK records
about 1.968 seconds after the first sample, despite zero native gauges and queues. This established
the need to distinguish connection closure from DNS work. The refined rule records those packets
explicitly; it does not reinterpret the failed archive or claim complete transport silence.

## Meaning and limits

A passed result establishes this bounded sampled state and captured absence of DNS data/setup/error
activity. It does not prove continuous internal idleness, complete future/background timer coverage,
physical-wire equivalence, or that work can never resume. `outstanding_work_drain` stays `not-verified`
and `campaign_valid` stays false. Idle TCP connections and their later ACK/closure cost can outlive
the interval. The [windowed amplification](amplification.md) definitions and untagged/shared-work
limits still apply. Full campaign readiness also needs sustained placement/headroom, calibrated
high rates, repeated native profile comparisons, DNSSEC decisions and Q01/Q02/Q03/Q04/Q05.

See [ADR 0019](../decisions/0019-bounded-captured-quiescence.md),
[raw observations](observations.md) and [proposal compliance](../planning/proposal-compliance.md).

## Validation

420 tests pass on Python 3.11/3.13 with lint/config/build checks. Unit cases cover busy/reset/deadline
and guard resampling, missing/queued UDP/TCP/IPv6 evidence, native reply and kernel summary tampering,
clock/endpoint coverage, TCP data versus closure bookkeeping, and independent collector cleanup.

Five new resource-enabled default pairs complete ten phases, 68 polling rounds, 146 native polling
commands, thirty zero-drop captures and thirty valid expected benign answers. All eight roles have
main resource evidence, with every request ending before the polling cutoff. Full original 75,000-NS
served zones, source/config/dependency pins, native/kernel reconstruction, clock/namespace/CPU/PID
association and raw inventories are audited; all scoped containers/networks are removed. Offline
analysis passes bounded pacing and quiescence in both phases; Python 3.11/3.13 reports agree.

The PowerDNS baseline includes a native `concurrent-queries=1` sample, which resets its candidate;
the final interval starts after it. This does not identify the cause of that native task. Final
checks take approximately 3.5–7.4 seconds of post-resource observation, not calibrated drain times.
The BIND 9.20 loaded capture retains three empty TCP closure/ACK records separately; blocking DNS
work counts are zero at all three observation points. None of these component checks establishes
implementation rankings, complete future drain or a five-repeat campaign.

| Selection | Completed raw pair under `data/pilot/raw/` |
| --- | --- |
| BIND 9.18 | `20261205T184829Z-quiescence-check-529d3a6743` |
| Knot 6 | `20261205T184919Z-quiescence-check-16de5b3c61` |
| Unbound | `20261205T185021Z-quiescence-check-89d5563418` |
| PowerDNS | `20261205T185115Z-quiescence-check-e91f041de2` |
| BIND 9.20 | `20261205T185210Z-quiescence-check-44b272b7f5` |

## RPC interval integrity follow-up

Each native control RPC must fit inside its own recorded polling round in coordinator monotonic
time, without overlapping another RPC. This prevents a valid native reply from another interval
from being reused as evidence for the claimed conservative idle span. 423 tests pass on Python
3.11/3.13; five existing archives reanalyze to identical results with unchanged raw bytes. No new
DNS traffic is needed for this integrity correction.
