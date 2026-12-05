# ADR 0019: Combine repeated native and kernel samples with a captured endpoint

Status: accepted for implementation on 2026-12-05 under the owner's continuation authorization.

## Context

Individual zero gauges do not establish that outstanding DNS work ended. Native gauges, kernel
queues and packets expose different boundaries. Control polling in the resolver cgroup also changes
resource cost. An initial live BIND check found empty TCP closure packets during a zero-gauge interval;
those packets are transport bookkeeping rather than DNS message activity.

## Decision

Add a distinct bounded resource-enabled quiescence check using original full inputs. Close the main
resource window before polling, retain capture, and require consecutive native/kernel idle samples
over a conservative span plus a guard and fresh final sample. Keep namespace, CPU, worker, clock,
raw command/queue hashes and error/cleanup evidence. Independently verify the captured endpoint and
reconstruct native/kernel classifications during offline analysis.

Preserve empty TCP ACK/FIN counts separately; DNS data, new connection/reset activity, ICMP and
fragments block the candidate. Retain the earlier failed strict-transport archive. Use Docker-native
clocks for PCAP alignment and coordinator monotonic time for resource/control separation. Do not
relabel the shorter CPU window as total cost through the extended capture endpoint.

This is bounded sampled quiescence, not continuous internal-state or complete future-drain proof.
The [quiescence guide](../experiments/quiescence.md) records policy, observation boundaries and limits.
Full methodology gaps and scientific campaign validity remain explicit.
