# Bounded wire delivery checks

`experiment analyze` adds per-phase `delivery` evidence and a top-level `bounded_delivery_valid`
flag to [offline reports](amplification.md). Raw archives remain unchanged. Analysis `status=completed`
means parsing/publication completed; inspect delivery status separately. Campaign validity stays false.

The proposal requires controlled simultaneous attack and benign input. Native process overlap and
configured QPS do not prove delivered input pacing. This component checks existing bounded conditions
only: integer 1–10 QPS and 1–10 seconds. It does not calibrate high-rate generator capacity.

## Evidence and denominators

The resolver capture supplies incoming UDP DNS query timestamps for each generator. Adjacent
amplification/client validators verify full questions, native sent counts, immutable query prefixes
and independent benign capture association. Delivery checks archived command/result agreement,
QPS/duration/destination/input/mode and recorded supervisor/child CPU masks. These masks are startup
snapshots, not sustained task-affinity proof.

The nominal send window starts at the supervisor's recorded wall time immediately before child
creation and lasts the configured duration. Startup latency is visible in pacing error. Process
duration includes reply waits and is reported separately. Neither process runtime nor first-to-last
packet span replaces the send-duration denominator. Input counts in the nominal window divided by
its duration give delivered QPS; outside-window inputs stay visible.

Outputs retain first/last timestamps, interarrival minimum/maximum, one-second count bins and maximum
absolute error relative to the evenly paced schedule `start + i/QPS`. A burst can have the requested
average QPS and still fail pacing. Missing/late input produces an invalid bounded delivery assessment
with observed metrics, rather than invented sends or zero latency.

## Clock and overlap conditions

PCAP uses the Docker kernel capture clock, while native records include wall and monotonic clocks.
Ready/start/end wall-minus-monotonic offsets must agree within **5 ms**, as must the two generators'
offsets. Nonfinite clocks, inconsistent offsets, failed processes or a too-short lifetime fail
analysis because a usable send window cannot be established. This is sampled clock consistency,
not proof against every transient adjustment between records.

The provisional rule requires exactly QPS times duration inputs, each within **100 ms** of its nominal
index, with a **5-ms** send-window boundary tolerance. Bins and outside-window counts use exact
boundaries, so tolerated edge effects remain visible. Loaded phases require first-query skew at most
**100 ms** and common nominal windows covering **80%** of duration. These are explicit component
checks, not frozen campaign calibration criteria.

Common nominal-window duration/counts stay separate from observed first-to-last query-span overlap.
Sparse 1-QPS benign traffic spans roughly two seconds in a three-second test; the final interval is
not evidence of missing sends. Fewer than two inputs per loaded stream leaves wire span overlap
unassessable and bounded delivery invalid. Baselines have no attack stream and null overlap.
Regular discrete inputs in common windows establish this narrow interleaving check; they do not
establish continuous wire occupancy, resolver saturation, authority headroom or native drain.

## Validation

363 tests pass on Python 3.11/3.13 with lint/config/package checks. Tests distinguish uniform sends
from equal-average bursts, missing/late inputs, native reply waits, incompatible/nonfinite clocks,
wrong commands/affinity and absent baseline attack traffic. Invalid pacing stays separate from
successful analysis publication.

Seven existing pairs (fourteen phases, forty-two pcaps) pass bounded pacing: benign bins are
`[1, 1, 1]` and loaded attack bins `[2, 2, 2]`. Common nominal windows overlap for 2.984–3.000 seconds;
observed query spans overlap for 1.984–2.001 seconds. These ranges describe archived component checks,
not implementation rankings. Whole-archive/source/output hashes are audited; previous amplification,
client and resource values remain identical. No new DNS traffic is needed.

See [ADR 0017](../decisions/0017-bounded-wire-delivery.md) and
[proposal compliance](../planning/proposal-compliance.md). Native drain, sustained affinity/headroom,
high-rate calibration and Q01/Q02/Q03/Q04/Q05 remain open.
