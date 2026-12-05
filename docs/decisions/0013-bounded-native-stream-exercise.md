# ADR 0013: Add bounded native concurrent streams before measured execution

Status: accepted for implementation on 2026-12-05 under the owner's continuation authorization.

## Context

Proposal section 3 requires parallel controlled attack and low-rate benign dnsperf streams relative
to an idle baseline. Full-zone preflight exists, but no native stream has run and no rate is calibrated.
A generator completion is insufficient proof of a correct benign answer or a valid measurement.

## Decision

Reuse paired preparation/cleanup with an explicit activity hook; retain preflight's no-load behavior.
Add a separate pilot-only isolated-sink exercise with low hard-bounded rates/duration and fresh
attempt identities. Archive exact parent bytes in addition to the attempt plan. Validate phase
workload parameters against hashed configuration before running anything.

Use the pinned image's native dnsperf 2.11.2, separate generator containers and read-only original
query files. Supervisors publish readiness, honor a common Docker-host monotonic start gate, record
actual process intervals/affinity, and terminate/reap children on cancellation/deadline. Record logs
and reject bad start/overlap/exit status without interpreting RCODE completion as valid-answer success.

## Consequences

The [exercise command](../experiments/streams.md) establishes bounded execution plumbing while
preserving the original dnssim workload and native resolver limits. The three-second 2/1-QPS
conditions are provisional functionality settings. The full campaign remains non-executable pending
packet/resource collectors, correct-answer/timing attribution, drain/headroom validity and protocol
calibration/DNSSEC/intervention decisions. Completing this slice does not require another owner
confirmation before proceeding to those implementation steps.
