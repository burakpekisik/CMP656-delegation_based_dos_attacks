# ADR 0017: Keep wire pacing distinct from native process overlap

Status: accepted for implementation on 2026-12-05 under the owner's continuation authorization.

## Context

The proposal needs controlled simultaneous streams. Dnsperf lifetimes include waiting for replies;
matching average counts can hide bursts. Short low-rate packet spans omit the final inter-query
interval. Neither quantity alone establishes controlled delivery over a send window.

## Decision

Extend offline analysis with actual resolver-boundary timestamps and archived native command/CPU/
clock consistency checks. Use the nominal native-start plus configured-duration window for delivered
QPS; report process duration, packet span and per-second bins independently. Retain missing/late/
bursty inputs with invalid bounded pacing status. Reject metadata that cannot establish a common
clock/window. Keep analysis completion, bounded pacing and campaign validity separate.

Use explicit provisional bounds for the existing short exercise only, recorded in every report and
the [delivery guide](../experiments/delivery.md). Distinguish common nominal windows from observed
query-span overlap. Startup CPU masks do not prove sustained affinity. This does not calibrate
high-rate capacity or establish native drain, load saturation or scientific campaign validity.
