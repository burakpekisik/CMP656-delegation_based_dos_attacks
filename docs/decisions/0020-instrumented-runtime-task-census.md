# ADR 0020: Audit runtime task placement with a pinned static observer

Status: accepted for implementation on 2026-12-06 under the owner's continuation authorization.

## Context

The proposal specifies separate CPU cores. Startup cpusets and task snapshots do not themselves
observe running generators/resolvers. Native images differ in shell/Python/clock utilities, while
namespace-sharing inspector containers would add instrumentation roles and more lifecycle cost.

## Decision

Compile a small read-only task observer with the pinned original dnssim GCC toolchain and retain
exact source/build/image/binary provenance. Mount it read-only in existing roles, with no extra
capability or host PID access. Record actual PID/TID CPU masks and native clocks during a separate
instrumented six-second diagnostic. Require complete in-send-window samples and actual native
dnsperf children; preserve partial/failed evidence and stop observers independently.

Do not silently subtract its process CPU from role resource counters or call the resulting totals
uncontaminated resolver cost. Keep the diagnostic kind, overhead and sampled coverage explicit.
Ordinary measurements retain their existing collectors. The [runtime guide](../experiments/runtime-affinity.md)
specifies provenance, actual utility limitations and remaining calibration requirements.
