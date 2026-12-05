# ADR 0012: Prepare paired workloads with observed physical-core placement

Status: accepted for implementation on 2026-12-05 under the owner's authorization to continue.

## Context

Proposal section 3 requires separate CPU cores, fresh run names and cache flushing between matched
baseline/load measurements. The planner, materializer and native adapters existed separately;
merely joining their outputs would not prove placement or leave caches cold after observing queries.
The campaign still lacks calibrated rates, signed DNSSEC, some interventions and measurement tools.

## Decision

Add a bounded paired preflight before implementing measured execution. Validate the parent plan,
allocate fresh attempt identities without changing condition order, serve complete hashed original
zones, mount the matching query files and prepare baseline then loaded in fresh isolated projects.
Keep load execution and all measurement claims false. Use the existing native adapter contract.

Select distinct package/core pairs from Docker-host kernel topology, reject overlapping SMT sibling
sets or insufficient physical cores, and assign every lab role a singleton cpuset. Verify Docker
settings and all live native task affinities with short-lived pinned-image PID namespace helpers;
network access is disabled for the helpers. This supports shell-less native resolver images.
Separate attack/benign generators and observers reserve cores but remain idle in this slice.

Prove native warm/reset/miss/refill behavior, then reset once more after all observing DNS queries.
Record the final acknowledgement without claiming outstanding-work drain. Preserve failed evidence
and independent log/teardown attempts. A failed baseline prevents loaded preparation.

## Consequences

The [preflight command](../experiments/preflight.md) joins full workloads, real native settings,
cache proof and actual placement in reviewable evidence without treating functional preparation as
scientific results. It needs six verified cores in original mode or eight with the sink observers.
Virtualized topology and momentary task affinity do not prove exclusive physical hardware or
sustained validity under load. The next slice still needs bounded dual-stream execution, collectors,
drain and load-time validity, followed by protocol calibration and freeze.
