# ADR 0021: Separate rate calibration from bounded diagnostics

Status: accepted for implementation; candidate rates and resource thresholds remain provisional.

## Context

The proposal requires concurrent controlled high-rate attack and low-rate benign streams, with
resolver resources read independently. Short 1/2-QPS checks establish functional observation only.
Increasing `-Q` while retaining 64 outstanding queries and a two-second timeout can impose a
load-generator bottleneck. Instrumented task-census CPU must not become resolver mitigation cost.
The original cyclic fifty-name benign file also constrains unambiguous native completion matching.

## Decision

Add a distinct pilot-only calibration command and archive kind, leaving existing exercise bounds
unchanged. Preserve original files/full referrals, native protections and isolated-sink treatment.
Limit each stream to one original file pass and 10,000 nominal queries, benign to ten QPS and native
completion timeout to two seconds. Record the generator outstanding limit explicitly as at least
two timeout windows of requested traffic. Use no runtime task probes in these cost observations.

Use the first observed ingress packet as the pilot send epoch, independently bound startup delay
from the pre-Popen wrapper clock, and retain both clocks explicitly. Do not call the packet anchor
an internal generator timestamp. Preserve the initial combined-clock invalid diagnostic.
Validate actual per-query wire pacing, then calculate infrastructure CPU headroom only over clock-
aligned adjacent raw intervals inside the common send window. Preserve full resource observations
separately. Keep provisional limits and invalid delivery/headroom visible; the resolver is permitted
to saturate. Lifecycle, packet capture and sampled quiescence checks remain mandatory. Do not infer
exclusive hardware, continuous CPU/affinity, complete future drain or campaign validity.

## Consequences

The pilot can identify rates unsuitable for the generators, servers or observers before a campaign.
It cannot certify sustained final workload parameters or substitute for repeated mitigation-profile
comparisons and DNSSEC/target-methodology decisions. See [pilot protocol](../experiments/calibration.md).
