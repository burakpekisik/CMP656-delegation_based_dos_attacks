# Native profile and DNSSEC-arm capacity pilots

Two explicit pilot configurations extend the existing default-only candidates to the native profile
matrix without changing the workload, generator bounds or resolver safeguards:

```bash
make plan EXPERIMENT=delegation-profile-pilot > .tmp/profile-plan.json
make plan EXPERIMENT=delegation-signed-profile-pilot > .tmp/signed-profile-plan.json
make experiment-calibrate PLAN=<selected-plan> PAIR_ID=<supported-pair-id>
make experiment-analyze EVIDENCE=<completed-raw-pair-directory>
```

Each arm retains five planned repetitions of 25/100/500/1,000-QPS candidate cells, five benign QPS
and ten-second send windows. There are 300 planned pairs per arm: 260 supported pairs across
thirteen native resolver/profile cells and four rates, plus forty explicitly unavailable Knot
tightened/relaxed repetitions. Planning these cells does not execute them or complete repetitions.
Native settings retain their original names/units and provisional numeric profiles; equal values
across families do not establish equivalent protection. Signed zones are clean derivations.

Candidate subsets may be executed as explicit component pilots. Record the exact selected pair IDs,
rates, original schedule and new attempt identities. A high-rate capacity check is not an ascending
ladder or a scientifically repeated campaign. Do not silently count earlier diagnostic pairs as
campaign repetitions or discard a failed/invalid attempt when choosing a lower candidate.

Execution must remain serialized on the isolated owned lab subnet. Keep experiment code and
configuration fixed during every attempt and offline analysis. A separate Git worktree with its
own environment and immutable source/config inventories permits development elsewhere without
mixing imported code with edited files. The original dnssim checkout/image, full referrals/query
sequence, native mode/cache/affinity checks, independent captures and bounded quiescence remain
mandatory. Never run independent lab pairs concurrently merely because their checkouts differ.

Before protocol freeze, require actual delivery and provisional infrastructure headroom evidence
for each proposed profile/arm at the selected rate. Completed analysis alone is insufficient. Failed
capture/lifecycle/quiescence stays failed; invalid pacing/headroom stays invalid. Resolver saturation
and legitimate-client failures remain outcomes. Native RRset limits, target ICMP/capture behavior,
exact versions and short-window interpretation require explicit assessment. These pilot plans leave
campaign readiness false. See [calibration](calibration.md), [signed measurements](signed-measurements.md)
and [open questions](../open-questions.md).
