# Delegation target treatments and bounded path verification

This implements a disclosed Q04 treatment and tests the actual iterative path, beyond incoming
loopback listener probes. It extends the pinned dnssim NSD/root data and image, retaining the original
target behavior as the default. It does not run a load campaign or measure mitigation cost.

## Explicit treatments

| Mode | Root wildcard A | Target behavior |
| --- | --- | --- |
| `original-loopback` | Original `127.0.0.89`. | Resolver-local destination; native filtering/listening applies. Default for existing experiment configs. |
| `isolated-sink` | Offset 6 in the internal lab subnet; currently `172.30.56.6`. | Separate lab-owned dnssim container running sleep, with a verified closed DNS port. Opt-in treatment. |

An experiment's `target_mode` selects the treatment; omitting it preserves original-loopback.
Plans retain `target_policy`, and materialization verifies it against the hashed experiment config
and fixed lab addresses. An edited plan cannot silently switch modes or supply another target IP.
Only the original root wildcard changes; other root records, benign A212/A207 data and the complete
original query/referral structure remain intact. The original source files are never modified.

```bash
mkdir -p .tmp
make plan > .tmp/original-plan.json
make plan EXPERIMENT=delegation-sink-pilot > .tmp/sink-plan.json
# Prepare one supported phase from the desired plan:
uv run --locked dns-lab workload materialize --plan .tmp/sink-plan.json --run-id <phase-run-id>
```

Both are draft plans with uncalibrated rates/durations and execution readiness false. The alternate
spec does not silently become the main study or relax native protections.

## Actual iterative-path check

```bash
make lab-prepare RESOLVER=unbound
make lab-verify-delegation RESOLVER=unbound TARGET_MODE=isolated-sink
make lab-verify-delegation RESOLVER=unbound TARGET_MODE=original-loopback
# Direct equivalent:
uv run --locked dns-lab lab verify-delegation --resolver unbound --target-mode isolated-sink
```

The diagnostic defaults to isolated-sink; the experiment planner still defaults to original-loopback.
Omitting RESOLVER selects historical dnssim BIND. Native diagnostics use only verified default
profiles. No command pulls images during execution, publishes ports or queries third-party services.

Each invocation creates a fresh namespace and takes the first referral from the materialized original
data. It serves **one NS record**, explicitly distinct from the full source fan-out of 1,500 records
per owner. This bounds functional validation; it is not the proposal's full attack workload.

The check requires:

- An inspected internal network, correct service/capture namespaces and native zone checks.
- A genuine namespaced benign A212 answer before the recursive probe, with bounded startup retries.
- Actual native versions/settings, source/image/config provenance and tool/kernel identities.
- For a sink: correct target IP, no IPv4 DNS listeners, direct no-RD UDP/TCP closed-port probes,
  and matching ICMP port-unreachable / TCP reset evidence.
- One recursive probe through the original referral, recorded root target address resolution and
  authority referral, then matching delegated UDP packets at resolver and sink observation points.
- Complete capture shutdown/drop evidence, decoded record counts and scoped cleanup on all paths.

The delegated question sent to the sink is the original client owner under the referral, not the
NS hostname: the hostname is first resolved through the lab root. Correlation retains source IP,
source port, DNS ID and question type, preserving retries and DNS case-insensitive matching.
Two pcaps are corroborating observations of the same traffic; adding their totals would double count.

The client DNS deadline is 12 seconds, followed by a two-second observation interval. SERVFAIL and
timeouts are expected possibilities for an unreachable authoritative target; neither is a valid benign
success. A timeout has null RCODE and no invented latency. Actual UDP-attempt observations cover this
bounded window only; drain completion, TCP iterative reassembly and full campaign metrics are not
claimed. The original arm may show no target attempts, and incomplete address-resolution observations
remain explicit rather than being replaced with assumed zero amplification.

## Interpretation and remaining work

Unbound's localhost-query protection stays enabled. The isolated sink is a distinct RFC1918 lab role,
not an override that disables filtering for loopback. This verifies reachability of the controlled
arm while retaining the original address policy in the control arm.

The sink's ICMP sysctls are recorded without changing them. The kernel
[ICMP settings reference](https://docs.kernel.org/networking/ip-sysctl.html) documents per-target and
aggregate limits/bursts. A closed port can therefore become a rate-dependent condition under load;
single-query reachability does not establish high-rate response capacity or equivalent wire cost.
Bridge traversal also differs from original loopback. Assess these effects in the pilot and preserve
both target modes in provenance and historical comparisons.

Evidence is a fresh `data/smoke/raw/<UTC>-delegation-<id>/` directory: target policy and served/source
shape, generated config, exact client question, native snapshots, inspected network/containers,
sink sockets/ICMP settings, controls and client result, two pcaps for the sink arm, per-path decoded
transcripts, source/config/pcap hashes, logs and cleanup. `study_ready=false` remains explicit.

Full-fan-out validation, dual dnsperf streams, repeated baselines/cache reset/drain, CPU affinity,
resource/capture metrics, Knot intervention, validating DNSSEC and pilot calibration remain pending.
See [ADR 0011](../decisions/0011-explicit-delegation-target-treatments.md) and
[proposal compliance](../planning/proposal-compliance.md).

## Local validation on 2026-12-05

| Selection | Isolated sink run | Original-loopback run |
| --- | --- | --- |
| historical | `20261205T121034Z-delegation-532316b427` | `20261205T121422Z-delegation-9714c5d2b0` |
| bind-9.18 | `20261205T121049Z-delegation-11722bb358` | `20261205T121246Z-delegation-82f387ae69` |
| bind-9.20 | `20261205T121106Z-delegation-b2ed146d80` | `20261205T121301Z-delegation-6174337d14` |
| unbound | `20261205T121121Z-delegation-d3c57387ae` | `20261205T121314Z-delegation-49a0ea0e31` |
| knot-6 | `20261205T121152Z-delegation-12567992b7` | `20261205T121330Z-delegation-9272e2da46` |
| powerdns | `20261205T121218Z-delegation-4f02a2400a` | `20261205T121347Z-delegation-3bfc3c95fe` |

All twelve final combinations completed with cleanup and zero reported kernel capture drops.
In the bounded original mode, Unbound/Knot show no tagged delegated UDP request; the other
selections do. In the controlled mode every selection shows the actual delegated request at
both observation points. These are qualitative path checks, not amplification comparisons.
Unbound’s controlled-mode client reached its deadline while its actual upstream path was
verified; this remains an explicit timeout, not a successful lookup or latency sample.

The initial historical original-mode run `20261205T121236Z-delegation-f2bebf7551` reported
seven kernel capture drops and was rejected/cleaned. Its successful rerun has a fresh identity;
the local index records `previous_attempt`. Earlier attempts
`20261205T120008Z-delegation-6cf5d11bf9` (insufficient decoder detail for referral RDATA) and
`20261205T120623Z-delegation-d3c0539d5e` (startup/exec timeout) remain failed/cleaned.
The decoder uses verbose referral detail and bounded readiness retries now; failure evidence
was not rewritten. The local `.tmp/delegation-validation.json` index contains final paths; the
initial matrix is preserved in `.tmp/delegation-validation-with-failure.json`.

227 unit tests pass on Python 3.11/3.13; lint, config validation and packaging pass. Tests cover
explicit/default policies, mode tampering, namespace/fan-out boundaries, unchanged source bytes,
retry-preserving packet correlation, timeout semantics and cleanup after logging failures.
