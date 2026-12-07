# DNS resolver mitigation-cost observations

Complete supported matrix
65/65 valid supported paired observations.

Campaign: `campaign-20261207T084955Z-b5f4edcbc3d0`. Protocol: `protocol-254128acf136a8cb95833ff4`.

Pairs are the scientific replication unit. Tables show medians of per-run metrics and paired differences; queries are not pooled.

Latency is conditional on expected-answer success. Failure counts and successful sample counts remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.

## unsigned

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| bind-9.18 / default | 5/5 | 100 | 0 | -0.276 | 0.1001 | 13.21 |
| bind-9.18 / tightened | 5/5 | 100 | 0 | -0.261 | 0.1001 | 13.31 |
| bind-9.18 / relaxed | 5/5 | 100 | 0 | -0.27 | 0.1001 | 13.02 |
| bind-9.20 / default | 5/5 | 100 | 0 | -0.246 | 0.0601 | 10.39 |
| bind-9.20 / tightened | 5/5 | 100 | 0 | -0.207 | 0.0601 | 10.48 |
| bind-9.20 / relaxed | 5/5 | 100 | 0 | -0.253 | 0.0601 | 10.41 |
| unbound / default | 5/5 | 100 | 0 | -0.194 | 0.1502 | 7.889 |
| unbound / tightened | 5/5 | 100 | 0 | -0.175 | 0.1502 | 7.918 |
| unbound / relaxed | 5/5 | 100 | 0 | -0.198 | 0.1502 | 7.898 |
| knot-6 / default | 5/5 | 100 | 0 | -0.338 | 0.1403 | 20.11 |
| powerdns / default | 5/5 | 100 | 0 | -0.2 | 0.09575 | 8.424 |
| powerdns / tightened | 5/5 | 100 | 0 | -0.197 | 0.0938 | 8.393 |
| powerdns / relaxed | 5/5 | 100 | 0 | -0.186 | 0.08437 | 8.197 |

## owned-signed

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|

![Amplification and legitimate success](mitigation-cost.png)

[PDF](mitigation-cost.pdf) · [SVG](mitigation-cost.svg)

![Conditional client latency](client-latency.png)

[PDF](client-latency.pdf) · [SVG](client-latency.svg)

![Resolver resource differences](resolver-resources.png)

[PDF](resolver-resources.pdf) · [SVG](resolver-resources.svg)

![Distinct capture factors](capture-factors.png)

[PDF](capture-factors.pdf) · [SVG](capture-factors.svg)

## Native setting evidence

| Arm | Resolver / profile | Observed native limits |
|---|---|---|
| unsigned | bind-9.18 / default | max-query-count=200 (binary-default); max-recursion-queries=50 (binary-default); recursive-clients=1000 (binary-default) |
| unsigned | bind-9.18 / relaxed | max-query-count=200 (binary-default); max-recursion-queries=200 (explicit); recursive-clients=1000 (binary-default) |
| unsigned | bind-9.18 / tightened | max-query-count=200 (binary-default); max-recursion-queries=25 (explicit); recursive-clients=1000 (binary-default) |
| unsigned | bind-9.20 / default | max-query-count=200 (binary-default); max-recursion-queries=50 (binary-default); recursive-clients=1000 (binary-default) |
| unsigned | bind-9.20 / relaxed | max-query-count=200 (binary-default); max-recursion-queries=200 (explicit); recursive-clients=1000 (binary-default) |
| unsigned | bind-9.20 / tightened | max-query-count=200 (binary-default); max-recursion-queries=25 (explicit); recursive-clients=1000 (binary-default) |
| unsigned | knot-6 / default | defer/enable=true (manager-schema-default); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| unsigned | powerdns / default | outgoing.max_bytesperq=100000 (binary-default); outgoing.max_qperq=50 (binary-default); recursor.max_recursion_depth=16 (binary-default); recursor.max_total_msec=7000 (binary-default) |
| unsigned | powerdns / relaxed | outgoing.max_bytesperq=100000 (binary-default); outgoing.max_qperq=200 (explicit); recursor.max_recursion_depth=16 (binary-default); recursor.max_total_msec=7000 (binary-default) |
| unsigned | powerdns / tightened | outgoing.max_bytesperq=100000 (binary-default); outgoing.max_qperq=25 (explicit); recursor.max_recursion_depth=16 (binary-default); recursor.max_total_msec=7000 (binary-default) |
| unsigned | unbound / default | max-global-quota=200 (binary-default); max-query-restarts=11 (binary-default); max-sent-count=32 (binary-default); num-queries-per-thread=2048 (binary-default) |
| unsigned | unbound / relaxed | max-global-quota=200 (binary-default); max-query-restarts=11 (binary-default); max-sent-count=128 (explicit); num-queries-per-thread=2048 (binary-default) |
| unsigned | unbound / tightened | max-global-quota=200 (binary-default); max-query-restarts=11 (binary-default); max-sent-count=16 (explicit); num-queries-per-thread=2048 (binary-default) |

## Interpretation boundaries

Native budget semantics differ; equal numbers do not establish equivalent protections. BIND's observed RRset guard stays enabled; causal claims require per-run logs. Knot has only its verified default profile; unsupported interventions remain unavailable.

Captures describe tagged attributable observation-window subsets. DNS messages, captured outgoing IPv4 records and byte factors are separate; shared/unknown attribution remains visible. Resolver/sink duplicates are not summed; physical-wire amplification remains unverified.

Resolver CPU is separate from generators/observers. The main resource interval ends before later quiescence controls. Common-send CPU retains sampled coverage; cgroup memory maxima are sampled usage, not RSS or true peaks. Bounded sampled quiescence does not prove all future work drained.

Short windows do not establish sustained capacity, robust tails or exclusive bare-metal placement. Legitimate failures are outcomes; invalid pacing/headroom/treatment cannot supply repetitions.

Recorded attempts: 69; unavailable planned pairs: 10.

See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, native settings, raw references, parser identities and retained rejections.
