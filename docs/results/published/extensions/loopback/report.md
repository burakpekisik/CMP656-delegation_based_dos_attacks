# DNS resolver mitigation-cost observations

Complete supported matrix
65/65 valid supported paired observations.

Campaign: `campaign-20261207T051808Z-0ed3b0e8cb00`. Protocol: `protocol-eaee1c42dc6b44df8be726e8`.

Pairs are the scientific replication unit. Tables show medians of per-run metrics and paired differences; queries are not pooled.

Latency is conditional on expected-answer success. Failure counts and successful sample counts remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.

## unsigned

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| bind-9.18 / default | 5/5 | 100 | 0 | -0.265 | 0.1001 | 13.18 |
| bind-9.18 / tightened | 5/5 | 100 | 0 | -0.275 | 0.1001 | 13.03 |
| bind-9.18 / relaxed | 5/5 | 100 | 0 | -0.267 | 0.1001 | 13.08 |
| bind-9.20 / default | 5/5 | 100 | 0 | -0.253 | 0.0601 | 10.3 |
| bind-9.20 / tightened | 5/5 | 100 | 0 | -0.285 | 0.0601 | 10.04 |
| bind-9.20 / relaxed | 5/5 | 100 | 0 | -0.253 | 0.0601 | 9.994 |
| unbound / default | 5/5 | 100 | 0 | -0.194 | 0.1504 | 7.296 |
| unbound / tightened | 5/5 | 100 | 0 | -0.192 | 0.1504 | 6.658 |
| unbound / relaxed | 5/5 | 100 | 0 | -0.205 | 0.1507 | 7.129 |
| knot-6 / default | 5/5 | 100 | 0 | -0.377 | 0.2278 | 20.71 |
| powerdns / default | 5/5 | 100 | 0 | -0.186 | 0.1024 | 6.198 |
| powerdns / tightened | 5/5 | 100 | 0 | -0.178 | 0.1056 | 6.305 |
| powerdns / relaxed | 5/5 | 100 | 0 | -0.219 | 0.0966 | 6.258 |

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

Recorded attempts: 66; unavailable planned pairs: 10.

See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, native settings, raw references, parser identities and retained rejections.
