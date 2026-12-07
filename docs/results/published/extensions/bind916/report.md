# DNS resolver mitigation-cost observations

Complete supported matrix
20/20 valid supported paired observations.

Campaign: `study-continuation-bind916-20261207T042219Z`. Protocol: `protocol-0f5f19c968f93becff7aa28e`.

Pairs are the scientific replication unit. Tables show medians of per-run metrics and paired differences; queries are not pooled.

Latency is conditional on expected-answer success. Failure counts and successful sample counts remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.

## unsigned

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| bind-9.16.6 / default | 5/5 | 84 | -16 | 858.5 | 0.2383 | 90.1 |
| bind-9.16.33 / default | 5/5 | 100 | 0 | -0.614 | 0.2366 | 10.82 |

## owned-signed

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| bind-9.16.6 / default | 5/5 | 78 | -22 | 1113 | 0.1977 | 98.89 |
| bind-9.16.33 / default | 5/5 | 100 | 0 | -0.566 | 0.241 | 10.5 |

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
| owned-signed | bind-9.16.33 / default | max-query-count=null (absent-in-binary); max-recursion-queries=100 (binary-default); recursive-clients=1000 (binary-default) |
| owned-signed | bind-9.16.6 / default | max-query-count=null (default-not-observable); max-recursion-queries=null (default-not-observable); recursive-clients=null (default-not-observable) |
| unsigned | bind-9.16.33 / default | max-query-count=null (absent-in-binary); max-recursion-queries=100 (binary-default); recursive-clients=1000 (binary-default) |
| unsigned | bind-9.16.6 / default | max-query-count=null (default-not-observable); max-recursion-queries=null (default-not-observable); recursive-clients=null (default-not-observable) |

## Interpretation boundaries

Native budget semantics differ; equal numbers do not establish equivalent protections. BIND's observed RRset guard stays enabled; causal claims require per-run logs. Knot has only its verified default profile; unsupported interventions remain unavailable.

Captures describe tagged attributable observation-window subsets. DNS messages, captured outgoing IPv4 records and byte factors are separate; shared/unknown attribution remains visible. Resolver/sink duplicates are not summed; physical-wire amplification remains unverified.

Resolver CPU is separate from generators/observers. The main resource interval ends before later quiescence controls. Common-send CPU retains sampled coverage; cgroup memory maxima are sampled usage, not RSS or true peaks. Bounded sampled quiescence does not prove all future work drained.

Short windows do not establish sustained capacity, robust tails or exclusive bare-metal placement. Legitimate failures are outcomes; invalid pacing/headroom/treatment cannot supply repetitions.

Recorded attempts: 26; unavailable planned pairs: 0.

See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, native settings, raw references, parser identities and retained rejections.
