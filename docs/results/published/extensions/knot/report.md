# DNS resolver mitigation-cost observations

Complete supported matrix
30/30 valid supported paired observations.

Campaign: `campaign-20261207T010046Z-700249ffd8e1`. Protocol: `protocol-4c9733adc6ae3a8947750b6e`.

Pairs are the scientific replication unit. Tables show medians of per-run metrics and paired differences; queries are not pooled.

Latency is conditional on expected-answer success. Failure counts and successful sample counts remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.

## unsigned

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| knot-6-src / default | 5/5 | 100 | 0 | -0.351 | 0.1441 | 19.91 |
| knot-6-src / tightened | 5/5 | 100 | 0 | -0.366 | 0.1407 | 19.81 |
| knot-6-src / relaxed | 5/5 | 100 | 0 | -0.342 | 0.1441 | 20.01 |

## owned-signed

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| knot-6-src / default | 5/5 | 100 | 0 | -0.216 | 1.691 | 25.47 |
| knot-6-src / tightened | 5/5 | 100 | 0 | -0.17 | 0.0452 | 20.07 |
| knot-6-src / relaxed | 5/5 | 100 | 0 | -0.2 | 0.0175 | 23.91 |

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
| owned-signed | knot-6-src / default | defer/enable=true (manager-schema-default); kr-nsaddr-limit=5 (lab-source-build-compare-immediate); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| owned-signed | knot-6-src / relaxed | defer/enable=true (manager-schema-default); kr-nsaddr-limit=20 (lab-source-build-compare-immediate); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| owned-signed | knot-6-src / tightened | defer/enable=true (manager-schema-default); kr-nsaddr-limit=2 (lab-source-build-compare-immediate); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| unsigned | knot-6-src / default | defer/enable=true (manager-schema-default); kr-nsaddr-limit=5 (lab-source-build-compare-immediate); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| unsigned | knot-6-src / relaxed | defer/enable=true (manager-schema-default); kr-nsaddr-limit=20 (lab-source-build-compare-immediate); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| unsigned | knot-6-src / tightened | defer/enable=true (manager-schema-default); kr-nsaddr-limit=2 (lab-source-build-compare-immediate); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |

## Interpretation boundaries

Native budget semantics differ; equal numbers do not establish equivalent protections. BIND's observed RRset guard stays enabled; causal claims require per-run logs. Knot has only its verified default profile; unsupported interventions remain unavailable.

Captures describe tagged attributable observation-window subsets. DNS messages, captured outgoing IPv4 records and byte factors are separate; shared/unknown attribution remains visible. Resolver/sink duplicates are not summed; physical-wire amplification remains unverified.

Resolver CPU is separate from generators/observers. The main resource interval ends before later quiescence controls. Common-send CPU retains sampled coverage; cgroup memory maxima are sampled usage, not RSS or true peaks. Bounded sampled quiescence does not prove all future work drained.

Short windows do not establish sustained capacity, robust tails or exclusive bare-metal placement. Legitimate failures are outcomes; invalid pacing/headroom/treatment cannot supply repetitions.

Recorded attempts: 30; unavailable planned pairs: 0.

See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, native settings, raw references, parser identities and retained rejections.
