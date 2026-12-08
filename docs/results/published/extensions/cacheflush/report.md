# Annotated combined CacheFlush study

This study joins 38 valid pairs of the original registration with 2 valid pairs of a fresh registration made after a host crash (ADR 0044, Amendments 10 and 11). The continuation protocol is identical to the original except the host MemTotal (16376287232 to 16376291328 bytes); every pair carries its origin label. The individual registrations remain incomplete (38/40 and 2/40 valid pairs). The sensitivity file computed from the 38 original pairs alone is stored in the aggregate directory.

# DNS resolver mitigation-cost observations

Complete supported matrix
40/40 valid supported paired observations.

Campaign: `cacheflush-extension-20261207`. Protocol: `protocol-4c6ea781bbdf1e0a5ed1e5d0`.

Pairs are the scientific replication unit. Tables show medians of per-run metrics and paired differences; queries are not pooled.

Latency is conditional on expected-answer success. Failure counts and successful sample counts remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.

## unsigned

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| bind-9.18 / default | 5/5 | 100 | 0 | -0.204 | 12.55 | 98.37 |
| bind-9.20 / default | 5/5 | 100 | 0 | 1.845 | 15.9 | 97.42 |
| unbound / default | 5/5 | 100 | 0 | -0.072 | 2.207 | 17.07 |
| knot-6 / default | 5/5 | 95 | -5 | 130.2 | 11.6 | 98.44 |
| bind-9.18 / default | 5/5 | 50 | -50 | 615.8 | 11.68 | 98.27 |
| bind-9.20 / default | 5/5 | 15 | -85 | 8.748 | 7.504 | 73.22 |
| unbound / default | 5/5 | 100 | 0 | 0.152 | 2.302 | 16.89 |
| knot-6 / default | 5/5 | 100 | 0 | 0.603 | 12.73 | 98.29 |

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
| unsigned | bind-9.20 / default | max-query-count=200 (binary-default); max-recursion-queries=50 (binary-default); recursive-clients=1000 (binary-default) |
| unsigned | knot-6 / default | defer/enable=true (manager-schema-default); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| unsigned | unbound / default | max-global-quota=200 (binary-default); max-query-restarts=11 (binary-default); max-sent-count=32 (binary-default); num-queries-per-thread=2048 (binary-default) |

## Interpretation boundaries

Native budget semantics differ; equal numbers do not establish equivalent protections. BIND's observed RRset guard stays enabled; causal claims require per-run logs. Knot has only its verified default profile; unsupported interventions remain unavailable.

Captures describe tagged attributable observation-window subsets. DNS messages, captured outgoing IPv4 records and byte factors are separate; shared/unknown attribution remains visible. Resolver/sink duplicates are not summed; physical-wire amplification remains unverified.

Resolver CPU is separate from generators/observers. The main resource interval ends before later quiescence controls. Common-send CPU retains sampled coverage; cgroup memory maxima are sampled usage, not RSS or true peaks. Bounded sampled quiescence does not prove all future work drained.

Short windows do not establish sustained capacity, robust tails or exclusive bare-metal placement. Legitimate failures are outcomes; invalid pacing/headroom/treatment cannot supply repetitions.

Recorded attempts: 43; unavailable planned pairs: 0.

See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, native settings, raw references, parser identities and retained rejections.
