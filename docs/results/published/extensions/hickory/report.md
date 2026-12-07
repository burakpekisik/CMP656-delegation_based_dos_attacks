# Explicit study continuation

This study joins distinct scientific repetitions across independent native registrations. The individual registrations remain incomplete; their native journals are not relabelled. A prospective operational amendment permits at most three registered batches, each with three attempts per native planned pair (at most nine cumulatively per scientific repetition). All earlier valid observations and rejected attempts remain preserved. Measurement code, workloads, seeded condition order, physical-core assignments and admission thresholds are unchanged. Five repetitions per measurable cell are required; owned-signed is not measurable on 0.26.4.

# DNS resolver mitigation-cost observations

Complete supported matrix
15/15 valid supported paired observations.

Campaign: `hickory-continuation-20261207`. Protocol: `protocol-cbd99aa6347120e28e9bfa99`.

Pairs are the scientific replication unit. Tables show medians of per-run metrics and paired differences; queries are not pooled.

Latency is conditional on expected-answer success. Failure counts and successful sample counts remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.

## unsigned

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| hickory / default | 5/5 | 78 | -22 | -0.339 | 0.4239 | 38.75 |
| hickory-src / default | 5/5 | 90 | -10 | -0.29 | 0.3888 | 32.49 |
| hickory-src / tightened | 5/5 | 96 | -4 | -0.344 | 0.2171 | 23.05 |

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
| unsigned | hickory / default | MAX_GLUELESS_FOLLOW=5 (v0.26.4 handle.rs:1142 constant); MAX_QUERIES_PER_REQUEST=200 (v0.26.4 handle.rs:1145 constant) |
| unsigned | hickory-src / default | MAX_GLUELESS_FOLLOW=5 (lab-source-build-constant); MAX_QUERIES_PER_REQUEST=200 (v0.26.4 handle.rs:1145 constant) |
| unsigned | hickory-src / tightened | MAX_GLUELESS_FOLLOW=2 (lab-source-build-constant); MAX_QUERIES_PER_REQUEST=200 (v0.26.4 handle.rs:1145 constant) |

## Interpretation boundaries

Native budget semantics differ; equal numbers do not establish equivalent protections. BIND's observed RRset guard stays enabled; causal claims require per-run logs. Knot has only its verified default profile; unsupported interventions remain unavailable.

Captures describe tagged attributable observation-window subsets. DNS messages, captured outgoing IPv4 records and byte factors are separate; shared/unknown attribution remains visible. Resolver/sink duplicates are not summed; physical-wire amplification remains unverified.

Resolver CPU is separate from generators/observers. The main resource interval ends before later quiescence controls. Common-send CPU retains sampled coverage; cgroup memory maxima are sampled usage, not RSS or true peaks. Bounded sampled quiescence does not prove all future work drained.

Short windows do not establish sustained capacity, robust tails or exclusive bare-metal placement. Legitimate failures are outcomes; invalid pacing/headroom/treatment cannot supply repetitions.

Recorded attempts: 18; unavailable planned pairs: 10.

See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, native settings, raw references, parser identities and retained rejections.
