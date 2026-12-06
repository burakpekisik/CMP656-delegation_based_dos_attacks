# Explicit study continuation

This study joins distinct scientific repetitions across independent native registrations. The individual registrations remain incomplete; their native journals are not relabelled. A prospective operational amendment permits at most three registered batches, each with three attempts per native planned pair (at most nine cumulatively per scientific repetition). All earlier valid observations and rejected attempts remain preserved. Measurement code, workloads, seeded condition order, physical-core assignments and admission thresholds are unchanged. Both DNSSEC arms and five repetitions per supported cell are required.

# DNS resolver mitigation-cost observations

Complete supported matrix
130/130 valid supported paired observations.

Campaign: `study-continuation-20261206T152357Z`. Protocol: `protocol-4e0ee1c51c2bc17f9d0be795`.

Pairs are the scientific replication unit. Tables show medians of per-run metrics and paired differences; queries are not pooled.

Latency is conditional on expected-answer success. Failure counts and successful sample counts remain in the JSON/CSV; missing latency is not zero. No p99 is estimated.

## unsigned

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| bind-9.18 / default | 5/5 | 100 | 0 | -0.154 | 0.1001 | 13.79 |
| bind-9.18 / tightened | 5/5 | 100 | 0 | -0.189 | 0.1001 | 14.33 |
| bind-9.18 / relaxed | 5/5 | 100 | 0 | -0.149 | 0.1001 | 17.08 |
| bind-9.20 / default | 5/5 | 100 | 0 | -0.163 | 0.0601 | 10.88 |
| bind-9.20 / tightened | 5/5 | 100 | 0 | -0.228 | 0.0601 | 11.03 |
| bind-9.20 / relaxed | 5/5 | 100 | 0 | -0.195 | 0.0601 | 12.69 |
| unbound / default | 5/5 | 100 | 0 | -0.147 | 0.1504 | 8.444 |
| unbound / tightened | 5/5 | 100 | 0 | -0.143 | 0.1506 | 8.586 |
| unbound / relaxed | 5/5 | 100 | 0 | -0.072 | 0.1504 | 10.7 |
| knot-6 / default | 5/5 | 100 | 0 | 0.345 | 0.1431 | 99.43 |
| powerdns / default | 5/5 | 100 | 0 | -0.139 | 0.1056 | 10.01 |
| powerdns / tightened | 5/5 | 100 | 0 | -0.038 | 0.1173 | 11.94 |
| powerdns / relaxed | 5/5 | 100 | 0 | -0.1 | 0.1188 | 9.85 |

## owned-signed

| Resolver / profile | Valid pairs | Loaded success (%) | Δ success (pp) | Δ p50 (ms) | DNS/input | Δ send CPU (pp) |
|---|---:|---:|---:|---:|---:|---:|
| bind-9.18 / default | 5/5 | 100 | 0 | -0.154 | 0.1001 | 13.51 |
| bind-9.18 / tightened | 5/5 | 100 | 0 | -0.145 | 0.1001 | 14.52 |
| bind-9.18 / relaxed | 5/5 | 100 | 0 | -0.126 | 0.1001 | 16.11 |
| bind-9.20 / default | 5/5 | 100 | 0 | -0.137 | 0.0601 | 11.45 |
| bind-9.20 / tightened | 5/5 | 100 | 0 | -0.141 | 0.0528 | 10.34 |
| bind-9.20 / relaxed | 5/5 | 100 | 0 | -0.186 | 0.0601 | 12.49 |
| unbound / default | 5/5 | 100 | 0 | -0.113 | 0.1064 | 8.788 |
| unbound / tightened | 5/5 | 100 | 0 | -0.129 | 0.1504 | 8.09 |
| unbound / relaxed | 5/5 | 100 | 0 | -0.082 | 0.1504 | 8.355 |
| knot-6 / default | 5/5 | 100 | 0 | -0.158 | 0.0362 | 23.74 |
| powerdns / default | 5/5 | 100 | 0 | -0.12 | 0.1081 | 10.42 |
| powerdns / tightened | 5/5 | 100 | 0 | -0.131 | 0.1307 | 10.63 |
| powerdns / relaxed | 5/5 | 100 | 0 | -0.073 | 0.1085 | 8.53 |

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
| owned-signed | bind-9.18 / default | max-query-count=200 (binary-default); max-recursion-queries=50 (binary-default); recursive-clients=1000 (binary-default) |
| owned-signed | bind-9.18 / relaxed | max-query-count=200 (binary-default); max-recursion-queries=200 (explicit); recursive-clients=1000 (binary-default) |
| owned-signed | bind-9.18 / tightened | max-query-count=200 (binary-default); max-recursion-queries=25 (explicit); recursive-clients=1000 (binary-default) |
| owned-signed | bind-9.20 / default | max-query-count=200 (binary-default); max-recursion-queries=50 (binary-default); recursive-clients=1000 (binary-default) |
| owned-signed | bind-9.20 / relaxed | max-query-count=200 (binary-default); max-recursion-queries=200 (explicit); recursive-clients=1000 (binary-default) |
| owned-signed | bind-9.20 / tightened | max-query-count=200 (binary-default); max-recursion-queries=25 (explicit); recursive-clients=1000 (binary-default) |
| owned-signed | knot-6 / default | defer/enable=true (manager-schema-default); network/tcp-pipeline=100 (manager-schema-default); rate-limiting/enable=false (manager-schema-default) |
| owned-signed | powerdns / default | outgoing.max_bytesperq=100000 (binary-default); outgoing.max_qperq=50 (binary-default); recursor.max_recursion_depth=16 (binary-default); recursor.max_total_msec=7000 (binary-default) |
| owned-signed | powerdns / relaxed | outgoing.max_bytesperq=100000 (binary-default); outgoing.max_qperq=200 (explicit); recursor.max_recursion_depth=16 (binary-default); recursor.max_total_msec=7000 (binary-default) |
| owned-signed | powerdns / tightened | outgoing.max_bytesperq=100000 (binary-default); outgoing.max_qperq=25 (explicit); recursor.max_recursion_depth=16 (binary-default); recursor.max_total_msec=7000 (binary-default) |
| owned-signed | unbound / default | max-global-quota=200 (binary-default); max-query-restarts=11 (binary-default); max-sent-count=32 (binary-default); num-queries-per-thread=2048 (binary-default) |
| owned-signed | unbound / relaxed | max-global-quota=200 (binary-default); max-query-restarts=11 (binary-default); max-sent-count=128 (explicit); num-queries-per-thread=2048 (binary-default) |
| owned-signed | unbound / tightened | max-global-quota=200 (binary-default); max-query-restarts=11 (binary-default); max-sent-count=16 (explicit); num-queries-per-thread=2048 (binary-default) |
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

Recorded attempts: 160; unavailable planned pairs: 20.

See the source aggregate JSON/CSV and publication manifest for per-run counts, failures, native settings, raw references, parser identities and retained rejections.
