# Paired-run campaign summaries

```bash
uv run --locked dns-lab campaign aggregate --campaign <campaign-control-directory>
```

This offline command publishes a new study processed directory containing `aggregate.json`,
`pairs.csv` and a completion `manifest.json`. It starts no DNS traffic. The publication may be
structurally complete while the campaign remains explicitly incomplete: at least five distinct
valid paired repetitions must cover each of the 26 supported native/DNSSEC cells. The 20 planned
unsupported Knot observations remain visible. Rejected attempts never supply missing repetitions.

The reader verifies registration and journal hashes, credited analysis publications, raw byte
inventories, current parser source identity, selection/treatment IDs and the actual campaign kernel
binding. It rechecks files before publishing. It consumes existing validated current-parser reports;
it does not rerun packet parsing implicitly. If parser code changed, explicitly reanalyze raw pairs
with the current offline analyzer and pass `--analysis <new-directory>` for each replacement.
Original credited reports and raw archives remain separate immutable references. Retrospective
aggregation reads the copied protocol instead of comparing old recipes to today's configuration;
prospective execution keeps the stricter current-source gate.

Each CSV row is one baseline, loaded phase or paired difference. Native setting names and values
are retained. Empty fields are missing values; numeric zero remains zero. Client success uses all
observed benign inputs. Expected-answer failures, native timeouts and successful latency sample
counts remain explicit. Conditional latency uses nearest-rank p50; descriptive p95 requires at
least 20 successful samples in each phase. No p99 is estimated. Paired latency differences remain
missing if either phase lacks the required observations.

Cells summarize per-run values and paired differences with equal run weight, medians and ranges.
Queries are not pooled into extra independent repetitions. No confidence interval, robust tail or
general sustained-capacity inference is produced by these short windows.

Resolver CPU seconds/fractions and sampled cgroup memory maxima are separate from generators
and collectors. The main resource interval and its elapsed time remain distinct from CPU samples
inside the common send window. Neither covers later quiescence controls. Memory is not RSS or
a true peak. DNS-message expansion, captured outgoing packet expansion and IPv4-byte expansion
retain their existing distinct fields; unknown/shared attribution and coverage issues stay visible.
Resolver and sink captures are never summed as independent traffic.

See [ADR0030](../decisions/0030-paired-run-aggregation-and-explicit-missingness.md).

Validation: 709 tests pass on Python 3.11/3.13 with lint/config/package checks. Synthetic inputs
cover missing conditional latency, repetition accounting, run weighting, archived configuration,
native origin stdout integrity and changed raw/derived evidence. No native study result is implied.
