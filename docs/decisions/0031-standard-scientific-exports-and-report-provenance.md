# ADR 0031: Export standard scientific figures from verified aggregate observations

- Status: accepted implementation; actual study results remain pending
- Date: 2026-12-06

## Context

Proposal section3 requires plotting amplification against legitimate-client success while native
budgets vary, alongside relative latency and resolver resource measurements. Figures need clear
replication units, missingness and measurement boundaries, with portable standalone outputs.

## Decision

Use Matplotlib in an optional locked report group and a lazy offline `campaign render` command.
Verify aggregate publication hashes and internal completeness/replication counts. Export new
PDF/SVG/PNG figures and an English Markdown report in generated report storage, with a completion
manifest last. Preserve aggregate/raw files and distinguish export completion from campaign
completion. Keep incomplete counts prominent and do not plot missing measurements as zero.

Show each paired run, profile symbols, DNSSEC arms and resolver identity. Keep conditional p50/p95,
success/failure denominators, resource windows and DNS-message/capture-record/byte factors distinct.
Use run-level medians without fitted trends, query pooling, robust tail or confidence claims.
Retain native settings and sources in the readable report rather than implying equivalent budgets.

Bind input publication, renderer/original aggregate source identities, all exported bytes and actual
plotting runtime/font metadata. Use explicit synthetic labels in publication tests and previews;
never turn those inputs into measurement claims. Test optional export on both supported Python
versions in ordinary CI without Docker or native DNS streams.

## Consequences

Final observations can be shared independently of a running application. The optional plotting
stack does not become a native workload requirement. Dependency/lock changes stale plans and
must precede final protocol freezing. Native repeated study execution, revalidated evidence and
result interpretation are still necessary to deliver the proposal's main contribution.
