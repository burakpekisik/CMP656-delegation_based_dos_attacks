# ADR 0030: Summarize paired scientific runs without pooling queries into repetitions

- Status: accepted implementation; native campaign results remain pending
- Date: 2026-12-06

## Context

Proposal section3 prioritizes legitimate-client success/latency costs alongside amplification and
resolver resources, relative to idle baselines, with at least five repetitions per configuration.
Short windows can contain failed clients or too few successful samples for meaningful tails.

## Decision

Publish offline JSON/CSV summaries in new processed storage with a completion manifest last.
Verify immutable registration, journal, original credited reports, actual raw inventories, current
parser identity and campaign-wide kernel bindings. Retain explicit reanalysis provenance when a
new parser needs new derived reports. Archived reading does not authorize new native dispatch.

Use baseline/load pairs as the scientific replication unit. Preserve every attempt classification,
unsupported profile and missing repetition. Require all five distinct valid repetitions per supported
cell before a campaign-complete claim. Summarize per-run metrics and paired differences with
equal run weight, medians, ranges and visible missing values; never pool queries as repetitions.

Report validated expected-answer success against all benign inputs together with failure categories.
Use conditional successful-client nearest-rank p50 and descriptive p95 only with at least 20 valid
samples per phase. Leave missing latency missing, and estimate no p99. Preserve main observation
resource duration, common-send CPU coverage and sampled-memory semantics separately. Keep
DNS messages, captured packets, IPv4 bytes and unknown/shared attribution distinct.

## Consequences

Incomplete campaigns can produce useful progress artifacts without inventing measurements or
completion. Source/data changes require explicit fresh derived evidence. The output preserves
the proposal's mitigation-cost denominator and pairing, while disclosing short-window, sampled
quiescence, default-only Knot and native guard limits. Scientific plotting and actual repeated
campaign execution remain necessary to deliver the final study.
