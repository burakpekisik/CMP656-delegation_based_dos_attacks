# ADR 0015: Require client-wire and native completion proof for benign success

Status: accepted for implementation on 2026-12-05 under the owner's continuation authorization.

## Context

The proposal's central result is benign-client success/latency under attack relative to idle.
Dnsperf completion/NOERROR alone cannot establish expected answer content, while resolver capture
alone measures a different network boundary. Resource sampling can also fail independently of a
client-parsing component check. Native setup timing must tolerate delayed coordinator publication.

## Decision

Capture the low-rate client endpoint within its existing CPU/container, recording its additional
measurement overhead. Use locked dnspython for strict DNS-wire decoding and retain the native
original dnsperf generator. Reconcile input order, tuple/ID/question, deadline, expected A212 content
and application completions. Preserve distinct legitimate failures and invalid/missing evidence.
Report valid-answer median/sample latency; leave tail quantiles and campaign validity unset/false.

Hash dependency configuration/lock alongside source and lab inputs. Replace the stale absolute
readiness-relative start with one atomic release plus per-worker local lead and strict observed
start/overlap bounds. Use inspected IDs for native exec and confirm cancellation for every attempted
worker. Separate metadata setup from measured-sample deadlines and retain host/accounting provenance.

Keep resource-enabled exercise strict, and add a distinctly labeled client-only component check
that records resource omission explicitly. Never substitute its missing metrics with zero or count
it as a valid full study run. The [client validation guide](../experiments/client-metrics.md) records
rules, observed startup/API failures and remaining campaign requirements.
