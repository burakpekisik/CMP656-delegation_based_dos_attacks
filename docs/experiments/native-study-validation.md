# Native study dispatch and recovery validation

On 2026-12-06, all26 supported native/DNSSEC capacity cells received new offline analyses from
the same frozen implementation, commit `c20087b`. Original raw archives and rejected attempts
were preserved. The resulting frozen protocol is
`protocol-4e0ee1c51c2bc17f9d0be795`, with26 eligible capacity references and130 required valid
paired study observations. Capacity pilots do not supply those repetitions.

## Controlled interruption

A separate diagnostic registration, `campaign-20261206T112911Z-66c90bb25170`, exercised the actual
study dispatcher. Its first seeded condition was unsigned BIND9.18/default, repetition4.
The coordinator was deliberately killed in its own process group during Compose setup after
owned objects became visible, before measured streams. Unrelated processes were not targeted.
This tests setup interruption; it is not a native mid-stream interruption test.

The registered interrupted raw attempt was `20261206T112923Z-campaign-9a694452db`.
Explicit scoped recovery inspected ownership and removed its containers/network. It published
`20261206T112923Z-campaign-9a694452db-recovery-feceb3b916` and recorded the incomplete attempt
as failed with verified cleanup. Its20 partial raw files remained unchanged after the subsequent
fresh attempt. Missing parent/phase completion was not invented.

## Fresh whole pair

Retrying the same planned pair allocated a different namespace and raw directory:
`20261206T112957Z-campaign-54e502dfa9`. Both phases completed with independent captures,
resource samples, expected-answer checks, bounded delivery/headroom, DNSSEC treatment checks
and bounded quiescence passing. The baseline observed50 valid benign answers from50 inputs;
the loaded phase observed50 from50 benign inputs plus10,000 attack inputs. This is one valid
diagnostic pair, not five repetitions or a mitigation-cost conclusion.

Its study analysis is `20261206T112957Z-campaign-54e502dfa9-analysis-ae6deb8a42`.
Current-source study validity, actual pre-stream kernel binding, immutable raw inventory and native
cleanup all passed before journal credit. The resulting diagnostic aggregate
`campaign-20261206T112911Z-66c90bb25170-aggregate-a9fcacafac` correctly remained incomplete at
1/130 pairs. The report publication
`campaign-20261206T112911Z-66c90bb25170-report-b437003419` exported actual observations as
Markdown and four figure groups in PDF/SVG/PNG with output hashes and runtime provenance.

## Scope and next execution

The main study uses a new registration and excludes diagnostic credit. It still requires130 actual
valid pairs, five per supported native/DNSSEC cell;20 unsupported planned Knot observations stay
visible. Retain rejections, source identity, fresh namespaces and native per-phase reset evidence.
No source/config/lock changes may silently enter a frozen campaign. The local coordinator stops
between whole pairs at the owner's quota checkpoint; the generic research CLI does not inspect
an assistant account. Reopening control preserves its seeded condition order and attempt budget.

The development registration `campaign-20261206T113516Z-ecb8d0e1889b` is also excluded in full
from the final main study. Graphify housekeeping overlapped its first baseline resource interval
(11:35:57.645381–11:36:10.064401 UTC). The observed housekeeping windows were
11:36:00.241958–11:36:01.430020 and11:36:01.730036–11:36:07.626345 UTC. This decision uses
external process timing, not selected performance results. Native policy-valid classifications and
raw/derived files remain unchanged; the registration is retained as a development/control archive.
The active whole pair finished and cleaned up before stopping; two native policy-valid pairs remain
preserved in that excluded registration. The final main registration starts only after housekeeping
is complete, under the same unchanged frozen protocol and source.

The setup-interruption check does not establish native recovery from every possible failure point.
Sampled quiescence, short windows, conditional latency, capture attribution and resource-window
limits remain as documented in the frozen protocol. See [campaign control](campaign-checkpoints.md),
[aggregation](aggregation.md) and [scientific reporting](reporting.md).
