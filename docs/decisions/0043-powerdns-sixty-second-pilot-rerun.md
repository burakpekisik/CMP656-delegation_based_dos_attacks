# ADR 0043: Pilot re-run selection (first case: PowerDNS 60 s; full audit linked)

- Status: accepted record (2026-12-07), written after the event
- Related: [ADR 0038](0038-sixty-second-multi-pass-sensitivity-arm.md), [ADR 0017](0017-bounded-wire-delivery.md), [ADR 0021](0021-explicit-rate-calibration.md), [ADR 0025](0025-evidence-bound-short-window-protocol.md)

## Context

The 60 s capacity pilot for PowerDNS default produced a loaded phase whose delivery check was invalid: the fixed 10 ms pacing
tolerance was exceeded once (13.5 ms schedule error), archive `20261207T080219Z-rate-calibration-0a26c15798`; its baseline phase passed
and quiescence passed. The same cell was run again and passed delivery, headroom and quiescence in both phases
(`20261207T084340Z-rate-calibration-270bcc57bc`). The protocol builder accepts only evidence marked eligible, so one passing pilot per cell is needed
before freezing the arm.

## Decision

- Re-running a capacity pilot after an infrastructure admission failure is allowed because the criterion (wire pacing,
  ADR 0017) is independent of the measured outcomes (benign success and latency, amplification, resolver cost). The tolerance
  was not relaxed. The retained pilot directory also holds repeated runs of other cells from earlier rounds (failed first attempts on a served-referral
  count and a benign-readiness wait, fixed before the arm's pilots, see the 60 s results section); this ADR records only the PowerDNS default pacing re-run
  and does not audit those other rounds.
- Both archives are retained, the failed one with its invalid delivery status; only the passing analysis is bound into the protocol.
- A pilot is not a campaign repetition. Campaign attempts keep the three-attempt cap per planned pair (ADR 0027, 0032).

## Limits

The choice of the passing run as protocol evidence is a selection on infrastructure validity, disclosed here and in the 60 s results
section. The recorded evidence does not show a cause for the single 13.5 ms excursion; none is claimed.

## Amendment 2026-12-07: full audit of all frozen protocols

The PowerDNS case above was the first one found. At the reviewer's request every frozen protocol was audited
([pilot selection audit](../results/pilot-selection-audit.md), `scripts/pilot_selection_audit.py`, with a JSON copy). It lists, for every cell, the selected
analysis and every other pilot for the same arm, rate, window and target treatment with its outcome. Findings, stated without softening:

- Passing re-runs were selected after failed or invalid attempts in the 60 s arm (all 13 cells), the BIND 9.16 arm (3 cells), the Knot
  source arm (1 cell) and the main study (PowerDNS owned-signed default). The non-passing attempts failed setup, harness or infrastructure
  gates, not measurement outcomes; no tolerance or threshold was changed.
- 18 cells (10 in the 60 s arm, 6 in knot-src, 2 in the main study) were bound to a later valid pilot while an earlier valid pilot existed. In
  every one the two used different analyzer source versions, which suggests the re-run was made for the analyzer-identity eligibility rule
  (inferred; the protocol builder would also have allowed re-analysis of the old raw evidence). The rule choosing among valid pilots was
  not written down, and the pilot metrics were visible when the choice was made, so an outcome-driven choice cannot be excluded from the
  repository evidence; this is a disclosed limitation. The campaign repetitions themselves do not depend on the pilot choice.
- The original-loopback and Hickory protocols had no alternative pilots for their cells.
