# ADR 0043: Selection of the PowerDNS 60 s pilot re-run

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
