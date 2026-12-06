# ADR 0026: Observe sink ICMP parameters before measurement windows

- Status: accepted metadata and observation-boundary refinement
- Date: 2026-12-06

## Context

The isolated closed-DNS sink is an explicit target refinement. Its kernel error-response limits can
affect retries and resolver work. Earlier path diagnostics retained ICMP settings, while the common
capacity runner omitted per-phase observations. ADR0025 requires actual campaign defaults and
paired/campaign equality. Missing historical metadata cannot be retroactively inferred.

## Decision

Use a bounded read-only helper inside the actual sink before all measurement observers and the
final native cache reset. Preserve original file text, units, image/container identity, native
runtime/kernel/namespace/CPU identities and native/coordinator clock brackets. Verify exact raw
evidence offline, including actual measurement cutoffs and inspected capture namespace sharing.

Keep resource-enabled kernel corroboration separate from client-only omission. Compare numeric
settings and kernel across paired phases; fresh namespace/PID identities remain distinct. Require
campaign-wide consistency in the later executor. Do not modify sysctls or execute archived helpers
during analysis. Copy returned metadata dictionaries so caller edits cannot alter source-stable
units or protocol boundaries for subsequent observations.

## Consequences

New phases gain explicit sink configuration evidence without control-process CPU inside main
resource windows. Old archives retain missing evidence. These snapshots do not establish continuous
state or achieved ICMP capacity; captures, pacing, resources and quiescence retain their separate
validity gates. Clock-invalid attempts remain failed even when their kernel metadata is valid.
