# ADR 0028: Dispatch registered pairs through the existing native measurement pipeline

- Status: accepted implementation; native campaign validation remains pending
- Date: 2026-12-06

## Context

Proposal section3 requires actual repeated concurrent attack/benign streams, adjacent idle
baselines, cache resets, distinct physical cores and a traceable mitigation-cost comparison.
Registration alone does not execute those measurements. Pilot evidence must remain distinct
from the five study repetitions per supported configuration.

## Decision

Use the existing paired preparation, clean signed-zone preparation, calibrated native streams,
packet/resource collectors and offline analysis for registered study attempts. Allocate the exact
namespace and raw directory before execution. Copy the frozen protocol into each raw archive.
Reject study execution without the registered identity and current frozen protocol.

After native preparation and before observers/streams, bind the first actual sink ICMP settings to
an immutable campaign event. Check both phases and subsequent attempts against that binding,
along with the frozen host, placement and native resolver identity. The binding adds no measured
control traffic. Preserve the native stdout hash and monotonic publication boundary.

Offline study classification checks the archived protocol snapshot against actual archived
observations, independently of today's experimental configuration. Producer and parser source
identities stay separate. Pacing, infrastructure headroom, DNSSEC treatment and bounded
quiescence failures invalidate observations; legitimate-client failures remain study outcomes.
Valid journal credit additionally requires matching analysis/raw hashes and verified native cleanup.

Stop requests and bounded attempt limits take effect between whole pairs. Interrupted active
attempts block subsequent dispatch until explicitly recovered. Scoped orphan recovery remains
a separate development step. Existing registration locks and three-attempt budgets apply.

## Consequences

The native study path shares already validated measurement machinery while keeping pilot and
study storage, classifications and repetitions distinct. Synthetic tests verify dispatch contracts
without generating measurements. No native study campaign has yet been credited. Capacity
coverage, frozen-current-source inputs, repeated observations and independent final aggregation
are still required. Short windows, sampled quiescence and attributable capture subsets retain
their documented limits; this does not establish robust tail latency or physical-wire amplification.
