# Finite study continuation

The standalone controller preserves the frozen native measurement engine and source identity:

```bash
uv run --locked --group report python scripts/continue_study.py \
  --master data/study/campaigns/<new-study-continuation-id> \
  --predecessor data/study/campaigns/<incomplete-main-registration> \
  --protocol data/study/processed/<frozen-protocol-id>
```

Resume by supplying the same existing `--master` directory. Its immutable plan records the script
hash, predecessor, measurement protocol,44 existing valid pairs, native kernel conditions and
finite operational budget before any supplemental DNS traffic. Source changes are rejected.

The original registration and every attempt stay unchanged. Up to two additional native batches
complete the missing suffix of the original seeded schedule. Each new native planned pair keeps
the three-attempt cap, with at most nine attempts across the entire finite study. The controller
uses the existing native journal's active-event allocation under its exclusive session lock and
then calls the unchanged registered native executor and outcome validators.

The final study joins130 distinct scientific repetitions from verified native aggregates. Each native
registration remains accurately classified as complete or incomplete. The combined report
explicitly discloses its multiple registrations and prospective operational amendment. Raw files,
parser/producer identities, all rejected attempts and separate native kernel bindings remain visible.
No metric threshold, resolver setting or scientific replication requirement is relaxed.

This changes operational retry planning after observed infrastructure failures. It is not evidence
that rejected conditions were harmless or random; interpretation remains conditional on admission.
See [ADR0032](../decisions/0032-finite-study-continuation-batches.md).
