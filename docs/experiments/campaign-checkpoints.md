# Study registration and immutable attempt checkpoints

Campaign control is stored separately from measured raw archives under `data/study/campaigns/`.
Registration verifies a frozen current-source protocol and creates immutable copied protocol files,
two hashed study plans and a combined schedule. It starts no Docker container or DNS stream:

```bash
uv run --locked dns-lab campaign register --protocol <frozen-protocol-directory>
uv run --locked dns-lab campaign status --campaign <campaign-control-directory>
uv run --locked dns-lab campaign run --campaign <campaign-control-directory> --max-attempts 1
uv run --locked dns-lab campaign recover --campaign <campaign-control-directory>
```

The supported matrix has130 planned paired observations at five repetitions:13 native cells in
each of two DNSSEC arms.20 unsupported planned Knot pairs remain explicit. A recorded seed hashes
cell/profile/repetition/rate and DNSSEC arm into a combined interleaved order. Random plan IDs do
not determine condition order. Each unit still executes its baseline immediately before its load;
registration alone does not execute either phase. The explicit `run` command dispatches whole
pairs through the existing native measurement pipeline. A completion manifest binds the copied
protocol, plans, schedule and current source inventory. Changed registration/source/evidence is
rejected, and existing output directories are not overwritten.

## Journal and process ownership

A session holds an exclusive campaign lock plus the existing repository-wide lab lock. Git worktree
metadata resolves the same main-checkout lock across branches/checkouts. Independent controllers
cannot race the shared subnet merely because they have different control directories. Scope stays
within this project's owned lab; unrelated Docker applications are not part of the controller.

Each event is a separate immutable JSON file. Its index, predecessor digest and content digest bind
the registration and complete ordered history. The writer fsyncs a temporary file, atomically
publishes a hard link without overwriting another event, then fsyncs the journal directory. Interrupted
`.part` files remain visible in status and do not become attempts or valid observations. Corrupt,
missing/reordered, changed or foreign events cannot silently advance the journal.

An attempt-start event allocates a fresh full namespace UUID, exact expected raw directory and
original planned pair reference before a future native dispatch. This makes an interrupted attempt
identifiable even if the controller stops before it records an outcome. Resume keeps that planned
pair first. A new retry gets a new namespace/raw directory; it does not overwrite or continue inside
the earlier attempt. An unresolved active attempt requires recovery, and unverified cleanup blocks
another dispatch. Native pair cleanup and independently scoped Docker object absence checks
are required. Explicit `recover` resolves one interrupted/unclean attempt under both locks;
a released process lock does not prove all Docker children stopped.

Rejected attempts retain `invalid`/`failed` classifications and explicit reasons. At most three
attempts may serve one planned pair; exhausting the budget requires diagnosis and never fabricates
one of its five scientific repetitions. Recorded valid outcomes need a completed matching
`study-pair-analysis`, current protocol/campaign/selection/source identity, verified raw inventory
and derived checksum. Existing rate/functional pilot artifacts cannot be credited as valid study
repetitions. Legitimate-client failures will remain measured outcomes inside otherwise valid runs.

Status is journal progress, including interrupted attempts and unpublished files. Final aggregation
still needs to revalidate actual measurement archives. Registration/checkpoints alone neither
complete the campaign nor produce mitigation-cost results. Native dispatch and
campaign-wide kernel equality are described in
[ADR0028](../decisions/0028-native-study-dispatch-and-archived-validity.md).
The first actual prepared sink read binds the campaign's kernel settings before observers start;
every phase must match it and the frozen host/native environment. A raw archive retains the
binding event, protocol snapshot and separate producer/parser identities. Archived classification
does not compare yesterday's experimental recipe to today's configuration.

Use `--stop-file <path>` to request a stop between complete pairs; the default is `STOP` in the
campaign control directory. `--max-attempts` bounds dispatches, including rejected attempts.
Neither mechanism truncates an active baseline/load pair. Source changes still stale a prospective
registration. Legitimate failures are retained; failed pacing/headroom/treatment checks cannot
be silently credited. See [ADR0027](../decisions/0027-immutable-study-registration-and-checkpoints.md).

## Validation

692 tests pass on Python3.11/3.13 with lint/config/package checks. Synthetic control fixtures test
the130-pair/20-unavailable matrix, seed/arm interleaving, fresh retries, interrupted active attempts,
cleanup guards, duplicate controllers, cross-worktree lab locking, three-attempt exhaustion,
partial publication, changed registration/event bytes, stale parser evidence and pilot rejection.
These are control tests and have generated no native study observations.

## Interrupted attempts

Recovery inspects complete Docker IDs and the registered raw phase paths before deleting only
the allocated projects' containers/internal networks. Exact private mounts and native PID namespace
ownership identify signing/affinity helpers. Foreign endpoints, mismatched configuration paths,
unexpected helper images and unverified removal block further dispatch. Archived Compose files
are not executed. Unrelated Docker applications and unattributable helpers remain untouched.

Every recovery publishes a new processed report containing command evidence, cleanup status
and resulting raw hashes. Partial raw files remain partial. An interrupted completed archive goes
through normal offline study classification; incomplete evidence is recorded failed. Finished unclean
attempts receive an immutable cleanup-confirmation event. Status rechecks that publication.
Retries retain their planned condition and receive fresh namespaces. A failed recovery leaves the
unresolved attempt blocking dispatch. Native interruption validation remains pending; see
[ADR0029](../decisions/0029-scoped-interrupted-attempt-recovery.md).
