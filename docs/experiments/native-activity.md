# Native activity snapshots

Paired preflight, bounded exercise and client checks now retain native activity evidence after the
last observing cache reset, before any measured streams/captures/resources start. Activity modes
also retain another snapshot after their collectors stop. Existing commands remain the entry points;
no new traffic generator, DNS control probe or native protection override is introduced.

Each phase stores `activity-before/` and, when streams ran, `activity-after/`. Their manifests include
native selection, individual commands, immutable output hashes, coordinator wall/monotonic RPC
brackets, gauges and terminal status. Native sampling occurs somewhere within each command interval;
the coordinator timestamps are not exact native sample instants. Incomplete/ambiguous counters or
failed commands fail the phase, preserve attempted commands and still invoke enclosing lab cleanup.

## Native definitions

| Selection | Actual observations | Boundary |
| --- | --- | --- |
| BIND 9.18 | `rndc status` recursive clients; complete `rndc recursing` dump and active per-domain fetch counts. | Domain counters include native active counts separately from allowed/spilled fields. |
| BIND 9.20 | Recursive clients; complete fetch-context dump, contexts not done and each context's current query count. | This newer dump differs from 9.18; it is not parsed as the older per-domain format. |
| Unbound | `stats_noreset`: thread0 and total `requestlist.current.all`, `.user`, `.replies`. | All request states include internal queries; user states and waiting reply addresses differ. Complete single-thread coverage and matching totals are required. |
| Knot 6 | Native worker `worker.stats().concurrent` and PID through its local control socket. | Manager's existing lazy `metrics` response does not expose this worker gauge. No metrics/protection configuration is changed. |
| PowerDNS | Separate `rec_control get concurrent-queries` and `get taskqueue-size`. | Concurrent MThreads and queued background tasks are separate, sequential observations. |

BIND dumps must cover the observed default and built-in `_bind` views without duplicates and have a
complete footer; unknown views/rows fail rather than become zero. Each view is parsed separately
and its active values are included in the totals. Its native `/tmp/named.recursing` file is read after every dump and copied to a
new raw output before any later dump. This ephemeral working file is distinct from immutable evidence.
The status and dump are separate native instants and need not be numerically identical.

Knot's helper checks the live single-worker configuration and uses its native rundir (pinned schema
default `/run/knot-resolver`). It requires exactly one numeric worker socket under `control/`, uses
the native four-byte binary framing and evaluates only `worker.pid` and `worker.stats().concurrent`.
The reported worker PID must match Linux Unix-socket peer credentials. Reply lengths, partial reads
and deadlines are bounded. A missing socket/gauge cannot become an idle result. The initial hardcoded
socket-path failure is retained as failed preparation with completed cleanup; discovery now uses the
actual runtime directory and numeric instance, not standalone converter CWD or manager display labels.
An earlier BIND preparation also remains failed/cleaned: the first parser rejected its native
built-in `_bind` view. The regression now requires separate view coverage instead of dropping it.

## Interpretation and measurement overhead

`observed_all_gauges_zero` means just that the recorded native gauges were zero at those snapshots.
Every result still says `outstanding_work_drain=not-verified`. A before/after sample is not a stable
idle interval, complete kernel/socket queue proof, absence of all background work or proof that no
new retries can occur. Nonzero gauges remain visible rather than forcing a cache flush or altering
native guards. Complete post-load drain still needs a bounded repeated-state protocol and capture
coverage of that protocol's endpoint.

These control processes execute in the resolver container. Placing them before capture/resource
activation and after collector shutdown avoids silently adding their CPU to measured resolver cost.
Post-collection gauges cannot establish resolver state at the earlier last captured packet. Moving
future polling into an active measurement window must record that overhead and preserve distinct
resource/send/drain windows.

## Source evidence and validation

Native code references are pinned separately from actual image/binary records:

| Reference source | Immutable revision |
| --- | --- |
| [BIND 9.18 fetch counters](https://github.com/isc-projects/bind9/blob/ad1a84a99f853f5194ec0afc52a152f2b9579074/lib/dns/resolver.c) | `ad1a84a99f853f5194ec0afc52a152f2b9579074` |
| [BIND 9.20 fetch contexts](https://github.com/isc-projects/bind9/blob/485b4d8cb2dcb36c6a6dccd38f97b5919708dc50/lib/dns/resolver.c) | `485b4d8cb2dcb36c6a6dccd38f97b5919708dc50` |
| [Unbound mesh statistics](https://github.com/NLnetLabs/unbound/blob/f0cd7067d950921427c91ade4ecf060e944f88eb/daemon/stats.c) | `f0cd7067d950921427c91ade4ecf060e944f88eb` |
| [Knot 6.5.1 worker binding](https://github.com/CZ-NIC/knot-resolver/blob/dc7030fd6bf93e22feb52f8956477f8c55626441/daemon/bindings/worker.c) | `dc7030fd6bf93e22feb52f8956477f8c55626441` |
| [PowerDNS 5.4.9 concurrent query counter](https://github.com/PowerDNS/pdns/blob/7a3f05221f9fccdaa70fd1c495653841c7977f55/pdns/recursordist/rec_channel_rec.cc) | `7a3f05221f9fccdaa70fd1c495653841c7977f55` |

The Knot release reference is not a proven exact source match for the image's suffixed worker
`6.5.1.dev1+80609f`; its abbreviated suffix did not resolve in the inspected GitHub mirror, and the
image labels contain no revision. Actual binary identity, native replies and manager 6.5.1 stay
separate. This provenance limitation remains relevant to Q03's version freeze.

Unit tests cover distinct BIND formats, complete Unbound worker/total evidence, missing/negative/
ambiguous gauges, failed command retention, no-overwrite behavior, native worker identity and actual
Unix-socket framing with split/truncated/oversized replies. They run no DNS or Docker. See
[ADR 0018](../decisions/0018-native-activity-snapshots.md) and
[proposal compliance](../planning/proposal-compliance.md) for validation scope and remaining work.

383 tests pass on Python 3.11/3.13 with lint/config/package checks. Five new default-profile client-only
pairs complete ten phases, twenty native snapshots, forty-four recorded native commands, thirty
complete zero-drop pcaps and thirty valid expected benign answers. All native gauges are zero at
the recorded before/after instants. Raw native outputs are reparsed; command hashes, source/input
hashes, collector boundary ordering, Knot native/peer/affinity PID association and scoped cleanup
are audited. Offline packet analysis also passes bounded delivery. Resources remain explicitly
not requested for these component checks; the two earlier full-resource pairs remain separate.
Neither snapshot zeros nor successful low-rate checks establish complete drain or campaign validity.

Final evidence under `data/pilot/raw/`:

| Selection | Client-check pair |
| --- | --- |
| BIND 9.18 | `20261205T182643Z-client-check-f4229368a8` |
| Knot 6 | `20261205T182723Z-client-check-22cce29f86` |
| Unbound | `20261205T182812Z-client-check-2234205b31` |
| PowerDNS | `20261205T182855Z-client-check-3fe5fe3988` |
| BIND 9.20 | `20261205T182938Z-client-check-94768b20cf` |

The failed preparations `20261205T182038Z-preflight-c5ed95b948` and
`20261205T182431Z-client-check-d8d331fddd` preserve the earlier socket/view errors and cleanup;
their loaded phases never started. They are not resolver-protection results.
