# Windowed amplification analysis

Completed bounded `exercise` and `client-check` pairs can be analyzed without Docker or DNS traffic:

```bash
make experiment-analyze EVIDENCE=data/pilot/raw/<completed-pair>
# Optional new destination, always below pilot processed storage:
uv run --locked dns-lab experiment analyze --evidence <raw-pair> \
  --output data/pilot/processed/<new-analysis>
```

The command supports the explicit isolated-sink pilot treatment. It creates a fresh directory with
`analysis.json` and a completion `manifest.json`, published last. It rejects existing destinations,
raw/output overlap, incomplete pairs, inconsistent identities, missing captures, changed hashes,
nonzero drop counters and mismatched native/PCAP counts. Failed publication never has a completed
manifest. Historical experiment code/config hashes are retained rather than compared to a newer
checkout. Actual analysis source hashes and Python/dnspython versions identify the parser used.
Every regular raw file is inventoried and rechecked, including native proofs not parsed for metrics.
The analyzer does not modify raw artifacts or upgrade their original validity classification.

## Input, query and transport definitions

The denominator is attack UDP queries actually observed entering the resolver from the distinct
attack generator. Their full questions must match the immutable file prefix and native sent count.
Configured QPS times duration is not substituted for delivered input. Independent client/resolver
benign datagrams also reconcile. Baselines have no attack input and null expansion factors.

| Output | Numerator and boundary |
| --- | --- |
| Tagged upstream query expansion | Attack-tagged DNS requests from resolver to root, authority and sink, divided by observed attack input queries. UDP requests and reconstructed TCP messages are counted separately by role. |
| Tagged target query expansion | The sink subset, with resolver/sink UDP tuple/ID/full-question multisets corroborated. A mismatch makes this factor null. Observations at the two capture points are never added. |
| Capture outgoing packet expansion | Resolver-to-upstream tagged IPv4 capture records divided by incoming attack records. UDP requests and all outgoing packets on attributable TCP connections are included. |
| Capture outgoing byte expansion | The same outgoing records' IPv4 lengths divided by incoming attack IPv4 lengths. Link headers and incoming upstream responses are excluded. |

UDP retries remain separate requests. TCP requests use the two-octet DNS length prefix described in
[RFC 7766 section 8](https://www.rfc-editor.org/rfc/rfc7766#section-8), over the sequence-space stream
specified by [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293). Split prefixes, segmentation,
out-of-order delivery, pipelining, overlapping identical retransmissions, sequence wrap and connection
reuse are handled. Retransmitted bytes do not become additional DNS requests. Conflicting bytes,
invalid framing and an excessive reconstruction budget fail analysis. Missing SYN, gaps or partial
requests remain explicit coverage issues; complete earlier requests form only a lower bound.
Only request directions are reconstructed: an aborted large response is not mistaken for a request gap.

TCP transport attribution requires one fully observed query namespace on the connection. It includes
outgoing SYN/ACK/FIN/RST and data retransmissions on that connection. Shared, unknown or incomplete
connections retain unattributed packet/byte counts; their complete DNS requests can still be scoped
individually. Benign and attack labels include both query-owner tokens and attack NS target TLDs.
Shared root priming and other untagged work remain separate rather than assigned to the attack.

## Scope and limitations

These are tagged subsets within the recorded observation window. Native outstanding-work drain is
not verified, so work after capture shutdown is missing. Outgoing IPv4 fragments make request
coverage partial; fragment reassembly is not implemented. Sink corroboration currently covers UDP
requests, not TCP streams. Native guards remain intact, and a complete empty sink can be a true zero.

Large captured IPv4 records exceeding 1,500 bytes occur in the real archives. Packet counts describe
the kernel capture point; physical-wire equivalence, interface MTU and offload effects are not
established. This definition cannot yet be compared directly with historical physical packet factors.
Coverage issues, untagged work, unattributed transport and the observation boundary stay visible.

The report also recomputes validated benign success/latency and available per-role resources, with
descriptive paired success/median differences. Client-only resource omission stays `not-requested`.
The [wire delivery check](delivery.md) adds pacing/clock/common-window evidence independently of
analysis completion. Invalid pacing remains visible through `bounded_delivery_valid=false`.
These short default-profile pairs do not estimate mitigation cost, tail latency, calibrated capacity
or variation across repeated study runs. `campaign_valid` stays false. Q01/Q02/Q03/Q04/Q05 remain open.

## Validation

346 tests pass on Python 3.11/3.13, including framing/retransmission/gap cases, namespace and denominator
checks, mixed-flow transport, missing sink corroboration, archived configuration independence,
raw mutation/inventory changes, invalid inputs and publication boundaries. Lint/config/package checks
pass. Seven existing pairs (five client-only, two resource-enabled) supply fourteen phases and
forty-two complete zero-drop captures. Every loaded phase has six observed attack inputs and every
phase has three valid application-confirmed benign answers. Source/raw/output digests and independent
capture counts are audited without changing the archives. These are component checks, not seven
campaign repetitions. See [client evidence](client-metrics.md), [resource integration](observations.md)
and [ADR 0016](../decisions/0016-windowed-offline-amplification.md).

## Loaded parser source identity

The package snapshots its Python source inventory before importing measurement/analysis modules.
Plan validation and offline analysis reject edits, additions or removals since that import; analysis
rechecks the inventory before constructing a completed publication. Use a fresh interpreter after
source edits. Historical experiment hashes remain separate: an older immutable archive can still
be analyzed by a fresh current parser. The derived manifest records the package-import verification
explicitly. Publication-time file hashes alone cannot identify an earlier imported implementation.

480 tests pass on Python 3.11/3.13. Isolated interpreter tests cover edit/add/remove, a source change
during analysis, changed producers before plan IO and acceptance after a fresh import. Nineteen
existing runtime/rate pairs produce identical reports; 6,070 raw files remain unchanged. The initial
Unbound 500-QPS derived artifact `20261206T010025Z-rate-calibration-5e0445fa1f-analysis-84a714a223`
is excluded from accepted code provenance because it straddled an import/edit boundary. Its files
remain untouched; the immutable review under
`data/pilot/processed/source-provenance-review-20261206-20e25cba/` links replacement analyses.
No new DNS traffic or campaign claim is introduced.
