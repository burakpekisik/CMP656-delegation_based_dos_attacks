# Owned signed measurement pilots

The explicit `owned-signed` arm signs the complete original root/authority workload without adding
or corrupting any diagnostic control. It uses the same bounded delivery, resource and quiescence
pipeline as the unsigned rate pilot:

```bash
make plan EXPERIMENT=delegation-signed-rate-pilot > .tmp/signed-rate-plan.json
make experiment-calibrate PLAN=.tmp/signed-rate-plan.json PAIR_ID=<supported-pair-id>
make experiment-analyze EVIDENCE=<completed-signed-rate-pair-directory>
```

The experiment TOML, plan, original bundle, attempt and phase record `dnssec_policy.mode` explicitly.
The default remains `unsigned`. A policy inconsistent with the hashed configuration, execution
purpose or signed-zone hook is rejected before creating an attempt. The distinct raw kind is
`paired-signed-rate-calibration`; ordinary preflight/exercise commands cannot accidentally execute
a signed plan. This is a pilot path, with the same provisional rate/duration bounds as
[calibration](calibration.md), not a frozen repeated campaign.

## Clean derivation and original inputs

Native NSD canonicalization and the pinned original image's signing tools preserve original record
owners, TTLs and RDATA, all fifty 1,500-NS referrals, and the original query sequence/multiplicity.
Only the child DS and DNSSEC records are added. Both phases serve signed referrals; the baseline
still sends no attack input. Original unsigned bundle hashes remain separate from canonical,
pristine signed and served hashes. The served logical records must equal the pristine verified
signed records. The additional corrupted A213/A214 owner from [dnssec-check](dnssec.md) is prohibited.

The independent analyzer checks the complete signing inventory and pinned image inspection,
native tool/version/command outputs, original canonical records, native pristine verification,
KSK-derived SHA-256 DS records, root anchor and complete referral structure. Private signing keys
stay outside native config mounts. Signature validity is evaluated at archived probe/stream times;
an archive does not become invalid simply because it is analyzed after signature expiration.

## Native treatment and observing controls

Every newly executed phase records native DNSSEC mode evidence outside measurement windows.
BIND uses canonical `named-checkconf -p -x` output, not a full running-state dump. Unbound retains
configured and live module chains and configured anchor paths. Knot retains manager configuration
and the actual worker's complete root-anchor summary over its numeric control socket, including
peer-credential/PID association. PowerDNS retains running validation mode plus complete positive
and negative trust-anchor lists. Its pinned `get-parameter` reply uses nested YAML. Knot can promote
the configured root DS to its validated root DNSKEY; that native KSK must rederive the exact owned
SHA-256 DS. A foreign/extra/negative anchor is not accepted as the owned root. Initial parser
attempts that assumed a PowerDNS assignment line or a permanent Knot DS summary failed before
streams; their original raw evidence remains retained.

Signed phases also retain a native DO query with AD/CD unset for the original A207 sentinel. The
reply requires native AD, the associated question/ID/tuple, positive TTL, expected A content and
RRSIG. This is an authenticated functional preflight, not a client-latency observation or independent
offline cryptographic verification of a captured response. Its raw wire, clocks and singleton CPU
are retained. The separate functional diagnostic remains the evidence for bogus rejection and
bounded distinct-name NSEC reuse; those controls are not added to measurement windows.

Coordinator monotonic brackets prove that native mode/anchor reads and the observing positive
query precede the final native cache reset and the pre-stream native activity observation. Signed
preflight therefore does not leave its own observing query as a warm measurement sentinel. A
reset acknowledgement or sampled idle state does not establish all future/background drain.

The offline analyzer joins these controls with actual container/native metadata, original bundle
hashes, capture-backed input/client evidence, resources, delivery/headroom and bounded quiescence.
Historical archives lacking a DNSSEC policy keep it missing; the analyzer does not retrofit new
native checks or a validating treatment onto old evidence. Old experiment source inventories and
the current parser's checked source identity remain distinct.

These configurations preserve the native query/localhost safeguards and the explicit isolated
sink. PowerDNS `validate` is a controlled treatment rather than its `process` factory mode. A signed
pilot does not by itself establish mitigation effectiveness, aggressive-cache protection against
the workload, comparable native knob semantics or campaign validity. Per-profile calibration,
Q03/Q04/Q05 interpretation and actual five-or-more repeated cost comparisons remain necessary.

See [ADR 0024](../decisions/0024-clean-signed-rate-pilots.md).

## Local validation on 2026-12-06

574 tests pass on Python 3.11/3.13 with lint/config/package checks. Five default 25-QPS signed
pairs complete ten phases and thirty zero-drop pcaps, with 500 expected benign answers and 1,250
observed attack inputs. Every phase passes explicit delivery, provisional sampled infrastructure
headroom and captured bounded quiescence. Signing/native/clock/identity reconstruction and a
separate byte inventory check leave 1,764 raw files unchanged. The failed initial PowerDNS/Knot
format checks remain failed and ran no original streams. These checks do not complete scientific
repetitions, higher-rate calibration or native profile sweeps.

Five fresh unsigned default regression pairs independently pass the new native mode/policy checks,
delivery, provisional headroom and bounded quiescence. Their ten phases/thirty pcaps retain another
500 expected benign answers and 1,250 attack inputs; all 1,163 raw files remain unchanged. Unsigned
served zones still match original bundle bytes, with no signing derivation or validating treatment.

| Selection | Completed raw pair under `data/pilot/raw/` |
| --- | --- |
| bind-9.20 | `20261206T052744Z-signed-rate-calibration-3f4f6fb408` |
| bind-9.18 | `20261206T053117Z-signed-rate-calibration-b2e608a4ba` |
| unbound | `20261206T053435Z-signed-rate-calibration-cc2a8558d3` |
| powerdns | `20261206T054116Z-signed-rate-calibration-001b69b1c1` |
| knot-6 | `20261206T054440Z-signed-rate-calibration-a0ea1bfc12` |
