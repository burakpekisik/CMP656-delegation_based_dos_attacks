# Native sink ICMP parameter evidence

New isolated-sink phases record actual kernel ICMP settings before DNSSEC/cache preparation,
final native cache reset and all measurement observers. A read-only helper runs in the owned sink
container on its assigned CPU. It reads four `/proc/sys/net/ipv4/` files and native identity/clocks;
it sends no DNS request and does not change any sysctl. No extra native control is added inside
the resource or stream observation windows.

| Native parameter | Recorded unit/meaning |
| --- | --- |
| `icmp_ratelimit` | Minimum spacing in milliseconds for covered per-target responses; zero disables this limit. |
| `icmp_ratemask` | Bitmap of ICMP message types covered by the limits. |
| `icmp_msgs_per_sec` | Configured aggregate packets-per-second parameter, with randomized actual allowance. |
| `icmp_msgs_burst` | Configured token-bucket size, with randomized actual allowance. |

The [kernel reference](https://docs.kernel.org/networking/ip-sysctl.html) defines these semantics.
Actual archived reads define the observed configuration. A type-3 mask bit describes destination
unreachable coverage; it does not prove that a particular error was emitted, suppressed or limited.
Configured allowance is not achieved ICMP traffic capacity. Retries, timeouts and capture evidence
remain separate observations, and no guard is disabled to manufacture target traffic.

## Raw identity and timing

Each phase's `sink-kernel/` directory retains exact stdout and a terminal manifest with its hash,
known helper command, actual container/image identity, native Python/kernel versions, hostname,
PID, network/PID namespace inodes, singleton CPU mask and wall/monotonic clocks. Coordinator RPC
brackets independently bound the native read. Missing files, partial native reads, malformed
integers, wrong roles/CPUs/images, changed commands or incompatible clocks are rejected.

Offline reconstruction joins inspected sink/sink-capture namespace sharing, original tool image,
phase placement and exact native output. Monotonic evidence places the helper before the final
native reset, pre-stream activity and actual stream/resource windows. Resource-enabled phases
also cross-check the actual Engine accounting kernel. A client-only phase keeps resource omission
explicit and reports that Engine corroboration as not requested; it does not invent zero resources.

Paired observations must retain the same numeric parameters and kernel, while each phase keeps
its own fresh container/namespace identities. Campaign-wide equality remains an additional
protocol/executor rule. These are pre-stream snapshots rather than continuous kernel-state proof.
Main resource costs exclude these controls, consistent with the existing native activity/DNSSEC
preflight boundary. Older archives keep missing ICMP evidence missing; their reports gain no
fabricated parameter defaults or retroactive kernel checks.

## Local validation

Unit coverage checks exact native reads/units, valid zero values, foreign identity, clock/RPC/order
failures, empty/missing resource evidence, client-only omission, failed native cleanup evidence and
an actual read-only Linux helper without Docker/DNS. The pinned original image's Python **3.6.9**
also executes the helper in a network-none container on CPU12. Its observed kernel is
`6.18.33.2-microsoft-standard-WSL2` with values **1000/6168/1000/50** in the table's order. These
are actual namespace observations and are not copied from documentation defaults.

The first complete paired attempt is retained failed: its baseline kernel proof passes, while
loaded capture-start wall/monotonic offsets differ from later socket/capture offsets by about16.722ms, beyond the
unchanged5ms common-clock bound. This is not a valid whole pair or evidence of a kernel-read bug.
No cause is inferred from unrelated host services. Fresh attempts retain new namespaces and the
same validity bounds. See [ADR0026](../decisions/0026-pre-stream-sink-kernel-observations.md).

A fresh pair, `20261206T063758Z-rate-calibration-a8430f8a6d`, completes both phases, six zero-drop
captures, 100 expected benign answers and 250 observed attack inputs. Offline reconstruction
confirms equal1000/6168/1000/50 parameters and kernel, with each helper before reset and main
resource/stream windows. Delivery, sampled headroom and bounded quiescence pass.632 tests pass
on Python3.11/3.13 with lint/config/package checks. Reanalyzed historical unsigned/signed reports
remain byte-identical; all837 raw files across those three pairs remain unchanged. This does not
complete scientific repetitions or establish continuous kernel state/traffic capacity.
