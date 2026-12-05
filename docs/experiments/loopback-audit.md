# Resolver-local listener and transport audit

This diagnostic addresses Q04 and proposal sections 1/3: isolated execution, comparable conditions
and amplification based on complete packet evidence. It does not run a delegation workload or
measure mitigation cost.

```bash
make lab-prepare RESOLVER=unbound
make lab-audit-loopback RESOLVER=unbound
# Direct command:
uv run --locked dns-lab lab audit-loopback --resolver unbound
# Omit RESOLVER / --resolver for the bundled historical BIND.
```

The resolver runs in Docker `--network none`, with DNS pointing at itself and no published ports.
The diagnostic and capture containers share that inspected network namespace. No authorities run.
This isolates the localhost behavior from bridge routing and external DNS, but is not a full-lab
iterative resolution test. Images must already be prepared; the audit never pulls them.

## What is checked

After readiness the command records the exact resolver/default-profile snapshot, image metadata,
kernel/tool versions and raw `/proc/net/{udp,tcp,udp6,tcp6}`. The interpreted view covers IPv4
port-53 bindings and TCP LISTEN entries, not established TCP sessions. See the kernel's
[proc TCP description](https://docs.kernel.org/networking/proc_net_tcp.html); these diagnostic proc
interfaces are deprecated in favor of tcp_diag. Socket snapshots alone are not reachability proof.

Four unique no-RD A queries probe UDP/TCP at 127.0.0.1 and 127.0.0.89. The .1 queries are positive
controls. A valid DNS REFUSED response establishes a responding listener; it is not a failed audit.
Dig output must match the question and no-RD response. A wrong-source reply is distinguished from
timeout and refusal of the transport connection. Actual DNS bytes/codes remain in raw evidence.

Capture uses `tcpdump -i any --immediate-mode -U -s 0` with IPv4 DNS and ICMP filtering, once inside
the resolver namespace. The [upstream tcpdump manual](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in)
documents any and immediate delivery. Shutdown counters must be complete, nonempty and report zero
kernel drops; absent interface-drop counters remain unknown. Decoded records must match the captured
counter. Each unique UDP request appears exactly once, and replies are correlated by DNS ID/source.
TCP SYN attempts and corresponding handshakes/resets are retained separately.

Received-by-filter is not a loss denominator: these local runs report 32/48 received versus 16/24
captured, with zero kernel drops and exactly one captured copy of each tagged UDP request. Do not
subtract those counters or assume this diagnostic establishes duplicate-free campaign capture on
every interface/topology. The pinned decoder/BPF checks are not a general measurement parser.

## Findings on 2026-12-05

| Pinned selection | IPv4 DNS binding in this namespace | UDP probe to .89 | TCP probe to .89 |
| --- | --- | --- | --- |
| Historical BIND 9.16.6 | 127.0.0.1 | No DNS reply; ICMP port unreachable; dig timeout. | RST / connection refused. |
| BIND 9.18.50 | 127.0.0.1 | Same closed-port evidence. | RST / connection refused. |
| BIND 9.20.31 | 127.0.0.1 | Same closed-port evidence. | RST / connection refused. |
| Unbound 1.26.2 | 0.0.0.0 | REFUSED reply from .1; client rejects unexpected source. | Accepted REFUSED response from .89. |
| Knot worker 6.5.1.dev1+80609f / manager 6.5.1 | 0.0.0.0 | REFUSED reply from .1; client rejects unexpected source. | Accepted REFUSED response from .89. |
| PowerDNS Recursor 5.4.9 | 0.0.0.0 | Accepted REFUSED response from .89. | Accepted REFUSED response from .89. |

These observations apply to the pinned images/rendered configs, this kernel and network-none layout.
They are incoming client/transport diagnostics, not amplification factors, CPU comparisons or proof
that a recursive resolver will send/accept a referral-driven query along the same path.

Unbound's native configured and running `do-not-query-localhost` are both **yes**. The
[official option reference](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html)
explains that this excludes localhost from upstream querying. PowerDNS's raw running
`outgoing.dont_query` is retained; the current lab config explicitly clears it. Other policies and
actual iterative attempts are not fully audited. Incoming socket normalization alone therefore
would not establish comparable attack conditions.

## Evidence and remaining decision

Each invocation writes a fresh `data/smoke/raw/<UTC>-loopback-<id>/` directory. It retains summary/
cleanup state, config and source hashes, native snapshots, image/container inspection JSON, socket
tables, tool/kernel versions, four dig logs, pcap, full transcript, per-probe BPF transcripts and logs.
Unbound/PowerDNS additionally retain `outgoing-policy.txt`. Final run IDs are listed in the local
`.tmp/loopback-validation.json` index; evidence is ignored by Git.

| Selection | Final local run ID |
| --- | --- |
| Historical BIND | `20261205T114029Z-loopback-57ef646ac9` |
| BIND 9.18 | `20261205T114038Z-loopback-45917fcc6b` |
| BIND 9.20 | `20261205T114046Z-loopback-8bca356c05` |
| Unbound | `20261205T114054Z-loopback-47091c466b` |
| Knot | `20261205T114104Z-loopback-4d989089fb` |
| PowerDNS | `20261205T114118Z-loopback-5e3c25f336` |

All six completed and cleaned up. All 24 tagged probes have corroborating wire evidence; incoming
responses/source mismatches and closed-port observations are retained separately. The pinned tool
image reports DiG 9.16.6, tcpdump 4.9.3 and libpcap 1.8.1. Earlier inspection runs are preserved;
the final tool captures stderr version output too, which earlier stdout-only collection omitted.
206 unit tests pass on Python 3.11/3.13, covering parser failures, dropped/ambiguous captures,
wrong-source replies, identifiers, no-RD enforcement, cleanup on failure and stderr-only version output.

Successful completion requires socket/client/wire checks and scoped container cleanup. Any missing,
dropped, ambiguous or inconsistent evidence fails the audit and remains preserved. Log-read failure
does not prevent removal attempts. `any` is limited to the resolver namespace, not the host.

Q04 is diagnosed but not resolved for the campaign. Next establish a controlled common destination
with verified UDP/TCP behavior and actual iterative-path acceptance. A separate lab-owned destination
with a known closed DNS port is a candidate; it would require an explicit wildcard remap, preserved
original-loopback control and disclosure of address-policy/transport changes. No remap or native
localhost-protection override is made here. Full workload/affinity/lifecycle/collector implementation,
Q01/Q02 and pilot calibration remain pending. See [ADR 0010](../decisions/0010-bounded-loopback-audit.md)
and [proposal compliance](../planning/proposal-compliance.md).
