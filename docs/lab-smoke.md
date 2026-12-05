# Dnssim compatibility check

This is a bounded benign-only integration check, separate from the research experiment campaign.
It extends the original lab without compiling another BIND or implementing another DNS server.
The original bundled BIND remains the default. [Native BIND 9.18/9.20 adapters](resolvers/bind.md)
can now select a separate image with native profiles, readiness and verified cache reset.
[Unbound support](resolvers/unbound.md) uses the same lab lifecycle and its own cache proof.
[Knot Resolver 6](resolvers/knot.md) has default-profile support and native counter-based cache evidence;
its tight/relaxed query-budget profiles are not yet verified.
[PowerDNS Recursor](resolvers/powerdns.md) supports three native query-budget profiles with active
parameter/default snapshots and record/packet-cache reset evidence.

## Run locally

Requirements: working Docker daemon and Compose, linux/amd64-compatible container execution, Git,
uv and a project checkout. `lab prepare` downloads the digest-pinned image (approximately 702 MB
compressed at initial inspection) and checks out the pinned upstream source without submodules.
Preparation refuses to overwrite an existing modified or differently pinned checkout.

```bash
make setup
make lab-prepare
make lab-smoke
```

The smoke prints a JSON evidence path. It refuses a subnet overlapping an existing Docker network,
then starts root, authority, resolver, client and packet-capture services on a private internal network.
It publishes no DNS port. All service/system DNS configuration points locally; BIND's explicit root
hints refer only to the lab root. Source/image fetching happens before this execution phase.

The client asks `firewall.home.lan A`. Success requires NOERROR, recursive service and the exact
upstream benign answer `127.0.0.207`. A packet transcript must also show the resolver querying both
the root and the authoritative server. A fresh resolver container supplies an empty initial cache.

Each run has a unique Compose project and artifact folder under `data/smoke/raw/<run-id>/`:

| Artifact | Purpose |
| --- | --- |
| `summary.json` | Run status, cleanup status, timestamps, upstream pins and source/input hashes. |
| `config/` | Adapted original zone files, native service configs and root hints. |
| `compose.resolved.json`, `network.json` | Effective Compose settings and observed internal network. |
| `dig.txt`, `lookup-attempts.txt` | Accepted lookup and readiness/lookup attempts. |
| `evidence/dns.pcap`, `packets.txt` | Resolver-network traffic and a numeric packet transcript. |
| `*-version.txt` | Actual BIND, NSD, dnsperf and tcpdump tool output. |
| `containers.log`, `cleanup.log` | Service diagnostics and project-scoped cleanup evidence. |

The command removes its own containers/network on success or failure. It preserves run files and
cached images/upstream source. A cleanup failure is recorded and reported as command failure;
ordinary shell/process termination cannot guarantee cleanup after a host crash or SIGKILL.
If needed, use the exact `compose_project` in that run's summary to inspect remaining resources.

## Verified result on 2026-12-05

Run `20261205T065718Z-d7b44006` completed successfully and recorded successful cleanup.
The image reports BIND **9.16.6** and NSD **4.5.1**. The client received `127.0.0.207`, while the
capture showed resolver `172.30.56.4` querying root `172.30.56.2` and authority `172.30.56.3`.
The internal network and all containers belonging to that run were removed. The evidence is local
and ignored by Git; a fresh checkout can generate its own evidence using the commands above.

This validates topology, provenance and cleanup, not mitigation efficacy or research latency.
No attack workload, CPU affinity, resource measurement, research comparison or five-repetition
campaign is implemented by this command. Native adapters can check individual functional profiles;
the historical run above does not exercise those profiles.

## Sources and follow-up

The [original dnssim README](https://github.com/ShaniBenAtya/dnssim) describes the single-container
lab. The topology uses [Compose's internal network setting](https://docs.docker.com/reference/compose-file/networks/#internal).
The pinned revision and image are in `configs/upstream.toml`; the architectural decision is
[ADR 0003](decisions/0003-dnssim-smoke-topology.md). Native BIND support is now implemented in
[ADR 0004](decisions/0004-native-bind-adapters.md); Unbound and the shared native contract are in
[ADR 0005](decisions/0005-unbound-and-native-adapter-contract.md); Knot's default capability is in
[ADR 0006](decisions/0006-knot-manager-and-capabilities.md); PowerDNS's native evidence is in
[ADR 0007](decisions/0007-powerdns-native-evidence.md). Next: the [open protocol decisions](open-questions.md),
then the common run engine and calibrated controlled workloads.
