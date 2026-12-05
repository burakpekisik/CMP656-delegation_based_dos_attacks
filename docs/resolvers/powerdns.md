# PowerDNS Recursor support

## Binary and packaging provenance

The [pinned spec](../../configs/resolvers/powerdns.toml) selects PowerDNS Recursor **5.4.9** on
linux/amd64 from the official [powerdns/pdns-recursor-54 image](https://hub.docker.com/r/powerdns/pdns-recursor-54).
The inspected tag is pinned by digest. `rec_control version` must match the exact running release;
`pdns_recursor --version` also records compiler, features and build configuration in each run.
This binary reports clang 19.1.7 and thin LTO. Image metadata and build output are evidence, not a
reproducible-build attestation. The adapter preserves the image's non-root `pdns` process user.

## Native profiles

| Profile | `outgoing.max_qperq` | Source |
| --- | --- | --- |
| default | 50 in this binary | Unset in rendered configuration; observed active and binary-default values. |
| tightened | 25 | Explicit native override. |
| relaxed | 200 | Explicit native override. |

This is PowerDNS's maximum outgoing queries for a client query, not an assertion of equivalent
semantics to BIND or Unbound. Values are provisional until pilot calibration. See the
[native settings reference](https://docs.powerdns.com/recursor/yamlsettings.html#outgoing-max-qperq).
Other observed defaults are `outgoing.max_bytesperq=100000`, `recursor.max_recursion_depth=16`
and `recursor.max_total_msec=7000`. The adapter records their native names and rejects unexpected
active/default differences or a profile pair that fails to bracket the observed default.

```bash
make setup
make check
make lab-prepare RESOLVER=powerdns
make lab-smoke RESOLVER=powerdns PROFILE=default
make lab-smoke RESOLVER=powerdns PROFILE=tightened
make lab-smoke RESOLVER=powerdns PROFILE=relaxed
```

The direct command is `uv run --locked dns-lab lab smoke --resolver powerdns --profile default`.
Preparation fetches artifacts separately from the isolated execution phase.

## Configuration, readiness and cache evidence

The adapter renders JSON-compatible YAML in `config/powerdns/recursor.yml`, checks it with
`pdns_recursor --config=check` and uses a container-private control socket under `/tmp`.
`rec_control ping` must acknowledge the recursive worker, TCP worker and task thread. Active values
come from `get-parameter`; native defaults come from `get-default-parameter`. Both raw outputs are
preserved before interpretation. The [control manual](https://docs.powerdns.com/recursor/manpages/rec_control.1.html)
documents these commands and native cache operations.

Lab choices are explicit: one recursive worker, one TCP worker, IPv4, local root hints, no CPU affinity,
disabled security polling, and DNSSEC validation off for unsigned zones. `outgoing.dont_query=[]`
allows the private lab authorities that the normal private-address denylist would exclude. The Docker
network remains internal, exposes no ports and uses only lab-owned DNS servers. Default denotes the
swept setting; these choices do not constitute a factory-default or DNSSEC-validation baseline.

After the expected recursive answer, `dump-cache - r` must contain the sentinel RRset with a positive
**remaining TTL**. The original TTL is a separate earlier column and cannot establish liveness.
All native shard headers, the footer and final dump acknowledgment must be present. Truncated dumps
cannot prove cache absence. `wipe-cache .$` clears the root subtree through the native control API;
the argument is passed directly without a shell. A subsequent complete dump must have no live
sentinel, and `packetcache-entries` must be zero. A successful recursive refill and resolver-to-root/
authority packet evidence are also required. See the upstream
[cache management explanation](https://docs.powerdns.com/recursor/running.html#cache-management).

This verifies removal of the known cached answer, an empty packet cache and successful native reset.
It does not inspect every internal structure or drain outstanding requests. The run engine must handle
those lifecycle conditions before measured experiments.

## Local validation on 2026-12-05

| Check | Profile | Run ID |
| --- | --- | --- |
| PowerDNS Recursor 5.4.9 | default | `20261205T075619Z-807cdd4d` |
| PowerDNS Recursor 5.4.9 | tightened | `20261205T075627Z-c061659c` |
| PowerDNS Recursor 5.4.9 | relaxed | `20261205T075637Z-41eb09eb` |
| BIND 9.18.50 regression | default | `20261205T075645Z-42145df9` |
| BIND 9.20.31 regression | default | `20261205T075652Z-c8476458` |
| Unbound 1.26.2 regression | default | `20261205T075658Z-75809e6a` |
| Knot Resolver 6 regression | default | `20261205T075707Z-8d6afb44` |
| Historical dnssim BIND regression | default | `20261205T075722Z-f8b132c8` |

All eight completed with cleanup. Each PowerDNS run observed its selected native limit, a valid DNS
answer, cache removal/refill and the expected packet path. Its native wipe acknowledged six records,
one negative record and one packet removed; post-wipe packet-cache entries were zero.

Two early attempts remain preserved as failed runs: `20261205T074946Z-3bbce4fc` rejected a valid
multi-role ping, and `20261205T075106Z-f1e5f38f` rejected the unrecognized two-TTL cache format.
Both completed cleanup. The corrected default precheck `20261205T075516Z-997bd6d3` also completed.

Raw files live in ignored `data/smoke/raw/<run-id>/`: common lifecycle/packet artifacts plus
`resolver-image.json`, `resolver-status.txt`, `resolver-version.txt`, `resolver-build.txt`,
`resolver-validation.txt`, `resolver-native-options.json`, `resolver-settings.json`,
`cache-before.txt`, `cache-flush.txt`, `cache-after.txt` and `cache-refill.txt`.

No attack workload, mitigation-cost result or five-repetition research campaign was run here.
All required families now have default functional adapters; Knot's non-default intervention and
the signed DNSSEC baseline remain [open protocol questions](../open-questions.md). Next is the common
run engine and calibrated workloads. Architectural choices are recorded in
[ADR 0007](../decisions/0007-powerdns-native-evidence.md).
