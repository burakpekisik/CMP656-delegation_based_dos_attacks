# BIND 9.18 and 9.20 support

## Selected binaries and configuration

| Resolver ID | Verified binary | Configuration |
| --- | --- | --- |
| `bind-9.18` | BIND 9.18.50 | [Pinned spec](../../configs/resolvers/bind-9.18.toml) |
| `bind-9.20` | BIND 9.20.31 | [Pinned spec](../../configs/resolvers/bind-9.20.toml) |

These use ISC-published linux/amd64 images pinned by digest. The corresponding major/minor tags
were inspected on 2026-12-05, then pinned; no tag is resolved during lab execution. ISC labels 9.18
as EOL and 9.20 as stable in its [image documentation](https://hub.docker.com/r/internetsystemsconsortium/bind9).
The archived 9.18 branch remains in scope because the proposal explicitly compares it.

The [native adapter](../../src/dns_mitigation_lab/resolvers/bind.py) checks exact binary identity,
canonical native configuration and binary defaults. The three profiles currently select
`max-recursion-queries` as follows:

| Profile | Setting | Source |
| --- | --- | --- |
| `default` | 50 in both selected binaries | Not set in the rendered config; read from `named -C`. |
| `tightened` | 25 | Explicit TOML override, checked against canonical config. |
| `relaxed` | 200 | Explicit TOML override, checked against canonical config. |

Profiles must bracket the actual binary default. Values are initial functionality settings, pending
pilot calibration. Other limits are retained: the selected binaries report `max-query-count=200`
and `recursive-clients=1000`. Relaxing one knob does not remove these other bounds. Native semantics
are documented in [BIND's configuration reference](https://bind9.readthedocs.io/en/stable/reference.html#namedconf-statement-max-recursion-queries).

## Commands

```bash
make setup
make check
make lab-prepare RESOLVER=bind-9.18
make lab-smoke RESOLVER=bind-9.18 PROFILE=default
make lab-smoke RESOLVER=bind-9.18 PROFILE=tightened
make lab-smoke RESOLVER=bind-9.18 PROFILE=relaxed
make lab-prepare RESOLVER=bind-9.20
make lab-smoke RESOLVER=bind-9.20 PROFILE=default
```

The equivalent direct command is `uv run --locked dns-lab lab smoke --resolver bind-9.20 --profile relaxed`.
Without `--resolver`, the historical bundled BIND smoke remains available. Non-default profiles
require an explicit modern resolver selector. Config validation checks both resolver specs and pins
without starting containers; smoke uses already-prepared images and the existing internal topology.

## Readiness and cache proof

`rndc status` must confirm that the selected resolver is running. Its control listener is restricted
to 127.0.0.1 in the resolver container and is not published to the host. A per-run HMAC key lives in
the ignored raw configuration directory with 0640 permissions; the resolver gets its supplementary
group so BIND can read it after dropping DAC capabilities. The key never appears in console output
or in canonical configuration, which is generated with `named-checkconf -p -x`.

The check first resolves `firewall.home.lan A`, requiring the original lab answer `127.0.0.207`.
It then queries with `+norecurse` to establish the cached answer, calls `rndc flush`, and repeats
the nonrecursive query. An accepted cache miss requires NOERROR, no recursion-desired flag and zero
answers; REFUSED, SERVFAIL and command failures do not count. A final recursive query must recover
the answer. See the official [rndc flush documentation](https://bind9.readthedocs.io/en/stable/manpages.html#cmdoption-rndc-arg-flush).

## Evidence

All files described in [lab smoke](../lab-smoke.md) are retained. Modern runs additionally save
`resolver-status.txt`, `resolver-version.txt`, `resolver-canonical.conf`, `resolver-defaults.conf`,
`resolver-settings.json` and `cache-before.txt`, `cache-flush.txt`, `cache-after.txt`, `cache-refill.txt`.
The summary records the selected profile and cache reset result. The named version file now comes
from the resolver container, while NSD version output comes from the authoritative container.

Six benign integration checks passed on 2026-12-05: both resolver versions under all three profiles.
Each verified DNS resolution, control readiness, native settings, cache reset/refill, root/authority
traffic and successful cleanup. The corresponding local run IDs are recorded below; raw evidence is
ignored in Git and can be regenerated with the commands above.

| Resolver | Profile | Local run ID |
| --- | --- | --- |
| `bind-9.18` | default | `20261205T071305Z-a4108cf9` |
| `bind-9.18` | tightened | `20261205T071347Z-3c9ac4b3` |
| `bind-9.18` | relaxed | `20261205T071353Z-164d3b13` |
| `bind-9.20` | default | `20261205T071400Z-9d714fb5` |
| `bind-9.20` | tightened | `20261205T071407Z-49f8f9a7` |
| `bind-9.20` | relaxed | `20261205T071413Z-4d41037d` |

One initial startup failed because the 0600 host-owned control key was unreadable after BIND dropped
DAC capabilities. Its failed evidence was preserved and its resources cleaned up. The 0640/group
configuration above was then validated for all six combinations. Historical regression run
`20261205T071450Z-8c9e662e` also passed with successful cleanup.

These are functionality checks, not a study dataset: they do not generate attack traffic, pin CPU
cores, estimate latency distributions or satisfy the campaign's five-repeat requirement. Lab root
hints, disabled DNSSEC validation, one worker and root process identity are explicit choices; the
default profile preserves only the swept knob's default rather than all factory settings.
