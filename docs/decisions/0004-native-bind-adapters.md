# ADR 0004 — Native BIND version and mitigation profiles

Status: accepted for initial resolver support, 2026-12-05.

## Context

The historical dnssim smoke proved separate-container resolution. The proposal also requires BIND
9.18 and 9.20, native mitigation profiles and verified cache reset. The owner authorized continuing
with this step. ISC publishes images for both branches; exact images/binaries have been inspected.

## Decision

Keep dnssim's pinned image for the authorities, client and capture. Select the resolver image
separately using `--resolver bind-9.18` or `bind-9.20`, backed by strict TOML specs with full digest,
platform and expected patch version. Preserve the bundled historical resolver when no selector is used.
Preparation fetches only the selected image and upstream artifacts before entering the lab.

Use one native BIND adapter for both branches. It renders configuration, defines version/control
commands and interprets native evidence; the lab owns lifecycle, readiness retries and cleanup.
Do not add an abstract multi-resolver hierarchy before implementing a second resolver family.

Initial profiles alter only `max-recursion-queries`: default leaves it unset; tightened uses 25 and
relaxed uses 200. Validate that these bounds bracket the default printed by the actual binary, rather
than hardcoding that default. The numbers are functionality settings pending pilot calibration.

Record `named -V`, canonical explicit configuration from `named-checkconf -p -x`, binary defaults
from `named -C`, and selected native limits with their provenance. These sources establish the
selected file settings/defaults, not a complete dump of all running server state. Verify full patch
version equality before accepting a run.

Readiness uses `rndc status` over container loopback. Cache reset requires a cache-only answer,
successful `rndc flush`, a cache-only miss and a successful recursive refill of the same known name.
An ephemeral per-run HMAC key is owner/group-readable (0640); the resolver receives that file's group
as a supplementary group. This works after BIND drops discretionary-access capabilities, without
world-readable keys or a privileged container. Redact secrets in canonical configuration output.

## Consequences

Validated binaries are 9.18.50 and 9.20.31 on linux/amd64. No claim is made that 9.18 is currently
maintained; it is a required proposal comparison branch. Other native limits remain unchanged and
visible, including the observed `max-query-count=200` and `recursive-clients=1000`.

Default refers only to the swept mitigation knob: root hints, unsigned zones, one worker and a root
process are explicit lab choices. CPU pinning, attack workload, measurement comparability and the
five-repeat campaign remain later work. See [BIND usage and validation](../resolvers/bind.md).
