# ADR 0003 — Preserve dnssim while splitting the local topology

Status: accepted for the compatibility slice, 2026-12-05.

## Context

Dnssim's original loopback topology cannot span separate container network namespaces. The proposal
requires extending that lab and moving resolvers into independent containers. The published image
is available for linux/amd64; its source pin and image digest are recorded in `configs/upstream.toml`.

## Decision

Reuse the published image for the first compatibility slice: separate root NSD, authoritative NSD,
historical BIND resolver and client containers. A capture container shares only the resolver's network
namespace. No image rebuild or replacement DNS implementation is needed for this first check.

Use dnssim's pinned `nsd_root/net.forward` and `nsd_attack/home.lan.forward`, changing only exact
root/authority IPv4 addresses. Preserve benign answer records such as `127.0.0.207`. Supply explicit
BIND root hints rather than relying on the image's patched-in loopback root. Render minimal NSD
service configurations around the adapted upstream zones.

Use a fresh Compose project on an internal private network per check, with no published ports or
host networking. Check Docker subnet collisions first. `lab prepare` fetches artifacts separately;
`lab smoke` uses existing pinned artifacts and never pulls during execution.

Preserve each run's effective configuration, source/code hashes, version output, packet capture,
lookup result, service logs and cleanup status. Require the expected recursive answer and evidence
of resolver-to-root and resolver-to-authority queries. Always attempt project-scoped cleanup even
when startup or log collection fails. Keep the lookup smoke command out of ordinary unit-test CI.

## Consequences

This proves cross-container resolution with the image's BIND 9.16.6 and NSD 4.5.1. It does not
establish modern resolver compatibility, factory defaults, cache-reset adapters or measurement
comparability. The smoke explicitly uses one BIND worker, unsigned lab zones and no CPU pinning;
none of its timings is a research latency result. Those controls belong to the later run engine.

The Compose topology remains a compatibility asset until native modern resolver adapters replace
the historical resolver service. See [running and validating the smoke check](../lab-smoke.md).
