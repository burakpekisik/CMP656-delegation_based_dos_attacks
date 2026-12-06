# ADR 0024: Explicit clean signed measurement pilots

- Status: accepted for the bounded pilot; campaign parameters remain drafts
- Date: 2026-12-06

## Context

Proposal section 1 motivates validated-cache protection, while section 3 requires concurrent
controlled workloads and legitimate-client cost observations. The functional DNSSEC diagnostic
establishes validating capability but intentionally corrupts one additional RRset and omits resource
measurements. It cannot serve as a measured workload or be silently labeled a cost experiment.

## Decision

Bind `unsigned`/`owned-signed` to hashed experiment configuration and all execution identities.
Use a separate signed rate-pilot purpose and clean signer mode. Preserve native original TTL/record
interpretation and all original referrals and query rows; add only DNSSEC material and the child DS.
Require pristine/served logical equality and prohibit the diagnostic corruption before native start.

Retain native mode/anchor evidence for every new phase and an authenticated positive sentinel for
signed phases. Keep these observing controls outside measured windows and before a bracketed final
cache reset. Reconstruct their raw evidence and clean signing derivation during ordinary offline
rate analysis. Leave old archives' absent policy/evidence absent.

## Consequences

Signed cost pilots can use the existing original-input, paired delivery/resource/client/capture and
bounded-quiescence pipeline. This adds a controlled validating arm, not full factory defaults or a
claim that unsigned historical attacks exercise authenticated denial-cache protection. Native query
budgets/guards stay unchanged. A signed pilot remains distinct from a calibrated scientific campaign;
per-profile capacity, version/target/RRset interpretation and at least five actual repetitions remain.
