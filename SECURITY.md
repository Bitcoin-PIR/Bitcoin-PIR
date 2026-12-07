# Security policy

Report vulnerabilities privately via GitHub: <https://github.com/Bitcoin-PIR/Bitcoin-PIR/security/advisories/new>. Do not open public issues or PRs for security bugs.

## Scope

- In scope: `crates/`, `apps/`, `tools/`, `scripts/`, `deploy/`, `web/`, wire privacy invariants ([crates/protocol/core/src/params.rs](crates/protocol/core/src/params.rs)), attestation/DB pins ([web/src/attest-pin.ts](web/src/attest-pin.ts)), and live host configuration ([scripts/production-status.sh](scripts/production-status.sh)).
- Out of scope: admitted per-query CHUNK Merkle count trade-off (`chunk_max`), volume DoS on rate-limited free lanes, upstream dependencies, and external `Bitcoin-PIR/issuer` (report there).
- Only `main` and deployed pins in [web/src/attest-pin.ts](web/src/attest-pin.ts) receive fixes. Acknowledgement target: 7 days; fix assessment: 30 days.
