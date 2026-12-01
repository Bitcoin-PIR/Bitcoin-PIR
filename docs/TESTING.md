# Testing entry points

This is Flow B in [Production operations](PRODUCTION_OPERATIONS.md).
Green CI is not a deploy. Publishing the browser client is Flow C
(manual `deploy-web.yml` on `main`).

Pick your checks by *change class*, not by a single default command. The
matrix below maps what you touched to the minimum local checks and to the CI
that will actually run on your PR (the workflows are path-filtered).

Paid queries present credits ([Credits](CREDITS.md)); each server
publishes which backends are free, paid, or best-effort.

## Change-class → required checks

| You changed | Minimum local checks | CI triggered on the PR | Known gaps |
|---|---|---|---|
| `crates/protocol/core` (cuckoo, Merkle, anchors) | `cargo test --locked -p pir-core --test cross_build_determinism`; `cargo test --locked -p pir-core`; `cargo clippy --locked -p pir-core --tests -- -D warnings` | `rust-ci.yml` (core lane) | A determinism break means operators can no longer reproduce the database byte-for-byte — treat failures as release blockers |
| `crates/sdk/{core,client}` | `cargo test -p pir-sdk-client` (add `--features onion` if you touched the Onion path) | `pir-sdk-integration.yml` (deterministic jobs; live tests run only on schedule/dispatch, presenting the `PIR_API_KEY` secret) | — |
| `crates/sdk/wasm` or the WASM↔TS boundary | `wasm-pack build crates/sdk/wasm --target web --out-dir pkg -- --locked`, then `cd web && npm run build && npm test` | `web-build.yml` | — |
| `apps/server` / `apps/oram-server` / `crates/protocol/runtime` / `crates/server/common` | `cargo test --locked -p runtime --lib hint_pool`; `cargo test --locked -p runtime --bin unified_server`; `cargo test --locked -p pir-server-common`; `cargo test --locked -p oram-server`; do **not** run the full `rust-ci-lane.sh` locally unless asked | `rust-ci.yml` (via `apps/server/**`); `pir-sdk-integration.yml` only if you touched `hint_pool.rs`, `apps/server/src/bin/unified_server/`, or the crate manifest | A deployed binary/UKI is a separate authorized release, never implied by green CI |
| `crates/node/manager`, `apps/node` (`bpir-node`), `apps/desktop` | `cargo test --locked -p pir-node-manager -p bpir-node`; `cargo test --locked -p bpir-desktop`; `cd apps/desktop && npm test && npm run build` | `rust-ci.yml` (core lane): the manager and `bpir-node` only | No workflow builds the desktop shell (Tauri); nothing runs on Windows |
| `web/` (TypeScript, pins, tests) | `cd web && npm run build && npm test && npm run build-web` | `web-build.yml` | Pin edits: keep `PRODUCTION_DB_PROOF_PINS`, `PRODUCTION_ONION_DB_PROOF_V2_PINS`, and `PRODUCTION_ORAM_DB_PROOF_V2_PINS` consistent (rotation runbook §3 / Flow H.0) |
| Credits and gas (`crates/trust/pir-credit`, the server meter, opcode `0x12`, the clients) | `cargo test --locked -p pir-credit`; `cargo test --locked -p pir-server-common credit_` (meter, gate, issuer client with a loopback fake issuer); `cargo test --locked -p pir-runtime-core --lib credit_wire`; `cargo test --locked -p pir-sdk-client --lib credit` (presentation, gas card, classifier, credited transport against a fake server); `cd web && npx vitest run src/__tests__/credits.test.ts` | `rust-ci.yml` core and runtime lanes | Rate-card regression: `gas::tests::rate_card_2026_09_lands_on_ten_five_two_one` fails if a parameter or calibration change moves the headline prices ([Credits and gas](CREDITS.md)) |
| Nostr service directory (`crates/directory/nostr`, `bpir-admin directory-artifact`, the client: `crates/sdk/wasm/src/directory.rs`, `web/src/nostr-directory.ts`) | `cargo test --locked -p pir-directory-nostr`; `cargo test --locked -p bpir-admin directory` (artifact builders, key loader, strict NIP-01 publisher transport against an in-process relay); `cargo test --locked -p bitcoinpir-directory-relay` (relay lanes, SQLite archive, paging, rate limits) and, explicitly, `cargo test --locked -p bitcoinpir-directory-relay --test two_relay_process_e2e -- --ignored` (two real relay processes, split-view detection); client: `cargo test --locked -p pir-sdk-wasm --lib directory` (relay views, split view, tamper, rollback floors), then the wasm-pack build and `cd web && npx vitest run src/__tests__/nostr-directory.test.ts` (fake relays, real WASM verifier, live binding) | `rust-ci.yml` core lane; `web-build.yml` for the client | Locked NIP-01 preimage/event-id fixture and independent secp256k1 Schnorr cross-check in `tests::nip01_canonical_preimage_and_event_id_fixture_are_locked` ([Directory protocol](DIRECTORY_PROTOCOL.md)) |
| `tools/db-builder`, `scripts/build_*.sh` | `cargo build -p build`; there is no test suite | **None** | Production databases come from the locked attested-builder, not these scripts; see `DATABASE_ARTIFACT_RETENTION.md` before any rebuild |
| Documentation only | none | none (all workflows are path-filtered) | CI does not check documentation truth; identity values (hashes, image IDs) must be pointers to `web/src/attest-pin.ts` / `docs/data-retention/`, not copies |

Merges are manual: there is no **required** check on `main`. Agents must not
poll CI (`gh run watch`, `sleep` loops, repeated `gh run list`). Open the PR,
paste the URL, and stop.

Local agents: one foreground `cargo check -p <crate>`, then at most one
`--exact` test. Missing progress before the hard stop in
[Production operations](PRODUCTION_OPERATIONS.md) means stop and report.
