# Bitcoin PIR — Private Bitcoin Wallet Lookups

Query the Bitcoin UTXO set via Private Information Retrieval without revealing queried addresses to the server.

Live demo: <https://app.bitcoinpir.org/> (OnionPIR and Direct ORAM require one server; DPF-PIR and HarmonyPIR also use a best-effort second server).

## Backends

| Backend | Trust Model | Binary / Client |
| --- | --- | --- |
| **OnionPIR** | 1-server lattice FHE (BV-keyswitch, SEAL-free) | `unified_server`, `OnionClient`, `onionpir_client.ts` |
| **Direct ORAM** | 1-server AMD SEV-SNP TEE + ORAM | `oram_server` ([apps/oram-server](apps/oram-server)), `OramClient` |
| **DPF-PIR** | 2-server non-colluding DPF | `unified_server`, `DpfClient`, `WasmDpfClient` |
| **HarmonyPIR** | 2-server stateful hint + query | `unified_server`, `HarmonyClient`, `WasmHarmonyClient` |

Clients report `merkleVerified` and database/attestation checks to the caller.

## Layout

- `crates/protocol/` — `pir-core`, `pir-channel`, `pir-runtime-core`
- `crates/server/common/` — shared listener, channel, access policy, credits
- `crates/sdk/` — `pir-sdk`, `pir-sdk-client`, `pir-sdk-wasm`
- `crates/trust/` — `pir-identity`, `pir-attest-verify`, `pir-db-attest`, `pir-credit`
- `crates/directory/nostr/` — Nostr service-directory codec
- `crates/node/manager/` — `pir-node-manager`: `node.toml` and the supervised server processes
- `apps/` — `server` (`unified_server`), `oram-server` (`oram_server`), `admin` (`bpir-admin`), `directory-relay`, `desktop`, `node` (`bpir-node`)
- [tools/db-builder](tools/db-builder), [web](web), [scripts](scripts), [deploy](deploy), [docs/history](docs/history/README.md)

See [web/src/attest-pin.ts](web/src/attest-pin.ts) for pinned release hashes, [scripts/production-status.sh](scripts/production-status.sh) for live host state, [docs/history/README.md](docs/history/README.md) for historical records, and <https://github.com/Bitcoin-PIR/protocol-proofs> for protocol proofs.

## License

Dual-licensed under Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT ([LICENSE-MIT](LICENSE-MIT)).
