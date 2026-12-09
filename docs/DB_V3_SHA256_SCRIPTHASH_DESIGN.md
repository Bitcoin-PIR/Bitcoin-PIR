# DB V3 Design: Upgrading `script_hash` from 160-bit `HASH160` to 256-bit `SHA-256`

This document specifies the **DB V3** database format that replaces the current 20-byte `HASH160(scriptPubKey)` index key with a 32-byte `SHA-256(scriptPubKey)` key (and widens the INDEX fingerprint tag), raising hash collision resistance against quantum adversaries without breaking live DB V2 snapshots or deltas.

---

## 1. Motivation & Quantum Security Bounds

### 1.1 Current State (DB V2)
Every Bitcoin output indexed by BitcoinPIR is currently keyed by `HASH160(scriptPubKey) = RIPEMD160(SHA256(scriptPubKey))` (20 bytes):
- [`tools/db-builder/src/gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs): extracts UTXOs into `utxo_set.bin` using 68-byte records (`20B HASH160 + 32B txid + 4B vout + 8B amount + 4B height`).
- [`crates/protocol/core/src/params.rs`](../crates/protocol/core/src/params.rs): defines `SCRIPT_HASH_SIZE = 20`, `TAG_SIZE = 8`, `INDEX_SLOT_SIZE = 13`, and `INDEX_RECORD_SIZE = 25`.
- [`crates/sdk/core/src/types.rs`](../crates/sdk/core/src/types.rs): fixes `pub type ScriptHash = [u8; 20];`.
- [`web/src/hash.ts`](../web/src/hash.ts): exports `scriptHash(scriptPubkey)` as `ripemd160(sha256(scriptPubkey))`.

### 1.2 Classical vs. Quantum Bounds
| Component | Primitive | Output Bits | Classical Preimage | Quantum Preimage (Grover) | Classical Collision | Quantum Collision (BHT / CNS) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| DB V2 Script Key | `RIPEMD160(SHA256(spk))` | 160 | $$2^{160}$$ | $$\approx 2^{80}$$ | $$2^{80}$$ | $$\approx 2^{53.3}$$ (BHT) / $$\approx 2^{64}\text{--}2^{80}$$ (CNS) |
| DB V3 Script Key | `SHA-256(spk)` | 256 | $$2^{256}$$ | $$\approx 2^{128}$$ | $$2^{128}$$ | $$\approx 2^{85.3}$$ (BHT) / $$\approx 2^{102}\text{--}2^{128}$$ (CNS) |
| DB V2 Index Tag | `splitmix64` (keyed by public `tag_seed`) | 64 | $$2^{64}$$ | $$\approx 2^{32}$$ | $$2^{32}$$ | $$\approx 2^{21.3}$$ |
| DB V3 Index Tag (Recommended) | Truncated keyed `SHA-256` | 128 | $$2^{128}$$ | $$\approx 2^{64}$$ | $$2^{64}$$ | $$\approx 2^{42.7}$$ |

Notice two distinct considerations:
1. **BIP-360 P2MR (`bc1z...`, `OP_2 <32B>`) works on DB V2 today**: both [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) and the address decoders in [`web/src/hash.ts`](../web/src/hash.ts) and Rust's `bitcoin` crate hash raw `scriptPubKey` bytes (`5220 || 32B`), so SegWit v2–v16 outputs are already representable and queryable under `HASH160`.
2. **Database collision surface under quantum adversaries**: because `HASH160` truncates to 160 bits and `splitmix64` fingerprint tags are 64 bits with a public `tag_seed` in the cuckoo header, upgrading to 256-bit `SHA-256(scriptPubKey)` plus a 128-bit tag closes both the script-key collision margin (~53–80 bits -> ~85–128 bits) and targeted Grover false-positive tag search ($$2^{32} \rightarrow 2^{64}$$ steps).

---

## 2. Byte & Layout Impact Across Pipeline and Engines

### 2.1 Intermediate Build Pipeline & Parameters
| Artifact / Constant | DB V2 (20B `HASH160`, 8B Tag) | DB V3 Option A (32B `SHA-256`, 8B Tag) | DB V3 Option B Recommended (32B `SHA-256`, 16B Tag) | Source |
| --- | ---: | ---: | ---: | --- |
| `SCRIPT_HASH_SIZE` | 20 B | 32 B | 32 B | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `utxo_set.bin` entry | 68 B | 80 B (+12 B) | 80 B (+12 B) | [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) |
| `INDEX_RECORD_SIZE` | 25 B | 37 B (+12 B) | 37 B (+12 B) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `onion_index.bin` record | 27 B | 39 B (+12 B) | 39 B (+12 B) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |
| `TAG_SIZE` | 8 B | 8 B | 16 B | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `INDEX_SLOT_SIZE` (DPF / Harmony) | 13 B (`8 + 4 + 1`) | 13 B | 21 B (`16 + 4 + 1`) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| DPF / Harmony INDEX bin (`slots_per_bin = 4`) | 52 B | 52 B | 84 B (+61.5% INDEX only) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `CHUNK_SLOT_SIZE` & CHUNK bin (`slots_per_bin = 3`) | 44 B / 132 B | 44 B / 132 B (unchanged) | 44 B / 132 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| OnionPIR INDEX slot (`tag + id + off + cnt`) | 15 B (`8 + 4 + 2 + 1`) | 15 B | 23 B (`16 + 4 + 2 + 1`) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |

### 2.2 Key Folding (`hash.rs` and `web/src/hash.ts`)
Currently [`crates/protocol/core/src/hash.rs`](../crates/protocol/core/src/hash.rs) and [`web/src/hash.ts`](../web/src/hash.ts) unpack 20 bytes via `sh_a` (`[0..8)`), `sh_b` (`[8..16)`), and `sh_c` (`[16..20)` as `u32` LE). For DB V3 (32-byte keys):
- Add V3 variants (`hash_for_group_v3`, `cuckoo_hash_v3`, `compute_tag_v3`) reading four 64-bit little-endian words `sh_a..sh_d` (`[0..8)`, `[8..16)`, `[16..24)`, `[24..32)`), mixing all four words via `splitmix64` (for PBC group assignment and cuckoo bin placement).
- Keep the existing 20-byte path (`sh_a`, `sh_b`, `sh_c`) untouched so DB V2 tables remain byte-identical.

### 2.3 Tag Size Trade-off (`TAG_SIZE`: 8 B vs. 16 B)
Because `tag_seed` is published in the database catalog and file headers (`INDEX_PARAMS`), an adversary attempting to find a second `scriptPubKey` that triggers a false tag match in a target bucket needs at most $$\sim 2^{32}$$ Grover evaluations against an 8-byte tag vs. $$\sim 2^{64}$$ against a 16-byte tag:
- **Option A (`TAG_SIZE = 8`)**: 0% runtime RAM, hint pool, or query bandwidth increase, leaving INDEX tables identical in size to DB V2 while only widening offline script-key lookup from 20B to 32B. Appropriate only if false-positive tag collisions against a targeted script are out of threat model.
- **Option B (`TAG_SIZE = 16`, Recommended for DB V3)**:
  - Derive the 16-byte tag using keyed `SHA-256(b"BitcoinPIR/tag/v3\0" || tag_seed_le || script_hash_32)[..16]` (removing any 64-bit `splitmix64` algebraic weakness on tags).
  - **DPF / HarmonyPIR impact**: INDEX bin width increases from `52 B` to `84 B` (`+32 B` per bin), increasing INDEX table RAM and HarmonyPIR INDEX hints by `61.5%`, while CHUNK tables (`44 B/slot`, which dominate total UTXO payload storage) and CHUNK hints stay completely unchanged.
  - **OnionPIRv2 impact**: under baseline `entry_size = 3328 B`, slots per bin drop from `221` (`floor(3328/15)`) to `144` (`floor(3328/23)`). Under the recommended post-quantum `CONFIG_N4096_K2_PQ80` configuration (`entry_size = 7680 B`, see [`POST_QUANTUM_ONIONPIR_EVALUATION.md`](./POST_QUANTUM_ONIONPIR_EVALUATION.md)), each bin still packs `floor(7680 / 23) = 333` slots per bin (with 21 bytes padding) cleanly inside a single ciphertext response.

### 2.4 Protocol & Backend Engine Compatibility
- **CHUNK tables & per-bucket Merkle**: unaffected. `CHUNK_SLOT_SIZE = 44` indexes integer `chunk_id`s, and [`crates/protocol/core/src/merkle.rs`](../crates/protocol/core/src/merkle.rs) already hashes leaves and arity-`N` internal nodes with 32-byte `SHA-256`.
- **DPF (`0x11`/`0x21`/`0x33`/`0x34`) & HarmonyPIR (`0x41`/`0x43`/`0x44`/`0x46`/`0x47`/`0x48`/`0x49`)**: wire opcodes remain unchanged; both transport opaque fixed-width cuckoo bins whose widths come from `TableParams` / catalog geometry. However, if `TAG_SIZE` widens to 16 B for V3, clients and servers must compute `index_slot_size` from the DB's catalog schema version rather than hardcoding `INDEX_SLOT_SIZE = 13`.
- **Direct ORAM (`apps/oram-server`)**: `REQ_ORAM_LOOKUP = 0x60` hardcodes `[count x 20B scripthash]` in [`crates/protocol/runtime/src/protocol/mod.rs`](../crates/protocol/runtime/src/protocol/mod.rs) (`OramLookupRequest`). DB V3 adds `REQ_ORAM_LOOKUP_V2 = 0x61` (and matching `RESP_ORAM_LOOKUP_V2 = 0x61`) carrying `[count x 32B scripthash]`, paired with 32-byte keys in Direct ORAM index records.

---

## 3. Versioned Schema & Attestation

### 3.1 Cuckoo File Headers (`cuckoo.rs`) & Seeds (`seeds.rs`)
- **Cuckoo file header**: distinct V3 magic markers in [`crates/protocol/core/src/cuckoo.rs`](../crates/protocol/core/src/cuckoo.rs) (`ANCHOR_MAGIC_V3_SNAPSHOT_XOR`, `ANCHOR_MAGIC_V3_DELTA_XOR`) select the INDEX slot width (`21` for Option B, `13` for Option A). The legacy header does not carry a `slot_size` field; bytes 12..16 are `slots_per_bin`. `MappedSubTable::load` must use the V3 magic to select the slot width and validate the expected mmap size instead of reading a nonexistent slot-size field.
- **Chain-derived seed domain separation**: bump `TAG_PREFIX_V1` in [`crates/protocol/core/src/seeds.rs`](../crates/protocol/core/src/seeds.rs) to `TAG_PREFIX_V2 = b"BitcoinPIR/seed/v2/"` for DB V3 builds so V2 and V3 tables anchored at the exact same `(block_hash, block_height)` never share `master_seed` or `tag_seed`.

### 3.2 Catalog & Client SDK Types
- **Schema-aware catalog**: `REQ_GET_DB_CATALOG_V2 = 0x16` returns every database. The legacy `REQ_GET_DB_CATALOG = 0x02` response carries the DB V2 entries only, because clients that predate DB V3 validate every entry with DB V2 seed rules and reject the whole catalog on a V3 entry. Upgraded clients ask `0x16` first and fall back to `0x02` when a server answers `RESP_ERROR`. When a V3 database is present, the `0x16` response appends a trailing per-DB metadata block carrying:
  - `schema_version: u8` (`2` = HASH160 + 8B tag, `3` = SHA-256 + parameterized tag)
  - `script_hash_len: u8` (`20` or `32`)
  - `tag_size: u8` (`8` or `16`)
- **SDK abstraction**: replace fixed `[u8; 20]` assumptions in batch query paths with a typed `ScriptKey` enum (`Hash160([u8; 20])` | `Sha256([u8; 32])`) while keeping `DatabaseInfo` explicit about `schema_version` and `tag_size`.
- **HarmonyPIR Hint Cache**: fold `(schema_version, script_hash_len, tag_size)` into [`crates/sdk/client/src/hint_cache.rs`](../crates/sdk/client/src/hint_cache.rs) `CacheKey` so V2 and V3 hint caches on disk or IndexedDB never collide.

### 3.3 Attested Builder Evidence (`pir-db-attest`)
In [`crates/trust/db-attest/src/lib.rs`](../crates/trust/db-attest/src/lib.rs):
- Introduce `EVIDENCE_VERSION_V3: u16 = 3`, `EVIDENCE_V3_DOMAIN = b"BitcoinPIR/attested-builder/build-evidence/v3\0"`, `REPORT_DATA_V3_DOMAIN = b"BitcoinPIR/attested-builder/build-evidence/report-data/v3\0"`, and `PARAMS_HASH_V3_DOMAIN = b"BPIR_BUILD_PARAMS_V3\0"`.
- Replace the hardcoded `BuildParamsV2::encode` header tuple `[68, 20, 32, 25, 40, 1]` and INDEX `slot_size = 13` / Onion `index_slot_size = 15` constants with explicit `BuildParamsV3` fields (`utxo_entry_bytes = 80`, `script_hash_bytes = 32`, `index_record_bytes = 37`, `tag_bytes`, `index_slot_bytes`, and `onion_index_slot_bytes`).
- Keep `BuildEvidence` decoding strictly version-discriminated (`V1`, `V2`, `V3`) so existing V2 proof bundles continue verifying deterministically.

---

## 4. Dual-Version Zero-Downtime Migration Plan

1. **Phase 1 — Dual-Schema Client & Verifier Rollout**:
   - Ship `EVIDENCE_VERSION_V3` verification in `pir-db-attest`, `ScriptKey` support in `pir-sdk-client` / `pir-sdk-wasm`, and `SHA-256` query key derivation in [`web/src/hash.ts`](../web/src/hash.ts) alongside `HASH160`.
   - Clients inspect `db_info.schema_version` / `script_hash_len` per database ID and hash queried `scriptPubKey`s with `HASH160` for V2 DBs and `SHA-256` for V3 DBs.
2. **Phase 2 — Builder & Side-by-Side Serving (`databases.toml`)**:
   - Extend `tools/db-builder` with `--schema-v3` (recommended alongside PQ OnionPIRv2 `CONFIG_N4096_K2_PQ80` from [`POST_QUANTUM_ONIONPIR_EVALUATION.md`](./POST_QUANTUM_ONIONPIR_EVALUATION.md)) and build fresh V3 snapshots + deltas with chain-separated `TAG_PREFIX_V2` seeds.
   - Servers hold both the live V2 snapshot (e.g. `db_id = 0`) and the V3 snapshot (`db_id = N`). Un-upgraded clients see the V2 entries through `REQ_GET_DB_CATALOG`; upgraded clients see both through `REQ_GET_DB_CATALOG_V2` and plan each sync within one schema, so a chain never joins a V3 snapshot to a V2 delta.
3. **Phase 3 — Primary Switchover**:
   - Upgrade Nostr directory descriptors and web client defaults to select the V3 snapshot + V3 delta chain; pair HarmonyPIR pool hints on V3 (`PRP_HMR12_256` / `PRP_FASTPRP_256`) and Direct ORAM (`REQ_ORAM_LOOKUP_V2`) on V3 DBs.
4. **Phase 4 — V2 Sunset**:
   - Retire DB V2 snapshots from `databases.toml` once client telemetry/directory adoption confirms V3 compatibility across active wallets, while keeping `pir-db-attest` V2 verifiers for historical auditability.
