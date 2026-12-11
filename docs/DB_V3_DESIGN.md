# DB V3 Design: 256-bit `SHA-256` Script Keys and OnionPIR In-Bin Merkle Proofs

This document specifies the **DB V3** database format, which combines two incompatible layout upgrades into a single attested generation bump (`EVIDENCE_VERSION_V3 = 3`) so existing live DB V2 snapshots and deltas remain untouched:

1. **256-bit `SHA-256` script keys and 128-bit INDEX tags**: replaces the 20-byte `HASH160(scriptPubKey)` index key with a 32-byte `SHA-256(scriptPubKey)` key and widens the INDEX fingerprint tag from 8 bytes (`splitmix64`) to 16 bytes (truncated keyed `SHA-256`), raising collision and preimage resistance against quantum adversaries.
2. **OnionPIR in-bin Merkle authentication**: embeds the bottom 8 binary Merkle sibling hashes (`256 B`) inside every `7,680 B` OnionPIR INDEX bin and CHUNK entry (leaving `7,424 B` of payload), replacing the external arity-240 sibling FHE-PIR tables (`0x53` / `0x55`) and cutting per-batch FHE queries from `460` to `230` (`-50.0%`) and wire traffic by `50.9%`.

---

## 1. Motivation & Quantum Security Bounds (`SHA-256` Script Keys)

### 1.1 DB V2 Baseline
Every Bitcoin output indexed by DB V2 is keyed by `HASH160(scriptPubKey) = RIPEMD160(SHA256(scriptPubKey))` (20 bytes):
- [`tools/db-builder/src/gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs): extracts UTXOs into `utxo_set.bin` using 68-byte records (`20B HASH160 + 32B txid + 4B vout + 8B amount + 4B height`) in DB V2 (`80 B` under `--schema-v3`).
- [`crates/protocol/core/src/params.rs`](../crates/protocol/core/src/params.rs): defines `SCRIPT_HASH_SIZE = 20`, `TAG_SIZE = 8`, `INDEX_SLOT_SIZE = 13`, and `INDEX_RECORD_SIZE = 25` alongside V3 constants (`32`, `16`, `21`, `37`).
- [`crates/sdk/core/src/types.rs`](../crates/sdk/core/src/types.rs) and [`web/src/hash.ts`](../web/src/hash.ts): support both 20-byte `HASH160` (DB V2) and 32-byte `SHA-256` (DB V3) script keys selected per catalog entry.

### 1.2 Classical vs. Quantum Bounds
| Component | Primitive | Output Bits | Classical Preimage | Quantum Preimage (Grover) | Classical Collision | Quantum Collision (BHT / CNS) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| DB V2 Script Key | `RIPEMD160(SHA256(spk))` | 160 | $$2^{160}$$ | $$\approx 2^{80}$$ | $$2^{80}$$ | $$\approx 2^{53.3}$$ (BHT) / $$\approx 2^{64}\text{--}2^{80}$$ (CNS) |
| DB V3 Script Key | `SHA-256(spk)` | 256 | $$2^{256}$$ | $$\approx 2^{128}$$ | $$2^{128}$$ | $$\approx 2^{85.3}$$ (BHT) / $$\approx 2^{102}\text{--}2^{128}$$ (CNS) |
| DB V2 Index Tag | `splitmix64` (keyed by public `tag_seed`) | 64 | $$2^{64}$$ | $$\approx 2^{32}$$ | $$2^{32}$$ | $$\approx 2^{21.3}$$ |
| DB V3 Index Tag | Truncated keyed `SHA-256` | 128 | $$2^{128}$$ | $$\approx 2^{64}$$ | $$2^{64}$$ | $$\approx 2^{42.7}$$ |

Notice two distinct considerations:
1. **BIP-360 P2MR (`bc1z...`, `OP_2 <32B>`) works on DB V2 today**: both [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) and the address decoders in [`web/src/hash.ts`](../web/src/hash.ts) and Rust's `bitcoin` crate hash raw `scriptPubKey` bytes (`5220 || 32B`), so SegWit v2–v16 outputs are already representable and queryable under `HASH160`.
2. **Database collision surface under quantum adversaries**: because `HASH160` truncates to 160 bits and `splitmix64` fingerprint tags are 64 bits with a public `tag_seed` in the cuckoo header, upgrading to 256-bit `SHA-256(scriptPubKey)` plus a 128-bit tag closes both the script-key collision margin (~53–80 bits -> ~85–128 bits) and targeted Grover false-positive tag search ($$2^{32} \rightarrow 2^{64}$$ steps).

---

## 2. Byte & Layout Impact Across Pipeline and Engines

### 2.1 Intermediate Build Pipeline & Parameters
Under the pinned OnionPIR parameter set `CONFIG_N4096_K1_COMP` (`entry_size = 7,680 B`, see [`ONIONPIR_PARAMETERS.md`](./ONIONPIR_PARAMETERS.md)):

| Artifact / Constant | DB V2 (20B `HASH160`, 8B Tag, Sibling PIR) | DB V3 (32B `SHA-256`, 16B Tag, In-Bin Merkle) | Source |
| --- | ---: | ---: | --- |
| `SCRIPT_HASH_SIZE` | 20 B | 32 B | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `utxo_set.bin` entry | 68 B | 80 B (+12 B) | [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) |
| `INDEX_RECORD_SIZE` | 25 B | 37 B (+12 B) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `onion_index.bin` record | 27 B | 39 B (+12 B) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |
| `TAG_SIZE` | 8 B | 16 B | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `INDEX_SLOT_SIZE` (DPF / Harmony) | 13 B (`8 + 4 + 1`) | 21 B (`16 + 4 + 1`) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| DPF / Harmony INDEX bin (`slots_per_bin = 4`) | 52 B | 84 B (+61.5% INDEX only) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `CHUNK_SLOT_SIZE` & CHUNK bin (`slots_per_bin = 3`) | 44 B / 132 B | 44 B / 132 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| OnionPIR plaintext (`entry_size`) | 7,680 B (`7,680 B` payload) | 7,680 B (`7,424 B` payload + `256 B` Merkle) | [`ONIONPIR_PARAMETERS.md`](./ONIONPIR_PARAMETERS.md) |
| OnionPIR INDEX slot (`tag + id + off + cnt`) | 15 B (`8 + 4 + 2 + 1`) | 23 B (`16 + 4 + 2 + 1`) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |
| OnionPIR INDEX `slots_per_bin` | 512 (`7,680 / 15`) | 322 (`⌊7,424 / 23⌋`, 18 B pad + 256 B path) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |

### 2.2 Key Folding (`hash.rs` and `web/src/hash.ts`)
[`crates/protocol/core/src/hash.rs`](../crates/protocol/core/src/hash.rs) and [`web/src/hash.ts`](../web/src/hash.ts) unpack 20-byte V2 keys via `sh_a` (`[0..8)`), `sh_b` (`[8..16)`), and `sh_c` (`[16..20)` as `u32` LE). For DB V3 (32-byte keys):
- V3 helpers (`hash_for_group_v3`, `cuckoo_hash_v3`, `compute_tag_v3`) read four 64-bit little-endian words `sh_a..sh_d` (`[0..8)`, `[8..16)`, `[16..24)`, `[24..32)`), mixing all four words via `splitmix64` for PBC group assignment and cuckoo bin placement.
- `compute_tag_v3` derives the 16-byte tag via keyed `SHA-256(b"BitcoinPIR/tag/v3\0" || tag_seed_le || script_hash_32)[..16]`, removing any 64-bit `splitmix64` algebraic structure on tags.
- The 20-byte V2 path (`sh_a`, `sh_b`, `sh_c`) remains untouched so DB V2 tables stay byte-identical.

### 2.3 Tag Width & Engine Compatibility
- **16-byte tag rationale**: because `tag_seed` is published in the database catalog and file headers (`INDEX_PARAMS`), an adversary searching for a second `scriptPubKey` that triggers a false tag match in a target bucket needs at most $$\sim 2^{32}$$ Grover evaluations against an 8-byte tag vs. $$\sim 2^{64}$$ against a 16-byte tag.
- **DPF & HarmonyPIR**: wire opcodes (`0x11`/`0x21`/`0x33`/`0x34` and `0x41`–`0x49`) remain unchanged; INDEX bin width increases from `52 B` to `84 B` (`+61.5%` on INDEX tables and INDEX hints only), while CHUNK tables (`44 B/slot`) and per-bucket Merkle trees are completely unaffected.
- **Direct ORAM (`apps/oram-server`)**: `REQ_ORAM_LOOKUP = 0x60` carries `[count x 20B scripthash]`; DB V3 adds `REQ_ORAM_LOOKUP_V2 = 0x61` / `RESP_ORAM_LOOKUP_V2 = 0x61` carrying `[count x 32B scripthash]`, paired with 32-byte keys in Direct ORAM index records.

---

## 3. OnionPIR In-Bin Merkle Authentication (Eliminating Sibling FHE Rounds)

### 3.1 DB V2 Sibling-PIR Bottleneck (Measured on Production `CONFIG_N4096_K1_COMP`)
In DB V2 (`entry_size = 7,680 B`), OnionPIR builds 155 arity-240 (`7,680 / 32`) per-group Merkle trees (`75` INDEX + `80` CHUNK), caches level `1..top` publicly (`merkle_onion_tree_tops.bin`, `229,684 B`), and serves level-0 sibling rows (`19` INDEX rows/group, `69` CHUNK rows/group at height `976,083`) via dedicated OnionPIR sibling tables (`0x53` / `0x55`):

- **50.0% of all FHE queries are Merkle siblings**: a constant-shape 60-address batch sends `150` INDEX (`0x51`) + `80` CHUNK (`0x52`) + `2 × 75` INDEX sibling (`0x53`, two cuckoo probes) + `80` DATA sibling (`0x55`) = **`460` FHE queries**, of which **`230` (`50.0%`)** only fetch level-0 Merkle sibling hashes.
- **50.9% of batch wire bandwidth**: at `30,752 B`/query and `24,576 B`/response, the three sibling rounds plus two tree-top fetches (`459,378 B`) consume **`13.19 MB`** out of the `25.91 MB` of a batch that fetches the tree-tops twice. Clients now fetch them once per connection and database (`229,689 B`) and send neither fetch in later batches.
- **Server & client compute overhead**: on `pir1` (Intel Core i7-8700 + Intel HEXL 1.2.6), the three sibling rounds cost `2 × 3,993 + 11,120 = 19,107 CPU-ms` (`1.74 s` wall) per batch, while the browser WASM client performs `230` extra FHE encryptions and `230` extra decryptions.

### 3.2 Asymmetric Tree Topology: Per-Group INDEX Trees vs. Global CHUNK Entry Tree
INDEX and CHUNK tables have fundamentally different physical layouts in OnionPIR and cannot share the same Merkle tree topology once sibling paths move inside the `7,680 B` FHE plaintext:

1. **INDEX (`75` independent per-group bin arrays) -> `75` per-group binary Merkle trees**:
   - INDEX must authenticate **both hits and non-membership** (proving that neither of the two deterministic cuckoo bins in the assigned PBC group contains the queried 16-byte tag, including empty or partially filled bins).
   - Every INDEX bin `(g, b)` reserves its trailing **`256 B`** (`[7424..7680)`) for the bottom $$d_{\text{in}} = 8$$ binary Merkle sibling hashes (`8 × 32 B`), leaving **`7,424 B`** (`[0..7424)`) for slots (`⌊7,424 / 23⌋ = 322` slots × `23 B = 7,406 B`, plus `18 B` zero padding in `[7406..7424)`).
   - Compared to `⌊7,680 / 23⌋ = 333` slots/bin without in-bin paths, `index_bins_per_table` grows by only `333 / 322 - 1 = +3.42%` (at mainnet `976,083` scale: `~4,512 × 512 / 322 ≈ 7,175` bins/group, binary tree height $$\lceil \log_2(7,175) \rceil = 13$$).
   - **Domain-separated leaf hash (over payload slice `[0..7424)` only)**:
     $$\text{leaf}_{\text{index}}(g, b) = \text{SHA-256}(\texttt{"BPIR\_ONION\_INDEX\_V3\textbackslash0"} \parallel \text{le16}(g) \parallel \text{le32}(b) \parallel \text{bin}_{g,b}[0..7424])$$
     Hashing `[0..7424)` rather than `[0..7680)` avoids circular dependency with the sibling hashes written into `[7424..7680)` while binding the exact group and bin index.
   - **Public INDEX tree-tops**: the tree-top of a group is its level-8 nodes, $$\lceil \text{bins} / 256 \rceil$$ hashes: `29` (`928 B`) at `~7,175` bins/group, **`69,600 B` (`69.6 KB`)** across all 75 groups (at `2×` mainnet growth to `~14,350` bins/group the tree-tops are `136.8 KB` while the in-bin suffix stays fixed at `256 B`). A client recomputes each root from the level-8 nodes.

2. **CHUNK (deduplicated physical entry pool shared across `80` PBC groups) -> `1` global `entry_id`-bound binary Merkle tree**:
   - **Why per-group bin trees fail for in-bin CHUNK paths**: in [`gen_2_onion.rs`](../tools/db-builder/src/gen_2_onion.rs) and `unified_server/onion.rs`, each packed physical record `entry_id ∈ [0, E)` is placed into 3 different PBC groups at 3 independent cuckoo bin indices (which would require `3 × 256 = 768 B` of distinct group sibling paths), and every empty cuckoo bin across all `80 × chunk_bins_per_table` slots aliases a single shared all-zero NTT entry (`zero_entry` at index `E`), which cannot carry `80 × chunk_bins_per_table` distinct per-bin Merkle paths.
   - **Resolution**: a client only inspects a CHUNK response when INDEX already matched and authenticated `(entry_id, byte_offset, num_entries)` under `leaf_index(g, b)`; for non-matching queries, the CHUNK query is a constant-shape dummy whose decrypted plaintext is discarded, so **CHUNK empty bins never require non-membership proofs**.
   - Every physical entry `e ∈ [0, E)` packs up to **`7,424 B`** of varint-serialized UTXO data in `entry_e[0..7424)` (zero-padded) and stores its own bottom $$d_{\text{in}} = 8$$ binary sibling hashes in `entry_e[7424..7680)`.
   - **Domain-separated leaf hash binding `entry_id`**:
     $$\text{leaf}_{\text{chunk}}(e) = \text{SHA-256}(\texttt{"BPIR\_ONION\_ENTRY\_V3\textbackslash0"} \parallel \text{le32}(e) \parallel \text{entry}_e[0..7424])$$
     Binding `le32(e)` in the leaf hash prevents a malicious server from substituting another valid physical entry without consuming 4 payload bytes inside the plaintext (the client already knows target `e` from the verified INDEX slot).
   - **Public CHUNK tree-top**: shrinking CHUNK payload from `7,680 B` to `7,424 B` (`-3.33%`) increases `total_packed_entries` on mainnet `976,083` from `407,104` to `E' ≈ 421,200` (`chunk_bins_per_table` `16,348 -> ~16,914`, tree height $$\lceil \log_2(421,200) \rceil = 19$$). Caching the level-8 subtree roots requires $$\lceil 421,200 / 256 \rceil = 1,646$$ hashes = **`52,672 B` (`~52.7 KB`)**.

3. **Internal nodes, `onion_super_root`, and `onion_prepare` pipeline**:
   - An internal node is `SHA-256(left ‖ right)` (`merkle::compute_parent_n`); a node without a right-hand sibling, at the boundary of `index_bins_per_table` or `total_packed_entries`, is paired with `ZERO_HASH`. Every tree has at least 8 levels above its leaves, so a tree of 256 leaves or fewer still gives each leaf a full path, and its tree-top is its root. Leaves are told from internal nodes by their domain prefix and length. The shared implementation is `pir_core::onion_merkle_v3`, mirrored by `web/src/onion-merkle-v3.ts` against the same test vectors.
   - `onion_super_root` commits to the `75` INDEX roots followed by the `1` global CHUNK root (`76 × 32 = 2,432 B`):
     $$\text{onion\_super\_root} = \text{SHA-256}(\texttt{"BPIR\_ONION\_SUPER\_ROOT\_V3\textbackslash0"} \parallel r_{\text{idx},0} \parallel \cdots \parallel r_{\text{idx},74} \parallel r_{\text{chunk}})$$
   - `gen_4_build_merkle_onion --schema-v3` computes the `75 + 1` binary trees from the `[0..7424)` payloads, populates `[7424..7680)` in `onion_index_bins.bin` and `onion_packed_entries.bin` in place before `MANIFEST.toml` / `root-bundle-payload.bin` hashing, and writes `merkle_onion_tree_tops.bin` (the level-8 nodes of the 76 trees, `~123 KB`) + `merkle_onion_roots.bin` + `merkle_onion_root.bin`. Neither `onion_{index,data}_bin_hashes.bin` nor `merkle_onion_sib_rows_{index,data}.bin` is emitted, and `onion_prepare` derives only `onion_shared_ntt.bin` and `onion_index_all.bin` over the full `7,680 B` (`payload || path`) plaintexts.

### 3.3 Wire Protocol & Quantitative Comparison
For a DB V3 database (`schema_version == 3`), OnionPIR clients:
1. Fetch `merkle_onion_tree_tops.bin` (`~123 KB`) **once** per `(server, db_id, onion_super_root)` session cache and verify that its `75 + 1` roots hash to the attested `onion_super_root`.
2. Execute only `REQ_ONIONPIR_INDEX_QUERY` (`0x51`, `150` FHE queries) and `REQ_ONIONPIR_CHUNK_QUERY` (`0x52`, `80` FHE queries), verifying each decrypted bin's `[0..7424)` payload against its `[7424..7680)` 8-level path up to the cached level-8 tree-top node. `0x53` and `0x55` are never sent on DB V3 databases (servers keep `0x53`/`0x55` enabled only for side-by-side DB V2 databases).

| Metric (Mainnet 976,083 scale, `CONFIG_N4096_K1_COMP` `7,680 B`, 60-spk batch) | DB V2 (Sibling FHE-PIR) | Alternative `b2` (Client 52.7 MB Leaf Prefetch, Rejected) | DB V3 In-Bin Merkle (`b1`, Selected) |
| --- | ---: | ---: | ---: |
| FHE queries per batch (constant shape) | `460` (`230` data + `230` sib) | `230` (`-50.0%`) | **`230` (`150` INDEX + `80` CHUNK, `-50.0%`)** |
| Per-batch wire traffic (warm tree-top cache) | `25.45 MB` (`25.68 MB` on a connection's first batch) | `12.73 MB` | **`12.73 MB` (`-50.0%`; `4,613,408 + 2,460,488` B up, `3,687,008 + 1,966,408` B down, as measured against a local DB V3 server)** |
| Cold-start Merkle metadata download | `0.23 MB` (once per connection) | `52.68 MB` (all leaf hashes, uncompressible) | **`0.12 MB` (`69.6 KB + 52.7 KB`, cached)** |
| `pir1` sibling server CPU saved per batch | baseline (`317.9 CPU-s` total) | `-19.1 CPU-s` (`-1.74 s` wall) | **`-19.1 CPU-s` (`-1.74 s` wall) + `-460` WASM FHE ops** |
| Derived NTT sibling tables on server | `256.42 MB` | `0` (if all clients prefetch) | **`0` (eliminated from builder & `DERIVED.toml`)** |

---

## 4. Versioned Schema & Attestation

### 4.1 Cuckoo File Headers (`cuckoo.rs`), Markers (`schema_marker.rs`) & Seeds (`seeds.rs`)
- **Cuckoo & Onion file headers**: distinct V3 magic XOR masks in [`crates/protocol/core/src/cuckoo.rs`](../crates/protocol/core/src/cuckoo.rs) (`ANCHOR_MAGIC_V3_SNAPSHOT_XOR`, `ANCHOR_MAGIC_V3_DELTA_XOR`) and [`tools/db-builder/src/onion_schema.rs`](../tools/db-builder/src/onion_schema.rs) select V3 slot widths (`21 B` for DPF/Harmony INDEX, `23 B` + `256 B` Merkle suffix for OnionPIR INDEX) and validate expected file sizes.
- **Intermediate stage guards**: headerless builder intermediates carry `<file>.schema` (`3\n`) checked by [`tools/db-builder/src/schema_marker.rs`](../tools/db-builder/src/schema_marker.rs) so V2 and V3 intermediate files can never be mixed across stages.
- **Chain-derived seed domain separation**: [`crates/protocol/core/src/seeds.rs`](../crates/protocol/core/src/seeds.rs) uses `BitcoinPIR/seed/v2/` (`SnapshotSeeds::derive_v3`, `DeltaSeeds::derive_v3`) for DB V3 builds so V2 and V3 tables anchored at the same `(block_hash, block_height)` never share `master_seed` or `tag_seed`.

### 4.2 Catalog & Client SDK Types
- **Schema-aware catalog**: `REQ_GET_DB_CATALOG_V2 = 0x16` returns every database with a trailing per-DB metadata block (`schema_version: u8`, `script_hash_len: u8`, `tag_size: u8`). The legacy `REQ_GET_DB_CATALOG = 0x02` response exposes DB V2 entries only so pre-V3 clients never fail seed validation on V3 entries. Upgraded clients try `0x16` first and fall back to `0x02` on `RESP_ERROR`.
- **HarmonyPIR Hint Cache**: [`crates/sdk/client/src/hint_cache.rs`](../crates/sdk/client/src/hint_cache.rs) folds `(schema_version, script_hash_len, tag_size)` into `CacheKey` so V2 and V3 hints on disk or IndexedDB never collide.

### 4.3 Attested Builder Evidence (`pir-db-attest`)
In [`crates/trust/db-attest/src/lib.rs`](../crates/trust/db-attest/src/lib.rs) and [`crates/trust/db-attest/src/v3.rs`](../crates/trust/db-attest/src/v3.rs):
- Domain constants `EVIDENCE_VERSION_V3 = 3`, `EVIDENCE_V3_DOMAIN`, `REPORT_DATA_V3_DOMAIN`, and `PARAMS_HASH_V3_DOMAIN` separate V3 SEV-SNP attestation digests from V1 and V2.
- `OnionQueryLayoutV2::v3` and `BuildParamsV3::encode` (and its mirrors in `vendor/rootbundle` and `web/src/oram-source-proof.ts`) commit to the in-bin Merkle geometry. The `u16` after `merkle_hash_bytes`, a zero pad in V2, is `in_bin_merkle_levels`, and `merkle_arity` follows it (`102`-byte encoding):
  - `in_bin_merkle_levels: u16 = 8` (`256 B` suffix; `0` in V2)
  - `merkle_arity: u16 = 2` (binary trees; `entry_size / 32 = 240` in V2)
  - `index_slot_size: u16 = 23`
  - `index_slots_per_bin: u16 = ((entry_size - 256) / 23) as u16` (`322` at `entry_size = 7,680`)
- Keep `BuildEvidence::decode` strictly version-discriminated (`V1`, `V2`, `V3`) so all existing V2 proof bundles continue verifying deterministically.

---

## 5. Implementation Status & Zero-Downtime Migration Plan

### 5.1 Already Landed on `main` vs. Remaining V3 Work
- **In this repository**: 32-byte `SHA-256` key derivation and 16-byte keyed tags in `pir-core` (`hash_for_group_v3`, `cuckoo_hash_v3`, `compute_tag_v3`, `SnapshotSeeds::derive_v3`), V3 cuckoo header magic, `REQ_GET_DB_CATALOG_V2` (`0x16`), `REQ_ORAM_LOOKUP_V2` (`0x61`), `--schema-v3` + `.schema` markers across `tools/db-builder`, and the OnionPIR in-bin Merkle of §3:
  1. `OnionQueryLayoutV2::v3` and `BuildParamsV3` in `crates/trust/db-attest` commit to `in_bin_merkle_levels = 8`, `merkle_arity = 2`, and `322` slots/bin (`7,424 B` payload).
  2. `gen_1_onion`, `delta_gen_1_onion` and `gen_3_onion` pack `7,424 B` payloads under `--schema-v3`; `gen_4_build_merkle_onion --schema-v3` computes the `75` INDEX + `1` global CHUNK binary trees and writes the `256 B` level-0..7 sibling paths into `[7424..7680)`; `onion_prepare` derives no sibling tables for a DB V3 database, and `DERIVED.toml` lists none.
  3. `unified_server` serves a DB V3 database without sibling tables and refuses `0x53`/`0x55` on it; `pir-sdk-client` and `OnionPirWebClient` verify the in-bin paths against the cached tree-top (`0x51` + `0x52` only) whenever the database is DB V3.
- **Not done, and needed before a production DB V3 snapshot**: no DB V3 evidence has been minted. The attested builder (outside this repository) has to adopt this `BuildParamsV3` encoding of `vendor/rootbundle` and run `gen_4_build_merkle_onion --schema-v3` before it hashes `onion_index_bins.bin` and `onion_packed_entries.bin`; the Tier-3 measured scripts (`scripts/dracut`) still build DB V2 only.

### 5.2 Four-Phase Rollout
1. **Phase 1 — Dual-Schema Client, Server & Verifier Rollout**:
   - Ship the finalized V3 in-bin OnionPIR Merkle verifier in `pir-db-attest`, `unified_server`, `pir-sdk-client` / `pir-sdk-wasm`, and `web/` alongside full DB V2 support.
2. **Phase 2 — Attested V3 Build & Side-by-Side Serving (`databases.toml`)**:
   - Build an attested V3 snapshot (+ deltas) in the SEV-SNP producer UKI with `--schema-v3`, run `onion_prepare` on `pir1`, and load V3 side-by-side with the live V2 snapshot (`db_id = 0` V2, `db_id = N` V3). Pre-V3 clients see V2 via `0x02`; upgraded clients see both via `0x16` and plan each sync chain within a single schema.
3. **Phase 3 — Primary Switchover**:
   - Switch web client defaults and Nostr directory descriptors to the V3 snapshot + delta chain across DPF, HarmonyPIR (`PRP_HMR12_256` / `PRP_FASTPRP_256`), OnionPIR (in-bin Merkle), and Direct ORAM (`REQ_ORAM_LOOKUP_V2`).
4. **Phase 4 — V2 Sunset**:
   - Retire DB V2 entries from `databases.toml` after active clients migrate, retaining `pir-db-attest` V2 verifiers for historical auditability.
