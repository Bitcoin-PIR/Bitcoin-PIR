# DB V3 Design: 256-bit `SHA-256` Script Keys and OnionPIR In-Bin Merkle Proofs

This document specifies the **DB V3** database format. It is the only format this repository builds, serves and queries, and the only one in production (§5). DB V3 made two incompatible layout changes in a single attested generation bump (`EVIDENCE_VERSION_V3 = 3`):

1. **256-bit `SHA-256` script keys and seed-keyed INDEX tags**: the index key is the 32-byte `SHA-256(scriptPubKey)` instead of the 20-byte `HASH160(scriptPubKey)`, and the INDEX fingerprint tag is 8 bytes of a keyed `SHA-256` over the seed and the key instead of `splitmix64(seed ⊕ fold(key))`, whose collisions did not depend on the seed (§2.3).
2. **OnionPIR in-bin Merkle authentication**: the bottom 8 binary Merkle sibling hashes (`256 B`) are stored inside every `7,680 B` OnionPIR INDEX bin and CHUNK entry (leaving `7,424 B` of payload). This replaced the external arity-240 sibling FHE-PIR tables (`0x53` / `0x55`) and cut per-batch FHE queries from `460` to `230` (`-50.0%`) and wire traffic by `50.9%`.

**DB V2 is the previous format.** It was served until 2026-12-13 and has since been removed from the hosts and from the code (§5). The document explains DB V3 by comparison with it, because the comparison is the rationale: every "DB V2" column, figure and measurement below is a record of the previous format. The current tree neither builds, serves nor queries DB V2; §5.4 lists what was removed and the two places that still hold code for it, the evidence codec of `pir-db-attest` and the vendored Direct ORAM image builder.

---

## 1. Motivation & Quantum Security Bounds (`SHA-256` Script Keys)

### 1.1 DB V2 Baseline
Every Bitcoin output indexed by DB V2 was keyed by `HASH160(scriptPubKey) = RIPEMD160(SHA256(scriptPubKey))` (20 bytes). The places that held the 20-byte key now hold the 32-byte one only:
- [`tools/db-builder/src/gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs): extracts UTXOs into `utxo_set.bin` using 80-byte records (`32B SHA-256 + 32B txid + 4B vout + 8B amount + 4B height`). The DB V2 record was 68 bytes, with a 20-byte `HASH160` in place of the `SHA-256`.
- [`crates/protocol/core/src/params.rs`](../crates/protocol/core/src/params.rs): defines `SCRIPT_HASH_V3_SIZE = 32`, `TAG_V3_SIZE = 8`, `INDEX_SLOT_V3_SIZE = 13`, and `INDEX_RECORD_V3_SIZE = 37`. The DB V2 values were `20`, `8`, `13` and `25`; their constants are removed.
- [`crates/sdk/core/src/types.rs`](../crates/sdk/core/src/types.rs) and [`web/src/hash.ts`](../web/src/hash.ts): have one script key, the 32-byte `SHA-256` of the `scriptPubKey` (`ScriptHash = [u8; 32]`, `scriptHashV3`), and no selection by catalog entry.

### 1.2 Classical vs. Quantum Bounds
| Component | Primitive | Output Bits | Classical Preimage | Quantum Preimage (Grover) | Classical Collision | Quantum Collision (BHT / CNS) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| DB V2 Script Key | `RIPEMD160(SHA256(spk))` | 160 | $$2^{160}$$ | $$\approx 2^{80}$$ | $$2^{80}$$ | $$\approx 2^{53.3}$$ (BHT) / $$\approx 2^{64}\text{--}2^{80}$$ (CNS) |
| DB V3 Script Key | `SHA-256(spk)` | 256 | $$2^{256}$$ | $$\approx 2^{128}$$ | $$2^{128}$$ | $$\approx 2^{85.3}$$ (BHT) / $$\approx 2^{102}\text{--}2^{128}$$ (CNS) |
| DB V2 Index Tag | `splitmix64` (keyed by public `tag_seed`) | 64 | $$2^{64}$$ | $$\approx 2^{32}$$ | $$2^{32}$$ | $$\approx 2^{21.3}$$ |
| DB V3 Index Tag | Keyed `SHA-256` over seed and key, truncated | 64 | $$2^{64}$$ | $$\approx 2^{32}$$ | $$2^{32}$$ | $$\approx 2^{21.3}$$ |

Notice two distinct considerations:
1. **BIP-360 P2MR (`bc1z...`, `OP_2 <32B>`) did not need DB V3**: both [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) and the address decoders in [`web/src/hash.ts`](../web/src/hash.ts) and Rust's `bitcoin` crate hash raw `scriptPubKey` bytes (`5220 || 32B`), so SegWit v2–v16 outputs were representable and queryable under `HASH160` and are under `SHA-256`.
2. **Database collision surface under quantum adversaries**: `HASH160` truncates to 160 bits, and the 256-bit `SHA-256(scriptPubKey)` raised the script-key collision margin from ~53–80 bits to ~85–128 bits. The two tag rows give the cost of a search under a known seed and are the same for both formats. What differs is whether such a search is of any use: a DB V2 collision held under every seed, a DB V3 one holds only under a seed that does not exist until the database is fixed (§2.3).

---

## 2. Byte & Layout Impact Across Pipeline and Engines

### 2.1 Intermediate Build Pipeline & Parameters
The sizes below are under the pinned OnionPIR parameter set `CONFIG_N4096_K1_COMP` (`entry_size = 7,680 B`, see [`ONIONPIR_PARAMETERS.md`](./ONIONPIR_PARAMETERS.md)). The constants named in the first column are the ones the tree defines, and they hold the DB V3 values; the DB V2 column records the values of the previous format:

| Artifact / Constant | DB V2 (20B `HASH160`, 8B Tag, Sibling PIR) | DB V3 (32B `SHA-256`, 8B keyed Tag, In-Bin Merkle) | Source |
| --- | ---: | ---: | --- |
| Script key (`SCRIPT_HASH_V3_SIZE`) | 20 B | 32 B | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `utxo_set.bin` entry | 68 B | 80 B (+12 B) | [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) |
| INDEX record (`INDEX_RECORD_V3_SIZE`) | 25 B | 37 B (+12 B) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `onion_index.bin` record (`ONION_INDEX_RECORD_V3_SIZE`) | 27 B | 39 B (+12 B) | [`params.rs`](../crates/protocol/core/src/params.rs), [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |
| Tag (`TAG_V3_SIZE`) | 8 B | 8 B (keyed `SHA-256`) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| INDEX slot, DPF / Harmony (`INDEX_SLOT_V3_SIZE`) | 13 B (`8 + 4 + 1`) | 13 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| DPF / Harmony INDEX bin (`slots_per_bin = 4`) | 52 B | 52 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `CHUNK_SLOT_SIZE` & CHUNK bin (`slots_per_bin = 3`) | 44 B / 132 B | 44 B / 132 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| OnionPIR plaintext (`entry_size`) | 7,680 B (`7,680 B` payload) | 7,680 B (`7,424 B` payload + `256 B` Merkle) | [`ONIONPIR_PARAMETERS.md`](./ONIONPIR_PARAMETERS.md) |
| OnionPIR INDEX slot (`tag + id + off + cnt`, `ONION_INDEX_SLOT_V3_SIZE`) | 15 B (`8 + 4 + 2 + 1`) | 15 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs), [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |
| OnionPIR INDEX `slots_per_bin` | 512 (`7,680 / 15`) | 494 (`⌊7,424 / 15⌋`, 14 B pad + 256 B path) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |

### 2.2 Key Folding (`hash.rs` and `web/src/hash.ts`)
[`crates/protocol/core/src/hash.rs`](../crates/protocol/core/src/hash.rs) and [`web/src/hash.ts`](../web/src/hash.ts) fold a 32-byte key:
- `hash_for_group_v3` and `cuckoo_hash_v3` (`deriveGroupsV3` and `cuckooHashV3` in the web client) read four 64-bit little-endian words, `sh_a`, `sh_b`, `sh_c64` and `sh_d` (`[0..8)`, `[8..16)`, `[16..24)`, `[24..32)`), and mix all four via `splitmix64` for PBC group assignment and cuckoo bin placement.
- `compute_tag_v3` derives the 8-byte tag as `SHA-256(b"BitcoinPIR/tag/v3\0" || tag_seed_le || script_hash_32)[..8]`. The seed is inside the hash, which the DB V2 tag (`splitmix64` of the seed XORed with the folded key) did not have.
- The functions keep their `_v3` names. Their DB V2 counterparts, which read a 20-byte key as `sh_a` (`[0..8)`), `sh_b` (`[8..16)`) and `sh_c` (`[16..20)` as `u32` LE), are removed.

### 2.3 Tag Width, Threat Model & Engine Compatibility
- **What a tag is for**: an INDEX slot holds no script key. A client takes the slot whose tag equals the tag of its script, among the two cuckoo bins of the script's PBC group. Two keys with one tag in those bins would be served each other's UTXOs, with valid Merkle proofs, since the database is built as specified.
- **DB V2**: `tag = splitmix64(tag_seed ⊕ fold(key))`, where `fold` XORed the three words of the key. `splitmix64` is a bijection, so two keys shared a tag exactly when their folds were equal, under every seed. A colliding key could be computed once ($$\approx 2^{64}$$ hash evaluations, $$\approx 2^{32}$$ Grover iterations) and then collided in every DB V2 database. What stood between it and a victim was placement: PBC groups and cuckoo bins depended on `master_seed`, which derived from the anchor block.
- **DB V3**: the seed is hashed with the key, and it derives from the hash of the anchor block (`SnapshotSeeds::derive_v3`; for a delta, from both anchor blocks). A database holds only outputs created up to its anchor block. When the seed of a database exists, its content is therefore already fixed: a key crafted against that seed cannot enter that database, and the next database has another seed. A search under a known seed has nothing to act on, at any tag width. This rests on the anchor block being the tip of the UTXO set the database is built from; a design that anchors elsewhere has to redo the argument.
- **Who is left**: the miner of the anchor block, who would have to find the collision and the proof of work together, the two costs multiplying; whoever picks the anchor height among mined blocks, with a handful of choices against a $$2^{-64}$$ event per pair of keys; and chance. At height `976,083` two keys of one PBC group (75 groups of `~2.19 M` keys) share a tag in about one build in $$10^5$$, and a query for a key that is not in the database meets a matching slot with probability $$\approx 2^{-54}$$ (OnionPIR, `988` slots probed) or $$2^{-61}$$ (DPF / HarmonyPIR, `8` slots).
- **Why not a wider tag**: DB V3 was first specified with a 16-byte tag, against the search under a known seed. On mainnet that made the OnionPIR INDEX table `+60%` (`23 B` slots, `322` per bin) and the DPF / HarmonyPIR INDEX bins `84 B` (`+61.5%`), and an OnionPIR batch cost `+12.2%` more server CPU than in DB V2 instead of less (§3.4). The 8 extra bytes bought margin against an attack the seed already rules out.
- **The build refuses the chance case**: `build_cuckoo_generic` and `gen_3_onion` check that no two keys of a PBC group share a tag and that none has the tag `0`, the empty-slot marker ([`tag_check.rs`](../tools/db-builder/src/tag_check.rs)). The build stops, and a build at another anchor height has other tags; the build does not search for a seed, which would give the builder a choice. A DB V2 build could only report the pair, since its collisions held under every seed.
- **Clients return an ambiguous entry unverified**: two slots with the queried tag that point to different data, in one bin or across the two cuckoo bins, leave the query running as for any found script (the first match is used, so the rounds on the wire do not differ) and its result with `merkle_verified = false`, whatever the Merkle proofs say (`tag_matches.rs` in `pir-sdk-client`, `TagMatches` in `web/src/scan.ts`). A key whose two cuckoo bins are one bin sees its slot twice; that is not ambiguous.
- **DPF & HarmonyPIR**: wire opcodes (`0x11`/`0x21`/`0x33`/`0x34` and `0x41`–`0x49`) and the bin widths (`52 B` INDEX, `132 B` CHUNK) are unchanged from DB V2; the tables differ from the DB V2 ones in their keys, tags, seeds and header magic. The bucket Merkle trees of these two engines keep their sibling rounds (`0x33`); only OnionPIR lost its sibling queries (§3).
- **Direct ORAM (`apps/oram-server`)**: `REQ_ORAM_LOOKUP_V2 = 0x61` / `RESP_ORAM_LOOKUP_V2 = 0x61` carry `[count x 32B scripthash]`, paired with 32-byte keys in the Direct ORAM index records. The DB V2 request `0x60`, which carried `[count x 20B scripthash]`, is removed and its opcode retired.

---

## 3. OnionPIR In-Bin Merkle Authentication (Eliminating Sibling FHE Rounds)

### 3.1 DB V2 Sibling-PIR Bottleneck (Measured on Production `CONFIG_N4096_K1_COMP`)
This section records what DB V2 cost while it was in production; none of it is in the current tree. In DB V2 (`entry_size = 7,680 B`), OnionPIR built 155 arity-240 (`7,680 / 32`) per-group Merkle trees (`75` INDEX + `80` CHUNK), cached level `1..top` publicly (`merkle_onion_tree_tops.bin`, `229,684 B`), and served level-0 sibling rows (`19` INDEX rows/group, `69` CHUNK rows/group at height `976,083`) via dedicated OnionPIR sibling tables (`0x53` / `0x55`):

- **50.0% of all FHE queries were Merkle siblings**: a constant-shape 60-address batch sent `150` INDEX (`0x51`) + `80` CHUNK (`0x52`) + `2 × 75` INDEX sibling (`0x53`, two cuckoo probes) + `80` DATA sibling (`0x55`) = **`460` FHE queries**, of which **`230` (`50.0%`)** only fetched level-0 Merkle sibling hashes.
- **50.9% of batch wire bandwidth**: at `30,752 B`/query and `24,576 B`/response, the three sibling rounds plus two tree-top fetches (`459,378 B`) consumed **`13.19 MB`** out of the `25.91 MB` of a batch that fetched the tree-tops twice. The last DB V2 clients fetched them once per connection and database (`229,689 B`) and sent neither fetch in later batches.
- **Server & client compute overhead**: on `pir1` (Intel Core i7-8700 + Intel HEXL 1.2.6), the three sibling rounds cost `2 × 3,993 + 11,120 = 19,107 CPU-ms` (`1.74 s` wall) per batch, while the browser WASM client performed `230` extra FHE encryptions and `230` extra decryptions.

### 3.2 Asymmetric Tree Topology: Per-Group INDEX Trees vs. Global CHUNK Entry Tree
INDEX and CHUNK tables have fundamentally different physical layouts in OnionPIR and cannot share the same Merkle tree topology once sibling paths move inside the `7,680 B` FHE plaintext:

1. **INDEX (`75` independent per-group bin arrays) -> `75` per-group binary Merkle trees**:
   - INDEX must authenticate **both hits and non-membership** (proving that neither of the two deterministic cuckoo bins in the assigned PBC group contains the queried tag, including empty or partially filled bins).
   - Every INDEX bin `(g, b)` reserves its trailing **`256 B`** (`[7424..7680)`) for the bottom $$d_{\text{in}} = 8$$ binary Merkle sibling hashes (`8 × 32 B`), leaving **`7,424 B`** (`[0..7424)`) for slots (`⌊7,424 / 15⌋ = 494` slots × `15 B = 7,410 B`, plus `14 B` zero padding in `[7410..7424)`).
   - Compared to the `512` slots/bin of DB V2, `index_bins_per_table` grows by `512 / 494 - 1 = +3.64%` (measured on mainnet `976,083`: `4,512 -> 4,676` bins/group, binary tree height $$\lceil \log_2(4,676) \rceil = 13$$).
   - **Domain-separated leaf hash (over payload slice `[0..7424)` only)**:
     $$\text{leaf}_{\text{index}}(g, b) = \text{SHA-256}(\texttt{"BPIR\_ONION\_INDEX\_V3\textbackslash0"} \parallel \text{le16}(g) \parallel \text{le32}(b) \parallel \text{bin}_{g,b}[0..7424])$$
     Hashing `[0..7424)` rather than `[0..7680)` avoids circular dependency with the sibling hashes written into `[7424..7680)` while binding the exact group and bin index.
   - **Public INDEX tree-tops**: the tree-top of a group is its level-8 nodes, $$\lceil \text{bins} / 256 \rceil$$ hashes: `19` (`608 B`) at `4,676` bins/group, **`45,600 B` (`45.6 KB`)** across all 75 groups (at `2×` mainnet growth to `~9,350` bins/group the tree-tops are `88.8 KB` while the in-bin suffix stays fixed at `256 B`). A client recomputes each root from the level-8 nodes.

2. **CHUNK (deduplicated physical entry pool shared across `80` PBC groups) -> `1` global `entry_id`-bound binary Merkle tree**:
   - **Why per-group bin trees fail for in-bin CHUNK paths**: in [`gen_2_onion.rs`](../tools/db-builder/src/gen_2_onion.rs) and `unified_server/onion.rs`, each packed physical record `entry_id ∈ [0, E)` is placed into 3 different PBC groups at 3 independent cuckoo bin indices (which would require `3 × 256 = 768 B` of distinct group sibling paths), and every empty cuckoo bin across all `80 × chunk_bins_per_table` slots aliases a single shared all-zero NTT entry (`zero_entry` at index `E`), which cannot carry `80 × chunk_bins_per_table` distinct per-bin Merkle paths.
   - **Resolution**: a client only inspects a CHUNK response when INDEX already matched and authenticated `(entry_id, byte_offset, num_entries)` under `leaf_index(g, b)`; for non-matching queries, the CHUNK query is a constant-shape dummy whose decrypted plaintext is discarded, so **CHUNK empty bins never require non-membership proofs**.
   - Every physical entry `e ∈ [0, E)` packs up to **`7,424 B`** of varint-serialized UTXO data in `entry_e[0..7424)` (zero-padded) and stores its own bottom $$d_{\text{in}} = 8$$ binary sibling hashes in `entry_e[7424..7680)`.
   - **Domain-separated leaf hash binding `entry_id`**:
     $$\text{leaf}_{\text{chunk}}(e) = \text{SHA-256}(\texttt{"BPIR\_ONION\_ENTRY\_V3\textbackslash0"} \parallel \text{le32}(e) \parallel \text{entry}_e[0..7424])$$
     Binding `le32(e)` in the leaf hash prevents a malicious server from substituting another valid physical entry without consuming 4 payload bytes inside the plaintext (the client already knows target `e` from the verified INDEX slot).
   - **Public CHUNK tree-top**: shrinking CHUNK payload from `7,680 B` to `7,424 B` (`-3.33%`) increases `total_packed_entries` on mainnet `976,083` from `407,104` to `E' = 421,405` (`+3.51%`; `chunk_bins_per_table` `16,348 -> 16,909`, tree height $$\lceil \log_2(421,405) \rceil = 19$$). Caching the level-8 subtree roots requires $$\lceil 421,405 / 256 \rceil = 1,647$$ hashes = **`52,704 B` (`~52.7 KB`)**.

3. **Internal nodes, `onion_super_root`, and `onion_prepare` pipeline**:
   - An internal node is `SHA-256(left ‖ right)` (`merkle::compute_parent_n`); a node without a right-hand sibling, at the boundary of `index_bins_per_table` or `total_packed_entries`, is paired with `ZERO_HASH`. Every tree has at least 8 levels above its leaves, so a tree of 256 leaves or fewer still gives each leaf a full path, and its tree-top is its root. Leaves are told from internal nodes by their domain prefix and length. The shared implementation is `pir_core::onion_merkle_v3`, mirrored by `web/src/onion-merkle-v3.ts` against the same test vectors.
   - `onion_super_root` commits to the `75` INDEX roots followed by the `1` global CHUNK root (`76 × 32 = 2,432 B`):
     $$\text{onion\_super\_root} = \text{SHA-256}(\texttt{"BPIR\_ONION\_SUPER\_ROOT\_V3\textbackslash0"} \parallel r_{\text{idx},0} \parallel \cdots \parallel r_{\text{idx},74} \parallel r_{\text{chunk}})$$
   - `gen_4_build_merkle_onion` computes the `75 + 1` binary trees from the `[0..7424)` payloads, populates `[7424..7680)` in `onion_index_bins.bin` and `onion_packed_entries.bin` in place before `MANIFEST.toml` / `root-bundle-payload.bin` hashing, and writes `merkle_onion_tree_tops.bin` (the level-8 nodes of the 76 trees, `99,220 B` at height `976,083`) + `merkle_onion_roots.bin` + `merkle_onion_root.bin`. The DB V2 files `onion_{index,data}_bin_hashes.bin` and `merkle_onion_sib_rows_{index,data}.bin` have no DB V3 counterpart, and `onion_prepare` derives two tables, `onion_shared_ntt.bin` and `onion_index_all.bin`, over the full `7,680 B` (`payload || path`) plaintexts.

### 3.3 Wire Protocol & Quantitative Comparison
OnionPIR clients:
1. Fetch `merkle_onion_tree_tops.bin` (`99,220 B` at height `976,083`) **once** per connection and database (`0x54`), verify that its `75 + 1` roots hash to the attested `onion_super_root`, and keep it for the connection.
2. Execute `REQ_ONIONPIR_INDEX_QUERY` (`0x51`, `150` FHE queries) and `REQ_ONIONPIR_CHUNK_QUERY` (`0x52`, `80` FHE queries), verifying each decrypted bin's `[0..7424)` payload against its `[7424..7680)` 8-level path up to the cached level-8 tree-top node. There is no sibling round. The DB V2 sibling requests `0x53` and `0x55` are removed with their tables, and a server built from the current tree answers them as it answers any unknown request, with `unsupported request` (§5.4).

| Metric (Mainnet 976,083 scale, `CONFIG_N4096_K1_COMP` `7,680 B`, 60-spk batch) | DB V2 (Sibling FHE-PIR) | Alternative `b2` (Client 52.7 MB Leaf Prefetch, Rejected) | DB V3 In-Bin Merkle (`b1`, Selected) |
| --- | ---: | ---: | ---: |
| FHE queries per batch (constant shape) | `460` (`230` data + `230` sib) | `230` (`-50.0%`) | **`230` (`150` INDEX + `80` CHUNK, `-50.0%`)** |
| Per-batch wire traffic (warm tree-top cache) | `25.45 MB` (`25.68 MB` on a connection's first batch) | `12.73 MB` | **`12.73 MB` (`-50.0%`; `4,613,408 + 2,460,488` B up, `3,687,008 + 1,966,408` B down, as measured against a local DB V3 server)** |
| Cold-start Merkle metadata download | `0.23 MB` (once per connection) | `52.68 MB` (all leaf hashes, uncompressible) | **`0.10 MB` (`45.6 KB + 52.7 KB`, cached)** |
| `pir1` sibling server CPU saved per batch | baseline (`317.9 CPU-s` total) | `-19.1 CPU-s` (`-1.74 s` wall) | **`-19.1 CPU-s` (`-1.74 s` wall) + `-460` WASM FHE ops** |
| Derived NTT sibling tables on server | `256.42 MB` | `0` (if all clients prefetch) | **`0` (`onion_prepare` derives none, `DERIVED.toml` lists none)** |

The CPU row counts the sibling rounds only. A DB V3 query also scans slightly larger tables; §3.4 has the measured sizes and the net effect.

### 3.4 Mainnet Trial Build (Height `976,083`)
This build predates the attested one of §5.2 and was run while DB V2 was in production: `scripts/build_full.sh` (then selected with `DB_SCHEMA=3`; the script now builds DB V3 and nothing else) on the production snapshot (`txoutset_976083.dat`, `9,314,184,426 B`), with the 8-byte tag (`#542`), Apple M2 Ultra, snapshot and output on one external volume. The build took `458 s` wall (`1,148 s` user), of which `onion_prepare` `75 s`, with a peak resident set of `19.8 GB` (mapped files included). No PBC group had two keys with one tag. The output is a development database: no evidence was minted for it.

| Value | DB V2 (in production at the time) | DB V3 (measured) |
| --- | ---: | ---: |
| OnionPIR `index_bins_per_table` (75 groups) | `4,512` | `4,676` (`+3.63%`) |
| OnionPIR `total_packed_entries` | `407,104` | `421,405` (`+3.51%`) |
| OnionPIR `chunk_bins_per_table` (80 groups) | `16,348` | `16,909` |
| `onion_index_bins.bin` | | `2,693,376,000 B` |
| `onion_packed_entries.bin` | | `3,236,390,400 B` |
| `merkle_onion_tree_tops.bin` | `229,684 B` | `99,220 B` |
| `onion_index_all.bin` (NTT form) | `11,206,659,668 B` | `11,599,875,668 B` (`+3.51%`) |
| `onion_shared_ntt.bin` (NTT form) | `13,340,016,640 B` | `13,808,631,808 B` (`+3.51%`) |
| Derived tables in total | `~24.8 GB` (with `256.42 MB` of sibling tables) | `25.41 GB` |
| DPF / Harmony `index_bins_per_table` | `577,442` (`52 B` bins) | `577,384` (`52 B` bins) |
| DPF / Harmony `chunk_bins_per_table` | `1,085,476` | `1,085,476` |
| Database directory / derived / intermediates | | `24.44 GB` / `25.41 GB` / `18.42 GB` |

`onion_super_root = d2bf6b27…cb8102`.

A local `unified_server` served this database. Its gas card listed `dpf_index_round=1406`, `onion_index_query=86999` and `onion_chunk_query=222319`, and no `onion_sibling_query`, the gas operation of the DB V2 sibling rounds, which is since removed. `pir-sdk-client` queried two funded scripts and two absent keys with OnionPIR, twice on one connection, and once with DPF-PIR against two such servers: every result verified (OnionPIR against the in-bin paths), the two balances equalled the ones the production DB V2 servers returned for the same height at the time, no sibling round was sent, and the tree-tops were fetched once (`99,225 B` on the wire). Each OnionPIR batch was `4,613,408 + 2,460,488 B` up and `3,687,008 + 1,966,408 B` down, the same as on the synthetic database of §3.3.

**Server cost of an OnionPIR batch.** An INDEX or CHUNK query costs CPU in proportion to the NTT bytes it scans. The `pir1` calibration of the gas table is `7,500` and `16,100` CPU-ms per GB; for DB V2 it also had `6,400` CPU-ms per sibling round, a gas operation that is removed with the sibling queries. With it, a DB V2 batch was `84,050 + 214,774 + 3 × 6,400 = 318,024` CPU-ms and a DB V3 batch is `86,999 + 222,319 = 309,318` CPU-ms: **`-2.7%`**. Dropping the sibling rounds saves `19,200` CPU-ms, and the `256 B` taken from every bin costs `2,949` on the INDEX scan and `7,545` on the CHUNK scan. The halving of FHE queries and of wire traffic in the table above does not depend on table size. The server maps about `0.6 GB` more.

**Measured on `pir1`** (Intel Core i7-8700, HEXL 1.2.6; 2026-12-12). A second `unified_server` (`main` at `a960a005`, which served both formats), listening on the loopback only, served first the DB V2 database then in production and then a DB V3 database built on `pir1` by the attested builder (`8611f3fd`). One client ran four constant-shape batches on a connection against each; the CPU time is that of the server process (`/proc/<pid>/stat`, all threads).

| Batch | DB V2 (CPU-ms) | DB V3 (CPU-ms) |
| --- | ---: | ---: |
| 1 (with key registration and the tree-top fetch) | `313,800` | `306,550` |
| 2 | `319,640` | `310,370` |
| 3 | `320,090` | `310,250` |
| 4 | `320,650` | `311,410` |
| Mean of 2 to 4 | `320,127` | `310,677` (**`-3.0%`**) |
| Wall time of a batch | `28.0 s` | `26.9 s` |

The gas model is within `0.7%` of both. The DB V3 build on `pir1` (Linux x86_64, `2,718 s` at `nice 19`) gave the 20 `server-db` files, the root payload and the derived NTT tables of the macOS build above, hash for hash.

The same build with the 16-byte tag first specified (`eee10fca`) gave `7,173` INDEX bins/group, a `17,930,653,268 B` INDEX table, `31.74 GB` of derived tables and a batch of `356,799` CPU-ms (`+12.2%`); §2.3 has the reasoning that led to the 8-byte tag.

---

## 4. Versioned Schema & Attestation

### 4.1 Cuckoo File Headers (`cuckoo.rs`), Markers (`schema_marker.rs`) & Seeds (`seeds.rs`)
- **Cuckoo & Onion file headers**: a header's magic is the table's base magic XORed with a DB V3 marker, `ANCHOR_MAGIC_V3_SNAPSHOT_XOR` or `ANCHOR_MAGIC_V3_DELTA_XOR` ([`crates/protocol/core/src/cuckoo.rs`](../crates/protocol/core/src/cuckoo.rs), [`tools/db-builder/src/onion_schema.rs`](../tools/db-builder/src/onion_schema.rs)), followed by the chain anchor (`36 B` for a snapshot, `72 B` for a delta). The markers differ from those of DB V2. `read_cuckoo_header_with_anchor` and the servers' Onion loaders accept these two magics and reject every other one, so a DB V2 table is refused by name at startup and not misread (the slot widths are those of DB V2; an OnionPIR bin ends in its `256 B` Merkle suffix).
- **Intermediate stage guards**: headerless builder intermediates carry `<file>.schema` (`3\n`), written and checked by [`tools/db-builder/src/schema_marker.rs`](../tools/db-builder/src/schema_marker.rs). A stage refuses an input without the marker: a length check cannot tell a file of 32-byte keys from one of another width, so an unmarked DB V2 intermediate is never built from. The stages have no schema option, and `--schema-v3` is an unknown option to them.
- **Chain-derived seed domain separation**: [`crates/protocol/core/src/seeds.rs`](../crates/protocol/core/src/seeds.rs) derives every seed under the tag prefix `BitcoinPIR/seed/v2/` (`SnapshotSeeds::derive_v3`, `DeltaSeeds::derive_v3`). DB V2 derived under `BitcoinPIR/seed/v1/`, so tables of the two formats anchored at the same `(block_hash, block_height)` never shared `master_seed` or `tag_seed`.

### 4.2 Catalog & Client SDK Types
- **Catalog**: `REQ_GET_DB_CATALOG_V2 = 0x16` is the one catalog request. Its response lists every database, then a seed block (master seeds and chain anchor per database), then a schema block with one record per database (`schema_version: u8`, `script_hash_len: u8`, `tag_size: u8`). The record is `(3, 32, 8)`: a server writes no other, and `pir-sdk-client` and the web client reject a catalog without the schema block or with another record. The legacy request `0x02`, which showed pre-V3 clients the DB V2 entries only, is removed, and clients no longer fall back to it.
- **HarmonyPIR Hint Cache**: [`crates/sdk/client/src/hint_cache.rs`](../crates/sdk/client/src/hint_cache.rs) closes the fingerprint preimage and the blob header of a cached hint set with the schema record `[3, 32, 8]` (`SCHEMA_RECORD`), so a blob written for a database of another schema fails the check and is fetched again.

### 4.3 Attested Builder Evidence (`pir-db-attest`)
In [`crates/trust/db-attest/src/lib.rs`](../crates/trust/db-attest/src/lib.rs) and [`crates/trust/db-attest/src/v3.rs`](../crates/trust/db-attest/src/v3.rs):
- `EVIDENCE_VERSION_V3 = 3` is the only evidence version that is verified, and `EVIDENCE_V3_DOMAIN`, `REPORT_DATA_V3_DOMAIN` and `PARAMS_HASH_V3_DOMAIN` are the only digest, `REPORT_DATA` and parameter-hash domains. They differ from those versions 1 and 2 had, which are removed with `BuildParamsV2`.
- `OnionQueryLayoutV2::v3` (the type keeps its name; it is the Onion layout of version 2 and version 3 evidence) and `BuildParamsV3::encode` (and its mirrors in `vendor/rootbundle` and `web/src/oram-source-proof.ts`) commit to the in-bin Merkle geometry. The `u16` after `merkle_hash_bytes`, a zero pad in the version 2 encoding, is `in_bin_merkle_levels`, and `merkle_arity` follows it (`102`-byte encoding):
  - `in_bin_merkle_levels: u16 = 8` (`256 B` suffix; `0` in version 2 evidence)
  - `merkle_arity: u16 = 2` (binary trees; `entry_size / 32 = 240` in version 2 evidence)
  - `index_slot_size: u16 = 15`, `tag_bytes: u16 = 8`, `index_slot_bytes: u16 = 13` (the DB V2 widths; the schema of a layout is told by `in_bin_merkle_levels`)
  - `index_slots_per_bin: u16 = ((entry_size - 256) / 15) as u16` (`494` at `entry_size = 7,680`)
- Evidence of versions 1 and 2, the evidence of databases with 20-byte script keys, is not verified anywhere: `ProofBundle::verify`, `evidence_digest` and `report_data_for_evidence_bytes` refuse every version but 3, and the servers refuse a database whose evidence is of another version. `BuildEvidence::decode` and `BuildEvidence::encode` still read and write versions 1 and 2, with `OnionQueryLayoutV2::current` as the layout version 2 evidence decodes to. That codec is kept for the vendored Direct ORAM image builder (`bitcoinpir-oram`), which reads the version of the evidence it is given and whose tests encode evidence of those versions; decoding verifies nothing. The first design kept the DB V2 verifiers for historical audit, and §5.4 records why that was dropped.

---

## 5. Status: Migration Complete

### 5.1 In Production
Since 2026-12-13, 08:25 UTC, every production host lists one database: `db 0`, the DB V3 snapshot of mainnet block `976,083` (run `mainnet_976083_v3_8611f3f_20261212`, §5.2). No host holds a DB V2 database, and no client asks for one.

| Host | Serves | Release |
| --- | --- | --- |
| `pir1` (no TEE) | DPF, the HarmonyPIR hint pool, OnionPIR | `unified_server` r16 (`a963fbb5`) |
| The MacBook node (no TEE) | the second DPF server, HarmonyPIR queries | `unified_server` r16 (`a963fbb5`) |
| The Direct ORAM host (SEV-SNP) | Direct ORAM, rebuilt at boot from the DB V3 inputs | `oram_server` r18 (`38fe1091`) |

- **HarmonyPIR** is served from `pir1`'s hint pool, which is computed for `db 0`. While the DB V3 snapshot was `db 1` (§5.3, phase 2) a free connection could not reach it with HarmonyPIR; with DB V3 as `db 0` that limitation is gone.
- **The releases in production were built before the DB V2 code was removed** (§5.4, `#574`). Those binaries still answer the removed requests, but they list no DB V2 database to answer them from. A server built from the current tree answers `0x02`, `0x0a`, `0x53`, `0x55` and `0x60` with its ordinary error for an unknown request (`unsupported request 0x..`) and refuses, at startup and by name, to load a database that is not DB V3.
- **The web client** pins the proof of this database for every engine (`MAINNET_976083_V3_DB_PROOF_PIN` in `web/src/attest-pin.ts`, `dbId: 0`) and publishes the evidence under `web/public/proofs/oram-source/mainnet-976083-7680-v3` with the trust-chain manifest `snapshot_976083_v3_db0.json`. The pin of the Direct ORAM host (`PIR2_TIER3_PIN`) carries the `MEASUREMENT` of the r18 runtime image.

### 5.2 Attested Build of Mainnet `976,083`
- **Attested builder**: the attested builder (outside this repository) is its own implementation of every stage and does not run `tools/db-builder`. It has the `BuildParamsV3` encoding (`rootbundle-v0.2.0`), and `attested-builder#16` added `DB_SCHEMA=3` snapshot and delta builds with BuildEvidence version 3. A mainnet `976,083` build from that branch has the `onion_super_root` and the seven OnionPIR files of §3.4 byte for byte; `unified_server` served it and `pir-sdk-client` queried it with OnionPIR and DPF-PIR; `pir-db-attest` accepts its evidence. `gen_1_build_utxo_chunks` used to write chunks in the order of a randomly seeded `HashMap`, so two runs of `tools/db-builder` gave different DPF tables; it now writes groups in script-key order within a partition, as the attested builder does, and on mainnet `976,083` the chunk and INDEX files, both DPF cuckoo tables, the bucket Merkle files, `top100_addresses.bin` and `whale_addresses.txt` of the two implementations are byte-identical as well (15 files).
- **Measured builder runner**: `scripts/dracut/97bpir-builder-tier3-init/bpir-builder-run.sh` has one mode, `native-full-build-v3-snapshot`. It hands the pipeline `DB_SCHEMA=3` and publishes `latest` only on verified predecessor-free BuildEvidence version 3, and `scripts/build_uki_attested_builder_tier3.sh` pins the attested-builder commit `8611f3fd`, the first with DB V3. The runner has no delta mode: the only one it had built DB V2 deltas and is removed.
- **SEV-SNP evidence** (2026-12-12): the producer UKI `attested-builder-20261212T022917Z-8d2f69151d19.efi` (sha256 `8d2f69151d19870f3815567f6033d6702f3a35e5c66c04a573391b84213253b6`; built on `pir1`, kernel `7.0.0-44`; builder binary `b1ee513e…fa270e` of commit `8611f3fd`) ran `native-full-build-v3-snapshot` on the SEV-SNP host (VPSBG `26939`, EPYC 7713P, 4 vCPUs, 7 GB) over the snapshot the DB V2 database then in production had been built from (`txoutset_976083.dat`, sha256 `1117c226a17f9b066a39b4edd6e0b70fd0f3309098ad2cc2cdb8fa5c13c0c6ed`), with `PRUNE_INTERMEDIATES=1`, in `3,607 s`.

| Value | |
| --- | --- |
| Report `MEASUREMENT` | `adfd4bcf816dcd0498218f1b8d6ad29de6fd001b020da0dc61ec390a9f6ed330d5fbc0b355530a164e173b959b985bc9` |
| `build-evidence.bin` (version 3, `full_build`, no predecessor) | sha256 `0f96b59ecf6cb818697e1da95ad9a1480ce3a8d444b30ceab321c7cfe8a42e63` |
| `build-evidence.sev-snp-report.bin` | sha256 `155bca2cc4b9735123de554ee3183d68ce19b99ead1fda5c3196fee91fd5b605` |
| `evidence_digest` (`REPORT_DATA[..32]`) | `23b00dee9de471b038f57127843865bfd40326c2c317ef97d3ab96cb3de51a4c` |
| `params_hash` | `4cd1d27c…eb8723` |
| `root_bundle_payload_sha256` | `654e90618cd7e6f4bc06d4536a5763a0d1d0590898330846acb38999886225b3` |
| `database_manifest_sha256` | `3ac31a9c25123ddf2df7b5dd5dc03fa795ba583e828dbb142803e92cd5b574b7` |
| `all_artifacts_manifest_sha256` | `e9056330ff028bbfb32d0a4fe2ef2f4a8acba0ed0b65e47edb8b7ba3a88bde74` |
| `server_db_manifest_sha256` | `2aadf73fe60032881ccd286426638e9caf8ba1061f63401a6b63589326f9f26c` |
| `bucket_super_root` | `9235b798…ba19de` |
| `onion_super_root` | `d2bf6b27…cb8102` |

The builder binary, `params_hash` and the two super-roots are abbreviated: a client pins them, and their full values are in `MAINNET_976083_V3_DB_PROOF_PIN` of `web/src/attest-pin.ts` alone. The `MEASUREMENT` is the one `sev-snp-measure` predicted offline for that UKI. `pir-attest-verify` accepts the report against the AMD Milan ARK → ASK → VCEK chain with the production floor (TCB `4,0,29,222`), and `bpir-admin db-proof verify` accepts the directory with the anchor, MuHash, both super-roots, builder commit and binary, network magic and `params_hash` given as expectations. Both manifests, the root payload and `server-db/MANIFEST.toml` are byte-identical to those of two builds of the same commit on `pir1`, whose `onion_super_root` is the one of §3.4. The run directory `mainnet_976083_v3_8611f3f_20261212` on `pir1` holds this evidence beside the `pir1` build's data files, checked there against the attested `database.manifest.sha256`; the SEV-SNP host keeps the evidence and `oram-direct-inputs`.

### 5.3 The Migration as Carried Out
The plan had four phases. All four were carried out, the last two on one day. Times are UTC.

1. **Phase 1 — both formats in the code.** Before the attested build, `main` built, served, queried and verified DB V2 and DB V3: the stages took a schema switch, the servers and clients chose the format per catalog entry, and `pir-db-attest` verified evidence of versions 1, 2 and 3.
2. **Phase 2 — attested DB V3 build, served beside DB V2** (2026-12-12 and the morning of 2026-12-13).
   - 2026-12-12: the build of §5.2. `onion_prepare` derived its NTT tables on `pir1` in `91.6 s` (`25,408,507,476 B`), and `pir1` (r16) listed the database as `db 1` after the DB V2 snapshot, `db 0`. Loading both took `182 s` at startup; the process held `3.9 GB` of anonymous memory once loaded, and `67 GB` of the tables were resident after queries on both databases.
   - `pir-sdk-client` verified the live proofs of both databases against their builder, `params_hash` and super-roots, and queried two funded scripts and an absent key with OnionPIR in each format: every result verified, and the two balances were the same in both.
   - 2026-12-13: the MacBook node added the database as `db 1`: the 20 `server-db` files and the proof files, checked there against the attested manifest. Its role loads no OnionPIR tables, so it needs no derived directory. A DPF sync with 32-byte keys against the production pair verified two funded scripts and an absent key, with the balances of the DB V2 sync.
3. **Phase 3 — switchover** (2026-12-13). The Direct ORAM host switched to the DB V3 snapshot as its only database with the runtime image r17 (between 06:50 and 07:00), replaced by r18 (between 07:40 and 07:50; the same database). The MacBook node dropped DB V2 at 08:23 and `pir1` at 08:25. On each host the DB V3 snapshot became `db 0`.
4. **Phase 4 — DB V2 removed** (2026-12-13). The plan was to retire DB V2 after active clients had migrated. The owner decided instead that DB V2 disappears at once, so old clients were given no grace period. The DB V2 database files were deleted from the three hosts the same day; the Bitcoin Core snapshots and the small evidence files of each generation were kept. The code followed the same day (§5.4).

### 5.4 Removed from the Code
The removal was made in six changes on 2026-12-13: the live tests (`#569`), the pins, the published proofs and the data-bundle descriptor (`#570`), the web client (`#571`), the build side (`#572`), the SDK (`#573`), and the servers, `pir-core` and the evidence verifier (`#574`).

- **Wire and servers**: the requests `0x02` (legacy catalog), `0x0a` (proof bundle version 1), `0x60` (Direct ORAM lookup of 20-byte keys) and `0x53` / `0x55` (OnionPIR Merkle sibling queries), with their handlers, the loading of sibling tables and the sibling gas operation. The opcodes are retired, not free for reuse (`RETIRED_OPCODES`). `databases.toml` has no `proof_dir` key any more, and a file that sets it is rejected; the proof of a database is `proof_v2_dir`.
- **`pir-core`**: the 20-byte hashes, the `BitcoinPIR/seed/v1/` seeds, the DB V2 header writers and readers, and the DB V2 record sizes. The DB V3 known-answer vectors are unchanged.
- **Build side**: the `--schema-v3` switch of the stages and the selection by `DB_SCHEMA`. The stages build DB V3 and nothing else; `scripts/build_full.sh`, `scripts/build_delta.sh`, `scripts/build_delta_onion.sh` and `scripts/build_db_manifest.sh` stop on a `DB_SCHEMA` other than `3`. The DB V2 delta mode of the measured runner went with it (§5.2). The vendored Direct ORAM image builder (`vendor/bitcoinpir-oram`) is outside this removal: its `build-direct` command keeps the `--schema-v3` option, which the Direct ORAM runtime image passes, and its code for 20-byte keys.
- **Clients**: the 20-byte script key and every choice by schema in `pir-sdk`, `pir-sdk-client`, `pir-sdk-wasm` and `web/`, and the fallback to the `0x02` catalog.
- **Published DB V2 evidence, pins and descriptors**: the DB V2 pin and evidence of the `976,083` generation (`web/public/proofs/oram-source/mainnet-976083-7680-v2`) and three trust-chain manifests, `snapshot_976083.json`, `snapshot_976083_7680.json` and `snapshot_976083_v3.json`, the last of which named the DB V3 snapshot as `db 1` (`#570`); the older DB V2 evidence the server tests used, `web/public/proofs/oram-source/mainnet-948454-v2` and `delta-940611-948454-v2`, and the descriptor `deploy/data-bundles/948454` (`#574`). These are the copies in the repository; the evidence files of each generation were kept (§5.3).
- **Verification of BuildEvidence versions 1 and 2.** The plan (phase 4) and the first form of §4.3 kept the DB V2 verifiers in `pir-db-attest` so that old proof bundles would go on verifying, for historical audit. That decision is overruled: versions 1 and 2 are verified nowhere. `pir-db-attest` still decodes and encodes them, for the vendored Direct ORAM image builder and its tests (§4.3), and that codec verifies nothing.

### 5.5 Still Open
- A DB V3 delta mode of the measured runner, and a mainnet DB V3 delta. The attested-builder repository supports DB V3 deltas, but no mainnet DB V3 delta has been built and none is planned for now.
- Deploying a server release built without the DB V2 code. On the Direct ORAM host this is a new runtime image, hence a new `MEASUREMENT` to pin.
- The attested-builder repository still defaults to DB V2 and contains its code.
