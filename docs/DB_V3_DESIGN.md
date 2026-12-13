# DB V3 Design: 256-bit `SHA-256` Script Keys and OnionPIR In-Bin Merkle Proofs

This document specifies the **DB V3** database format, which combines two incompatible layout upgrades into a single attested generation bump (`EVIDENCE_VERSION_V3 = 3`) so existing live DB V2 snapshots and deltas remain untouched:

1. **256-bit `SHA-256` script keys and seed-keyed INDEX tags**: replaces the 20-byte `HASH160(scriptPubKey)` index key with a 32-byte `SHA-256(scriptPubKey)` key, and the INDEX fingerprint tag `splitmix64(seed ⊕ fold(key))`, whose collisions do not depend on the seed, with 8 bytes of a keyed `SHA-256` over the seed and the key (§2.3).
2. **OnionPIR in-bin Merkle authentication**: embeds the bottom 8 binary Merkle sibling hashes (`256 B`) inside every `7,680 B` OnionPIR INDEX bin and CHUNK entry (leaving `7,424 B` of payload), replacing the external arity-240 sibling FHE-PIR tables (`0x53` / `0x55`) and cutting per-batch FHE queries from `460` to `230` (`-50.0%`) and wire traffic by `50.9%`.

---

## 1. Motivation & Quantum Security Bounds (`SHA-256` Script Keys)

### 1.1 DB V2 Baseline
Every Bitcoin output indexed by DB V2 is keyed by `HASH160(scriptPubKey) = RIPEMD160(SHA256(scriptPubKey))` (20 bytes):
- [`tools/db-builder/src/gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs): extracts UTXOs into `utxo_set.bin` using 68-byte records (`20B HASH160 + 32B txid + 4B vout + 8B amount + 4B height`) in DB V2 (`80 B` under `--schema-v3`).
- [`crates/protocol/core/src/params.rs`](../crates/protocol/core/src/params.rs): defines `SCRIPT_HASH_SIZE = 20`, `TAG_SIZE = 8`, `INDEX_SLOT_SIZE = 13`, and `INDEX_RECORD_SIZE = 25` alongside V3 constants (`32`, `8`, `13`, `37`).
- [`crates/sdk/core/src/types.rs`](../crates/sdk/core/src/types.rs) and [`web/src/hash.ts`](../web/src/hash.ts): support both 20-byte `HASH160` (DB V2) and 32-byte `SHA-256` (DB V3) script keys selected per catalog entry.

### 1.2 Classical vs. Quantum Bounds
| Component | Primitive | Output Bits | Classical Preimage | Quantum Preimage (Grover) | Classical Collision | Quantum Collision (BHT / CNS) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| DB V2 Script Key | `RIPEMD160(SHA256(spk))` | 160 | $$2^{160}$$ | $$\approx 2^{80}$$ | $$2^{80}$$ | $$\approx 2^{53.3}$$ (BHT) / $$\approx 2^{64}\text{--}2^{80}$$ (CNS) |
| DB V3 Script Key | `SHA-256(spk)` | 256 | $$2^{256}$$ | $$\approx 2^{128}$$ | $$2^{128}$$ | $$\approx 2^{85.3}$$ (BHT) / $$\approx 2^{102}\text{--}2^{128}$$ (CNS) |
| DB V2 Index Tag | `splitmix64` (keyed by public `tag_seed`) | 64 | $$2^{64}$$ | $$\approx 2^{32}$$ | $$2^{32}$$ | $$\approx 2^{21.3}$$ |
| DB V3 Index Tag | Keyed `SHA-256` over seed and key, truncated | 64 | $$2^{64}$$ | $$\approx 2^{32}$$ | $$2^{32}$$ | $$\approx 2^{21.3}$$ |

Notice two distinct considerations:
1. **BIP-360 P2MR (`bc1z...`, `OP_2 <32B>`) works on DB V2 today**: both [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) and the address decoders in [`web/src/hash.ts`](../web/src/hash.ts) and Rust's `bitcoin` crate hash raw `scriptPubKey` bytes (`5220 || 32B`), so SegWit v2–v16 outputs are already representable and queryable under `HASH160`.
2. **Database collision surface under quantum adversaries**: `HASH160` truncates to 160 bits, and upgrading to 256-bit `SHA-256(scriptPubKey)` raises the script-key collision margin from ~53–80 bits to ~85–128 bits. The two tag rows give the cost of a search under a known seed and are the same for both schemas. What differs is whether such a search is of any use: a DB V2 collision holds under every seed, a DB V3 one only under a seed that does not exist until the database is fixed (§2.3).

---

## 2. Byte & Layout Impact Across Pipeline and Engines

### 2.1 Intermediate Build Pipeline & Parameters
Under the pinned OnionPIR parameter set `CONFIG_N4096_K1_COMP` (`entry_size = 7,680 B`, see [`ONIONPIR_PARAMETERS.md`](./ONIONPIR_PARAMETERS.md)):

| Artifact / Constant | DB V2 (20B `HASH160`, 8B Tag, Sibling PIR) | DB V3 (32B `SHA-256`, 8B keyed Tag, In-Bin Merkle) | Source |
| --- | ---: | ---: | --- |
| `SCRIPT_HASH_SIZE` | 20 B | 32 B | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `utxo_set.bin` entry | 68 B | 80 B (+12 B) | [`gen_0_utxo_set.rs`](../tools/db-builder/src/gen_0_utxo_set.rs) |
| `INDEX_RECORD_SIZE` | 25 B | 37 B (+12 B) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `onion_index.bin` record | 27 B | 39 B (+12 B) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |
| `TAG_SIZE` | 8 B | 8 B (keyed `SHA-256`) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `INDEX_SLOT_SIZE` (DPF / Harmony) | 13 B (`8 + 4 + 1`) | 13 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| DPF / Harmony INDEX bin (`slots_per_bin = 4`) | 52 B | 52 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| `CHUNK_SLOT_SIZE` & CHUNK bin (`slots_per_bin = 3`) | 44 B / 132 B | 44 B / 132 B (unchanged) | [`params.rs`](../crates/protocol/core/src/params.rs) |
| OnionPIR plaintext (`entry_size`) | 7,680 B (`7,680 B` payload) | 7,680 B (`7,424 B` payload + `256 B` Merkle) | [`ONIONPIR_PARAMETERS.md`](./ONIONPIR_PARAMETERS.md) |
| OnionPIR INDEX slot (`tag + id + off + cnt`) | 15 B (`8 + 4 + 2 + 1`) | 15 B (unchanged) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |
| OnionPIR INDEX `slots_per_bin` | 512 (`7,680 / 15`) | 494 (`⌊7,424 / 15⌋`, 14 B pad + 256 B path) | [`gen_3_onion.rs`](../tools/db-builder/src/gen_3_onion.rs) |

### 2.2 Key Folding (`hash.rs` and `web/src/hash.ts`)
[`crates/protocol/core/src/hash.rs`](../crates/protocol/core/src/hash.rs) and [`web/src/hash.ts`](../web/src/hash.ts) unpack 20-byte V2 keys via `sh_a` (`[0..8)`), `sh_b` (`[8..16)`), and `sh_c` (`[16..20)` as `u32` LE). For DB V3 (32-byte keys):
- V3 helpers (`hash_for_group_v3`, `cuckoo_hash_v3`, `compute_tag_v3`) read four 64-bit little-endian words `sh_a..sh_d` (`[0..8)`, `[8..16)`, `[16..24)`, `[24..32)`), mixing all four words via `splitmix64` for PBC group assignment and cuckoo bin placement.
- `compute_tag_v3` derives the 8-byte tag as `SHA-256(b"BitcoinPIR/tag/v3\0" || tag_seed_le || script_hash_32)[..8]`. The seed is inside the hash, which the DB V2 tag (`splitmix64` of the seed XORed with the folded key) does not have.
- The 20-byte V2 path (`sh_a`, `sh_b`, `sh_c`) remains untouched so DB V2 tables stay byte-identical.

### 2.3 Tag Width, Threat Model & Engine Compatibility
- **What a tag is for**: an INDEX slot holds no script key. A client takes the slot whose tag equals the tag of its script, among the two cuckoo bins of the script's PBC group. Two keys with one tag in those bins would be served each other's UTXOs, with valid Merkle proofs, since the database is built as specified.
- **DB V2**: `tag = splitmix64(tag_seed ⊕ fold(key))`, where `fold` XORs the three words of the key. `splitmix64` is a bijection, so two keys share a tag exactly when their folds are equal, under every seed. A colliding key can be computed once ($$\approx 2^{64}$$ hash evaluations, $$\approx 2^{32}$$ Grover iterations) and then collides in every DB V2 database. What stands between it and a victim is placement: PBC groups and cuckoo bins depend on `master_seed`, which derives from the anchor block.
- **DB V3**: the seed is hashed with the key, and it derives from the hash of the anchor block (`SnapshotSeeds::derive_v3`; for a delta, from both anchor blocks). A database holds only outputs created up to its anchor block. When the seed of a database exists, its content is therefore already fixed: a key crafted against that seed cannot enter that database, and the next database has another seed. A search under a known seed has nothing to act on, at any tag width. This rests on the anchor block being the tip of the UTXO set the database is built from; a design that anchors elsewhere has to redo the argument.
- **Who is left**: the miner of the anchor block, who would have to find the collision and the proof of work together, the two costs multiplying; whoever picks the anchor height among mined blocks, with a handful of choices against a $$2^{-64}$$ event per pair of keys; and chance. At height `976,083` two keys of one PBC group (75 groups of `~2.19 M` keys) share a tag in about one build in $$10^5$$, and a query for a key that is not in the database meets a matching slot with probability $$\approx 2^{-54}$$ (OnionPIR, `988` slots probed) or $$2^{-61}$$ (DPF / HarmonyPIR, `8` slots).
- **Why not a wider tag**: DB V3 was first specified with a 16-byte tag, against the search under a known seed. On mainnet that made the OnionPIR INDEX table `+60%` (`23 B` slots, `322` per bin) and the DPF / HarmonyPIR INDEX bins `84 B` (`+61.5%`), and an OnionPIR batch cost `+12.2%` more server CPU than in DB V2 instead of less (§3.4). The 8 extra bytes bought margin against an attack the seed already rules out.
- **The build refuses the chance case**: `build_cuckoo_generic` and `gen_3_onion` check that no two keys of a PBC group share a tag and that none has the tag `0`, the empty-slot marker ([`tag_check.rs`](../tools/db-builder/src/tag_check.rs)). A DB V3 build stops, and a build at another anchor height has other tags; the build does not search for a seed, which would give the builder a choice. A DB V2 build can only report the pair.
- **Clients return an ambiguous entry unverified**: two slots with the queried tag that point to different data, in one bin or across the two cuckoo bins, leave the query running as for any found script (the first match is used, so the rounds on the wire do not differ) and its result with `merkle_verified = false`, whatever the Merkle proofs say (`tag_matches.rs` in `pir-sdk-client`, `TagMatches` in `web/src/scan.ts`). A key whose two cuckoo bins are one bin sees its slot twice; that is not ambiguous.
- **DPF & HarmonyPIR**: wire opcodes (`0x11`/`0x21`/`0x33`/`0x34` and `0x41`–`0x49`) and the bin widths (`52 B` INDEX, `132 B` CHUNK) are those of DB V2; the tables differ in their keys, tags, seeds and header magic.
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
   - `gen_4_build_merkle_onion --schema-v3` computes the `75 + 1` binary trees from the `[0..7424)` payloads, populates `[7424..7680)` in `onion_index_bins.bin` and `onion_packed_entries.bin` in place before `MANIFEST.toml` / `root-bundle-payload.bin` hashing, and writes `merkle_onion_tree_tops.bin` (the level-8 nodes of the 76 trees, `99,220 B` at height `976,083`) + `merkle_onion_roots.bin` + `merkle_onion_root.bin`. Neither `onion_{index,data}_bin_hashes.bin` nor `merkle_onion_sib_rows_{index,data}.bin` is emitted, and `onion_prepare` derives only `onion_shared_ntt.bin` and `onion_index_all.bin` over the full `7,680 B` (`payload || path`) plaintexts.

### 3.3 Wire Protocol & Quantitative Comparison
For a DB V3 database (`schema_version == 3`), OnionPIR clients:
1. Fetch `merkle_onion_tree_tops.bin` (`99,220 B` at height `976,083`) **once** per `(server, db_id, onion_super_root)` session cache and verify that its `75 + 1` roots hash to the attested `onion_super_root`.
2. Execute only `REQ_ONIONPIR_INDEX_QUERY` (`0x51`, `150` FHE queries) and `REQ_ONIONPIR_CHUNK_QUERY` (`0x52`, `80` FHE queries), verifying each decrypted bin's `[0..7424)` payload against its `[7424..7680)` 8-level path up to the cached level-8 tree-top node. `0x53` and `0x55` are never sent on DB V3 databases (servers keep `0x53`/`0x55` enabled only for side-by-side DB V2 databases).

| Metric (Mainnet 976,083 scale, `CONFIG_N4096_K1_COMP` `7,680 B`, 60-spk batch) | DB V2 (Sibling FHE-PIR) | Alternative `b2` (Client 52.7 MB Leaf Prefetch, Rejected) | DB V3 In-Bin Merkle (`b1`, Selected) |
| --- | ---: | ---: | ---: |
| FHE queries per batch (constant shape) | `460` (`230` data + `230` sib) | `230` (`-50.0%`) | **`230` (`150` INDEX + `80` CHUNK, `-50.0%`)** |
| Per-batch wire traffic (warm tree-top cache) | `25.45 MB` (`25.68 MB` on a connection's first batch) | `12.73 MB` | **`12.73 MB` (`-50.0%`; `4,613,408 + 2,460,488` B up, `3,687,008 + 1,966,408` B down, as measured against a local DB V3 server)** |
| Cold-start Merkle metadata download | `0.23 MB` (once per connection) | `52.68 MB` (all leaf hashes, uncompressible) | **`0.10 MB` (`45.6 KB + 52.7 KB`, cached)** |
| `pir1` sibling server CPU saved per batch | baseline (`317.9 CPU-s` total) | `-19.1 CPU-s` (`-1.74 s` wall) | **`-19.1 CPU-s` (`-1.74 s` wall) + `-460` WASM FHE ops** |
| Derived NTT sibling tables on server | `256.42 MB` | `0` (if all clients prefetch) | **`0` (eliminated from builder & `DERIVED.toml`)** |

The CPU row counts the sibling rounds only. A DB V3 query also scans slightly larger tables; §3.4 has the measured sizes and the net effect.

### 3.4 Mainnet Trial Build (Height `976,083`)
`DB_SCHEMA=3 scripts/build_full.sh` on the production snapshot (`txoutset_976083.dat`, `9,314,184,426 B`), with the 8-byte tag (`#542`), Apple M2 Ultra, snapshot and output on one external volume. The build took `458 s` wall (`1,148 s` user), of which `onion_prepare` `75 s`, with a peak resident set of `19.8 GB` (mapped files included). No PBC group had two keys with one tag. The output is a development database: no evidence was minted for it.

| Value | DB V2 (production) | DB V3 (measured) |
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

A local `unified_server` served this database. Its gas card lists `dpf_index_round=1406`, `onion_index_query=86999` and `onion_chunk_query=222319`, and no `onion_sibling_query`. `pir-sdk-client` queried two funded scripts and two absent keys with OnionPIR, twice on one connection, and once with DPF-PIR against two such servers: every result verified (OnionPIR against the in-bin paths), the two balances equal the ones the production DB V2 servers return for the same height, no sibling round was sent, and the tree-tops were fetched once (`99,225 B` on the wire). Each OnionPIR batch was `4,613,408 + 2,460,488 B` up and `3,687,008 + 1,966,408 B` down, the same as on the synthetic database of §3.3.

**Server cost of an OnionPIR batch.** An INDEX or CHUNK query costs CPU in proportion to the NTT bytes it scans. With the `pir1` calibration of the gas table (`7,500` and `16,100` CPU-ms per GB, `6,400` per sibling query), a DB V2 batch is `84,050 + 214,774 + 3 × 6,400 = 318,024` CPU-ms and a DB V3 batch `86,999 + 222,319 = 309,318` CPU-ms: **`-2.7%`**. Dropping the sibling rounds saves `19,200` CPU-ms, and the `256 B` taken from every bin costs `2,949` on the INDEX scan and `7,545` on the CHUNK scan. The halving of FHE queries and of wire traffic in the table above does not depend on table size. The server maps about `0.6 GB` more.

**Measured on `pir1`** (Intel Core i7-8700, HEXL 1.2.6; 2026-12-12). A second `unified_server` (`main` at `a960a005`), listening on the loopback only, served first the production DB V2 database and then a DB V3 database built on `pir1` by the attested builder (`8611f3fd`). One client ran four constant-shape batches on a connection against each; the CPU time is that of the server process (`/proc/<pid>/stat`, all threads).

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
- **Cuckoo & Onion file headers**: distinct V3 magic XOR masks in [`crates/protocol/core/src/cuckoo.rs`](../crates/protocol/core/src/cuckoo.rs) (`ANCHOR_MAGIC_V3_SNAPSHOT_XOR`, `ANCHOR_MAGIC_V3_DELTA_XOR`) and [`tools/db-builder/src/onion_schema.rs`](../tools/db-builder/src/onion_schema.rs) select the DB V3 keys, tags and seeds (the slot widths are those of DB V2; an OnionPIR bin ends in its `256 B` Merkle suffix) and validate expected file sizes.
- **Intermediate stage guards**: headerless builder intermediates carry `<file>.schema` (`3\n`) checked by [`tools/db-builder/src/schema_marker.rs`](../tools/db-builder/src/schema_marker.rs) so V2 and V3 intermediate files can never be mixed across stages.
- **Chain-derived seed domain separation**: [`crates/protocol/core/src/seeds.rs`](../crates/protocol/core/src/seeds.rs) uses `BitcoinPIR/seed/v2/` (`SnapshotSeeds::derive_v3`, `DeltaSeeds::derive_v3`) for DB V3 builds so V2 and V3 tables anchored at the same `(block_hash, block_height)` never share `master_seed` or `tag_seed`.

### 4.2 Catalog & Client SDK Types
- **Schema-aware catalog**: `REQ_GET_DB_CATALOG_V2 = 0x16` returns every database with a trailing per-DB metadata block (`schema_version: u8`, `script_hash_len: u8`, `tag_size: u8`; `(3, 32, 8)` for DB V3). The legacy `REQ_GET_DB_CATALOG = 0x02` response exposes DB V2 entries only so pre-V3 clients never fail seed validation on V3 entries. Upgraded clients try `0x16` first and fall back to `0x02` on `RESP_ERROR`.
- **HarmonyPIR Hint Cache**: [`crates/sdk/client/src/hint_cache.rs`](../crates/sdk/client/src/hint_cache.rs) folds `(schema_version, script_hash_len, tag_size)` into `CacheKey` so V2 and V3 hints on disk or IndexedDB never collide.

### 4.3 Attested Builder Evidence (`pir-db-attest`)
In [`crates/trust/db-attest/src/lib.rs`](../crates/trust/db-attest/src/lib.rs) and [`crates/trust/db-attest/src/v3.rs`](../crates/trust/db-attest/src/v3.rs):
- Domain constants `EVIDENCE_VERSION_V3 = 3`, `EVIDENCE_V3_DOMAIN`, `REPORT_DATA_V3_DOMAIN`, and `PARAMS_HASH_V3_DOMAIN` separate V3 SEV-SNP attestation digests from V1 and V2.
- `OnionQueryLayoutV2::v3` and `BuildParamsV3::encode` (and its mirrors in `vendor/rootbundle` and `web/src/oram-source-proof.ts`) commit to the in-bin Merkle geometry. The `u16` after `merkle_hash_bytes`, a zero pad in V2, is `in_bin_merkle_levels`, and `merkle_arity` follows it (`102`-byte encoding):
  - `in_bin_merkle_levels: u16 = 8` (`256 B` suffix; `0` in V2)
  - `merkle_arity: u16 = 2` (binary trees; `entry_size / 32 = 240` in V2)
  - `index_slot_size: u16 = 15`, `tag_bytes: u16 = 8`, `index_slot_bytes: u16 = 13` (the DB V2 widths; the schema of a layout is told by `in_bin_merkle_levels`)
  - `index_slots_per_bin: u16 = ((entry_size - 256) / 15) as u16` (`494` at `entry_size = 7,680`)
- Keep `BuildEvidence::decode` strictly version-discriminated (`V1`, `V2`, `V3`) so all existing V2 proof bundles continue verifying deterministically.

---

## 5. Implementation Status & Zero-Downtime Migration Plan

### 5.1 Already Landed on `main` vs. Remaining V3 Work
- **In this repository**: 32-byte `SHA-256` key derivation and 8-byte keyed tags in `pir-core` (`hash_for_group_v3`, `cuckoo_hash_v3`, `compute_tag_v3`, `SnapshotSeeds::derive_v3`), V3 cuckoo header magic, `REQ_GET_DB_CATALOG_V2` (`0x16`), `REQ_ORAM_LOOKUP_V2` (`0x61`), `--schema-v3` + `.schema` markers across `tools/db-builder`, and the OnionPIR in-bin Merkle of §3:
  1. `OnionQueryLayoutV2::v3` and `BuildParamsV3` in `crates/trust/db-attest` commit to `in_bin_merkle_levels = 8`, `merkle_arity = 2`, and `494` slots/bin (`7,424 B` payload).
  2. `gen_1_onion`, `delta_gen_1_onion` and `gen_3_onion` pack `7,424 B` payloads under `--schema-v3`; `gen_4_build_merkle_onion --schema-v3` computes the `75` INDEX + `1` global CHUNK binary trees and writes the `256 B` level-0..7 sibling paths into `[7424..7680)`; `onion_prepare` derives no sibling tables for a DB V3 database, and `DERIVED.toml` lists none.
  3. `unified_server` serves a DB V3 database without sibling tables and refuses `0x53`/`0x55` on it; `pir-sdk-client` and `OnionPirWebClient` verify the in-bin paths against the cached tree-top (`0x51` + `0x52` only) whenever the database is DB V3.
- **Attested builder**: the attested builder (outside this repository) is its own implementation of every stage and does not run `tools/db-builder`. It has the `BuildParamsV3` encoding (`rootbundle-v0.2.0`), and `attested-builder#16` adds `DB_SCHEMA=3` snapshot and delta builds with BuildEvidence version 3. A mainnet `976,083` build from that branch has the `onion_super_root` and the seven OnionPIR files of §3.4 byte for byte; `unified_server` served it and `pir-sdk-client` queried it with OnionPIR and DPF-PIR; `pir-db-attest` accepts its evidence. `gen_1_build_utxo_chunks` used to write chunks in the order of a randomly seeded `HashMap`, so two runs of `tools/db-builder` gave different DPF tables; it now writes groups in script-key order within a partition, as the attested builder does, and on mainnet `976,083` the chunk and INDEX files, both DPF cuckoo tables, the bucket Merkle files, `top100_addresses.bin` and `whale_addresses.txt` of the two implementations are byte-identical as well (15 files). The measured builder runner (`scripts/dracut/97bpir-builder-tier3-init/bpir-builder-run.sh`) has the mode `native-full-build-v3-snapshot`: it hands the pipeline `DB_SCHEMA=3` and publishes `latest` only on verified predecessor-free BuildEvidence version 3, and `scripts/build_uki_attested_builder_tier3.sh` pins the attested-builder commit `8611f3fd`, the first with DB V3.
- **SEV-SNP evidence for mainnet `976,083`** (2026-12-12): the producer UKI `attested-builder-20261212T022917Z-8d2f69151d19.efi` (sha256 `8d2f69151d19870f3815567f6033d6702f3a35e5c66c04a573391b84213253b6`; built on `pir1`, kernel `7.0.0-44`; builder binary `b1ee513e…fa270e` of commit `8611f3fd`) ran `native-full-build-v3-snapshot` on the SEV-SNP host (VPSBG `26939`, EPYC 7713P, 4 vCPUs, 7 GB) over the snapshot the live DB V2 database is built from (`txoutset_976083.dat`, sha256 `1117c226a17f9b066a39b4edd6e0b70fd0f3309098ad2cc2cdb8fa5c13c0c6ed`), with `PRUNE_INTERMEDIATES=1`, in `3,607 s`.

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
- **Served by `pir1` as `db 1`** (2026-12-12, phase 2 of §5.2): `onion_prepare` derived the NTT tables of that directory on `pir1` in `91.6 s` (`25,408,507,476 B`), and `pir-primary` (r16, `a963fbb5`) lists the database as `main-v3` after the DB V2 snapshot `main` (`db 0`). Loading both takes `182 s` at startup; the process holds `3.9 GB` of anonymous memory once loaded, and `67 GB` of the tables were resident after queries on both databases.
  - The legacy catalog request (`0x02`) answers with `db 0` alone, `0x16` with both; `pir-sdk-client` verified the live proofs of both databases against their builder, `params_hash` and super-roots, and queried two funded scripts and an absent key with OnionPIR in each schema: every result verified, and the two balances are the same in both schemas.
  - The web client pins the proof (`MAINNET_976083_V3_DB_PROOF_PIN`), publishes the evidence under `web/public/proofs/oram-source/mainnet-976083-7680-v3` with the trust-chain manifest `snapshot_976083_v3.json`, and offers `db 1` in the Advanced selector of the OnionPIR tab. A wallet sync still plans DB V2 while a DB V2 snapshot is listed.
  - The second DPF / HarmonyPIR server (the MacBook node) holds the database as `db 1` as well since 2026-12-13: the 20 `server-db` files and the proof files, checked there against the attested manifest; its role loads no OnionPIR tables, so it needs no derived directory. `pir-sdk-client` plans from the databases both servers of a pair list (`#562`), and a DPF sync with 32-byte keys against the production pair verified two funded scripts and an absent key, with the balances of the DB V2 sync.
  - HarmonyPIR does not reach `db 1` on a free connection. The hint pool is `db 0`'s; for another database the client asks for hints computed on demand, the INDEX and the CHUNK half at once on two connections, and `pir1` serves one free HarmonyPIR frame at a time: the second half is refused after 10 s.
  - The web client's wallet sync and its DPF and HarmonyPIR tabs stay on DB V2 while a DB V2 snapshot is listed; the Direct ORAM host has no runtime image for the DB V3 inputs.
- **Still open**: a DB V3 delta mode of the measured runner and a mainnet DB V3 delta; HarmonyPIR hints for a database other than `db 0` on the free lane; a Direct ORAM runtime image for the DB V3 inputs.

### 5.2 Four-Phase Rollout
1. **Phase 1 — Dual-Schema Client, Server & Verifier Rollout**:
   - Ship the finalized V3 in-bin OnionPIR Merkle verifier in `pir-db-attest`, `unified_server`, `pir-sdk-client` / `pir-sdk-wasm`, and `web/` alongside full DB V2 support.
2. **Phase 2 — Attested V3 Build & Side-by-Side Serving (`databases.toml`)**:
   - Build an attested V3 snapshot (+ deltas) in the SEV-SNP producer UKI with `--schema-v3`, run `onion_prepare` on `pir1`, and load V3 side-by-side with the live V2 snapshot (`db_id = 0` V2, `db_id = N` V3). Pre-V3 clients see V2 via `0x02`; upgraded clients see both via `0x16` and plan each sync chain within a single schema.
3. **Phase 3 — Primary Switchover**:
   - Switch web client defaults and Nostr directory descriptors to the V3 snapshot + delta chain across DPF, HarmonyPIR (`PRP_HMR12_256` / `PRP_FASTPRP_256`), OnionPIR (in-bin Merkle), and Direct ORAM (`REQ_ORAM_LOOKUP_V2`).
4. **Phase 4 — V2 Sunset**:
   - Retire DB V2 entries from `databases.toml` after active clients migrate, retaining `pir-db-attest` V2 verifiers for historical auditability.
