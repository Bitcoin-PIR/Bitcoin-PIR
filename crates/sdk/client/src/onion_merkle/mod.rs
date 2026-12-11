//! OnionPIR per-group Merkle verification.
//!
//! This is a *different* Merkle subsystem from the per-bucket Merkle that
//! powers DPF / Harmony verification in [`crate::merkle_verify`], but since
//! the Phase-3 per-group redesign (see docs/plans/README.md /
//! MERKLE_COLOCATION_REVIEW.md §2–§6) the two are *structurally identical* —
//! one independent Merkle tree per PBC group, anchored by a single
//! `super_root`. They differ only in the sibling-fetch primitive:
//!
//! | Aspect                  | per-bucket Merkle (DPF/Harmony)   | OnionPIR Merkle (this module)      |
//! |-------------------------|-----------------------------------|------------------------------------|
//! | Tree(s)                 | one per PBC group, super-root     | one per PBC group, super-root      |
//! | Leaf hash               | `SHA256(bin_idx_u32_LE ∥ bin)`    | `SHA256(decrypted_bin_bytes)` (§2e)|
//! | Sibling levels          | DPF/Harmony, possibly multi-level | FHE, **one** level (leaf→level-1)  |
//! | Sibling query           | DPF (`0x33`) / Harmony (`0x43`)   | FHE (`0x53` INDEX / `0x55` DATA)   |
//! | Tree-top request        | `0x34`                            | `0x54` INDEX / `0x56` DATA         |
//!
//! Each PBC group `g` has its own arity-`arity` (`≈ entry_size/32`) tree over
//! that group's cuckoo bins. The leaf level is the single PIR sibling level;
//! every level above it is held in the public per-group tree-top cache. A
//! sibling pass = **one FHE-PIR query per group** into that group's tiny
//! sibling DB (whose plaintexts are the level-1 parent rows). The verifier
//! then walks the cached tree-top to the per-group root.
//!
//! The consolidated tree-top blob is the same on both TREE_TOP opcodes and
//! does not depend on the query, so it is fetched and anchor-checked once
//! per connection and database ([`ConnectionTreeTops`]) and reused by every
//! later sub-tree verification on that connection.
//!
//! The flat per-table trees — and the `gid`-cuckoo + `pbc_plan_rounds`-over-
//! gids machinery their sibling fetch needed (the batch-size leak,
//! MERKLE_COLOCATION_REVIEW.md §1) — are **gone**.
//!
//! # Trust model
//!
//! The verification anchor is `super_root` = `SHA256` of the 155 concatenated
//! per-group roots (§2f). In advisory mode, `super_root` is server-supplied
//! and proves internal consistency only. When the native client explicitly
//! installs verified database roots, it replaces that diagnostic value with
//! the attested `onion_super_root` and preflights the consolidated tree-tops
//! before any address query. `RequireVerified` refuses a query without this
//! binding.
//!
//! # Privacy invariants preserved
//!
//! * **K padding** — every sibling pass sends exactly `K` (INDEX) /
//!   `K_CHUNK` (DATA) FHE queries, one per PBC group; empty groups send a
//!   random-row dummy, indistinguishable under FHE.
//! * **CHUNK-Merkle round-presence** — [`verify_onion_merkle_batch`] always
//!   verifies *both* sub-trees. A not-found / whale batch contributes 0 DATA
//!   leaves, but `verify_sub_tree` still issues one all-dummy K_CHUNK sibling
//!   pass, so found-vs-not-found cannot be inferred from CHUNK-Merkle traffic
//!   (CLAUDE.md "CHUNK Round-Presence Symmetry"; see docs/VERIFICATION_OVERVIEW.md).
//! * **INDEX leaf symmetry** — the caller submits `INDEX_CUCKOO_NUM_HASHES = 2`
//!   INDEX leaves per query (both probed cuckoo positions), regardless of
//!   outcome (CLAUDE.md "Merkle INDEX item-count symmetry").
//!
//! # DB V3: siblings in the bins
//!
//! A DB V3 database (`in_bin_levels = 8` in its `onionpir_merkle` section)
//! has no sibling tables. Every decrypted INDEX bin and packed CHUNK entry
//! ends in the sibling hashes of the bottom 8 levels of a binary tree —
//! 75 INDEX trees, one per PBC group, and one CHUNK tree over all packed
//! entries, whose leaves bind `entry_id` — and the tree-top blob holds the
//! level-8 nodes of the 76 trees (`pir_core::onion_merkle_v3`,
//! docs/DB_V3_DESIGN.md §3). [`verify_onion_merkle_batch`] then sends no
//! sibling round at all: it folds each leaf's path and compares the result
//! with the tree-top the connection already holds.
//!
//! The module is only compiled under the `onion` feature flag because it
//! creates an FHE client (`onionpir::Client`) for sibling decryption.

#![cfg(feature = "onion")]

use crate::merkle_verify::SimpleRng;
use crate::protocol::reject_error_response;
use crate::transport::PirTransport;
use pir_core::merkle::{compute_parent_n, sha256, Hash256, ZERO_HASH};
use pir_core::onion_merkle_v3;
use pir_sdk::{LeakageRecorder, PirError, PirResult, RoundKind, RoundProfile};
use std::collections::HashMap;
use std::sync::Arc;

// ─── Wire codes (match crates/protocol/runtime/src/onionpir.rs — UNCHANGED by Phase 3) ──────

/// Request: fetch INDEX tree-top cache.
pub const REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP: u8 = 0x54;
/// Response: INDEX tree-top cache blob.
pub const RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP: u8 = 0x54;
/// Request: batched encrypted INDEX-tree sibling queries.
pub const REQ_ONIONPIR_MERKLE_INDEX_SIBLING: u8 = 0x53;
/// Response: batched encrypted INDEX-tree sibling results.
pub const RESP_ONIONPIR_MERKLE_INDEX_SIBLING: u8 = 0x53;
/// Request: fetch DATA tree-top cache.
pub const REQ_ONIONPIR_MERKLE_DATA_TREE_TOP: u8 = 0x56;
/// Response: DATA tree-top cache blob.
pub const RESP_ONIONPIR_MERKLE_DATA_TREE_TOP: u8 = 0x56;
/// Request: batched encrypted DATA-tree sibling queries.
pub const REQ_ONIONPIR_MERKLE_DATA_SIBLING: u8 = 0x55;
/// Response: batched encrypted DATA-tree sibling results.
pub const RESP_ONIONPIR_MERKLE_DATA_SIBLING: u8 = 0x55;

// ─── Send wrapper for onionpir::Client ─────────────────────────────────────
//
// `onionpir::Client` wraps an opaque C++ pointer via FFI and is `!Send` by
// default. The sibling-fetch loop instantiates one locally and must hold it
// across an `await` on `conn.roundtrip(...)`, which requires the whole
// future to be `Send`.
//
// Note that — unlike `SendClient` in `onion.rs` — this newtype intentionally
// does *not* implement `Sync`. `SibSendClient` is a purely single-task value
// (constructed, used through a few `&mut` calls, then dropped, all inside
// the same async fn), so only `Send` is needed. See the extended safety
// audit on `SendClient` in `onion.rs` for the argument that holds equally
// well here: `onionpir::Client` owns a unique C++ object via an opaque
// handle, all mutating FFI entry points take `&mut self`, and there is no
// internal sharing.
struct SibSendClient(onionpir::Client);
// Safety: no shared state; all mutation gated behind `&mut self`.
// See `crates/sdk/client/src/onion.rs` for the full audit.
unsafe impl Send for SibSendClient {}

// Compile-time assertion: `SibSendClient` must remain `Send` so the
// sibling-fetch future stays `Send`. If someone adds a `!Send` field without
// wrapping it, this breaks at the declaration instead of at the future-type
// inference site inside the fetch loop (which produces truly cryptic errors).
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<SibSendClient>();
};

// ─── Types ──────────────────────────────────────────────────────────────────

/// Which of the two OnionPIR Merkle tree kinds a leaf belongs to.
///
/// `Hash` is required so `(OnionTreeKind, pbc_group, bin)` can be a `HashMap`
/// key in the verdict map returned by [`verify_onion_merkle_batch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OnionTreeKind {
    Index,
    Data,
}

impl OnionTreeKind {
    fn req_tree_top(self) -> u8 {
        match self {
            OnionTreeKind::Index => REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
            OnionTreeKind::Data => REQ_ONIONPIR_MERKLE_DATA_TREE_TOP,
        }
    }

    fn resp_tree_top(self) -> u8 {
        match self {
            OnionTreeKind::Index => RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP,
            OnionTreeKind::Data => RESP_ONIONPIR_MERKLE_DATA_TREE_TOP,
        }
    }

    fn req_sibling(self) -> u8 {
        match self {
            OnionTreeKind::Index => REQ_ONIONPIR_MERKLE_INDEX_SIBLING,
            OnionTreeKind::Data => REQ_ONIONPIR_MERKLE_DATA_SIBLING,
        }
    }

    fn resp_sibling(self) -> u8 {
        match self {
            OnionTreeKind::Index => RESP_ONIONPIR_MERKLE_INDEX_SIBLING,
            OnionTreeKind::Data => RESP_ONIONPIR_MERKLE_DATA_SIBLING,
        }
    }

    fn name(self) -> &'static str {
        match self {
            OnionTreeKind::Index => "index",
            OnionTreeKind::Data => "data",
        }
    }
}

/// Per-kind sibling-DB parameters (one for INDEX, one for DATA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnionMerkleKindInfo {
    /// Number of PBC groups = number of per-group trees = number of FHE
    /// queries in one sibling pass.
    pub k: usize,
    /// Plaintexts in each per-group sibling DB (= the level-1 parent-row
    /// count of the per-group tree). The sibling FHE `Client` is sized to
    /// this; `generate_query`'s row index is in `[0, num_pt)`.
    pub num_pt: usize,
}

/// Per-group OnionPIR Merkle metadata for one DB, parsed from the server's
/// `onionpir_merkle` JSON section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionMerkleInfo {
    /// Merkle arity (children per internal node) — `≈ entry_size / 32`,
    /// same for every per-group tree; 2 for a DB V3 database.
    pub arity: usize,
    /// Sibling levels stored in every bin: 8 for a DB V3 database, 0 for a
    /// DB V2 database, whose leaf-level siblings are fetched by PIR. With
    /// in-bin levels, `index.k` and `data.k` count trees (75 and 1) and
    /// `num_pt` is 0: there is no sibling DB.
    pub in_bin_levels: usize,
    /// The verification anchor — `SHA256` of the 155 concatenated
    /// per-group roots (MERKLE_COLOCATION_REVIEW.md §2f). Advisory callers
    /// keep the value parsed from server info, which proves only internal
    /// consistency. Strict callers replace it with the proof-verified
    /// `onion_super_root` before [`check_tree_top_anchor`] runs, binding the
    /// fetched tree-tops to the attested database commitment.
    pub super_root: Hash256,
    /// `SHA256` of the whole `merkle_onion_tree_tops.bin` blob — a
    /// JSON-declared integrity value. `super_root` is the (server-declared)
    /// verification anchor; this is a cheap belt-and-suspenders check that
    /// catches blob truncation / corruption with a clearer diagnostic.
    pub tree_tops_hash: Hash256,
    /// Byte length of the tree-top blob, as declared in the JSON.
    pub tree_tops_size: usize,
    /// INDEX per-group sibling-DB parameters.
    pub index: OnionMerkleKindInfo,
    /// DATA per-group sibling-DB parameters.
    pub data: OnionMerkleKindInfo,
}

impl OnionMerkleInfo {
    fn kind(&self, tree: OnionTreeKind) -> &OnionMerkleKindInfo {
        match tree {
            OnionTreeKind::Index => &self.index,
            OnionTreeKind::Data => &self.data,
        }
    }
}

/// One leaf to be verified.
#[derive(Clone, Debug)]
pub struct OnionMerkleLeaf {
    /// Which tree kind this leaf lives in.
    pub tree: OnionTreeKind,
    /// PBC group index (`0..k`) — selects the per-group tree. 0 for a DB V3
    /// DATA leaf: there is one CHUNK tree.
    pub pbc_group: usize,
    /// Cuckoo bin index within the group = the leaf index in that group's
    /// per-group Merkle tree. For a DB V3 DATA leaf, the `entry_id`.
    pub bin: u32,
    /// `SHA256(decrypted_bin_bytes)` — the leaf hash the server committed to
    /// (OnionPIR's no-prefix leaf hash, §2e). For DB V3, the
    /// position-binding hash of the bin's payload
    /// (`onion_merkle_v3::{index,entry}_leaf_hash`).
    pub hash: Hash256,
    /// DB V3: the sibling hashes the bin carried after its payload. Empty for
    /// DB V2.
    pub path: Vec<u8>,
    /// Back-reference to the query this leaf belongs to, so callers can
    /// aggregate per-query verification verdicts.
    pub result_idx: usize,
}

/// Parsed tree-top cache for **one** per-group Merkle tree.
#[derive(Clone, Debug)]
pub struct OnionTreeTopCache {
    /// Tree-level index of the first cached level (always `1` in the
    /// per-group design — the leaf level is the single PIR sibling level).
    ///
    /// Parse-only metadata: the walker derives its stop depth from
    /// `levels.len()` directly. Kept to preserve parse-shape symmetry with
    /// the shared per-bucket tree-top schema (`crate::merkle_verify`).
    #[allow(dead_code)]
    pub cache_from_level: usize,
    /// Merkle arity recorded in this tree's header — cross-checked against
    /// `OnionMerkleInfo::arity` by [`check_tree_top_anchor`].
    pub arity: usize,
    /// Cached hashes, bottom-up. `levels[0]` is the first cached level
    /// (level-1 nodes); the last level is `[root]` (length 1).
    pub levels: Vec<Vec<Hash256>>,
}

impl OnionTreeTopCache {
    /// The per-group root = the single hash in the last cached level.
    pub fn root(&self) -> Option<Hash256> {
        self.levels.last().and_then(|lvl| lvl.first().copied())
    }
}

/// Anchor-checked tree-tops of the databases queried on one connection.
///
/// An entry holds the parsed blob together with the exact
/// [`OnionMerkleInfo`] — anchor `super_root` included — that
/// [`check_tree_top_anchor`] accepted it for, and is reused only for an
/// equal `info`. The owner drops the whole cache with the connection, so an
/// entry is keyed by `(server, db_id, super_root)`.
#[derive(Default)]
pub struct ConnectionTreeTops(HashMap<u8, (OnionMerkleInfo, Arc<Vec<OnionTreeTopCache>>)>);

impl ConnectionTreeTops {
    pub fn clear(&mut self) {
        self.0.clear();
    }

    fn get(&self, db_id: u8, info: &OnionMerkleInfo) -> Option<Arc<Vec<OnionTreeTopCache>>> {
        let (bound_info, tops) = self.0.get(&db_id)?;
        (bound_info == info).then(|| tops.clone())
    }
}

// ─── JSON parsing (mirrors unified_server.rs::append_onionpir_merkle_json) ───

/// Parse the `onionpir_merkle` section from the server's JSON info.
///
/// Per-group schema (Phase 3):
/// ```json
/// "onionpir_merkle": {
///   "arity": 104,
///   "super_root": "<64 hex>",
///   "tree_tops_hash": "<64 hex>",
///   "tree_tops_size": 1245184,
///   "index": {"k": 75, "num_pt": 99},
///   "data":  {"k": 80, "num_pt": 364}
/// }
/// ```
///
/// Returns `None` if the server doesn't expose per-group OnionPIR Merkle for
/// this DB, or if any required field is missing / malformed — callers treat
/// `None` as "skip verification" (analogous to `has_bucket_merkle = false`).
/// A missing / zero-length `super_root` therefore makes the verifier
/// fail-safe: no anchor ⇒ no verification, rather than verifying against a
/// zero anchor.
pub fn parse_onionpir_merkle(json: &str) -> Option<OnionMerkleInfo> {
    let section = extract_json_object(json, "onionpir_merkle")?;
    let arity = json_u64(section, "arity")? as usize;
    if arity == 0 {
        // arity=0 would divide-by-zero every Merkle walk.
        return None;
    }
    let super_root = json_hex32(section, "super_root")?;
    let tree_tops_hash = json_hex32(section, "tree_tops_hash")?;
    let tree_tops_size = json_u64(section, "tree_tops_size")? as usize;

    // Absent for DB V2. Any other in-bin geometry than DB V3's is unknown to
    // this client: no anchor ⇒ no verification.
    let in_bin_levels = json_u64(section, "in_bin_levels").unwrap_or(0) as usize;
    let in_bin = in_bin_levels > 0;
    if in_bin && (in_bin_levels != onion_merkle_v3::IN_BIN_LEVELS || arity != 2) {
        return None;
    }
    let index = parse_kind_info(extract_json_object(section, "index")?, in_bin)?;
    let data = parse_kind_info(extract_json_object(section, "data")?, in_bin)?;
    if in_bin && data.k != 1 {
        return None;
    }

    Some(OnionMerkleInfo {
        arity,
        in_bin_levels,
        super_root,
        tree_tops_hash,
        tree_tops_size,
        index,
        data,
    })
}

fn parse_kind_info(section: &str, in_bin: bool) -> Option<OnionMerkleKindInfo> {
    let k = json_u64(section, "k")? as usize;
    if in_bin {
        // Trees without a sibling DB.
        return (k > 0).then_some(OnionMerkleKindInfo { k, num_pt: 0 });
    }
    let num_pt = json_u64(section, "num_pt")? as usize;
    if k == 0 || num_pt == 0 {
        // A degenerate / broken sibling DB — fail safe to "skip".
        return None;
    }
    Some(OnionMerkleKindInfo { k, num_pt })
}

fn json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\":", key);
    let pos = json.find(&needle)?;
    let start = pos + needle.len();
    let rest = json[start..].trim_start();
    if let Some(rest) = rest.strip_prefix('"') {
        let end = rest.find('"')?;
        let hex = &rest[..end];
        u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
    } else {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse().ok()
    }
}

/// Parse a 64-hex-character string-valued JSON field into a `Hash256`.
/// Tolerates whitespace between the colon and the opening quote so
/// serde-pretty-printed and hand-written test JSON both parse.
fn json_hex32(json: &str, key: &str) -> Option<Hash256> {
    let needle = format!("\"{}\":", key);
    let pos = json.find(&needle)?;
    let after_colon = json[pos + needle.len()..].trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let inner_end = after_quote.find('"')?;
    let hex = &after_quote[..inner_end];
    if hex.len() != 64 {
        return None;
    }
    let mut out = ZERO_HASH;
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn extract_json_object<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":", key);
    let start = json.find(&needle)?;
    let brace = json[start..].find('{')? + start;
    let mut depth = 0i32;
    let mut end = brace;
    for (i, c) in json[brace..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = brace + i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    Some(&json[brace..end])
}

// ─── Tree-top blob parsing ──────────────────────────────────────────────────

/// Parse the consolidated 155-tree tree-top blob `merkle_onion_tree_tops.bin`.
///
/// The whole blob is served on either TREE_TOP opcode (`0x54` / `0x56`); the
/// caller parses all 155 trees — 75 INDEX trees first, then 80 DATA trees
/// (the same order `gen_4_build_merkle_onion` writes them).
///
/// Wire format (identical to the shared per-bucket tree-tops blob —
/// `crate::merkle_verify::parse_tree_tops`):
///
/// ```text
/// [4B num_trees LE]
/// per tree:
///   [1B cache_from_level]
///   [4B total_nodes LE]      (informational, ignored)
///   [2B arity LE]
///   [1B num_cached_levels]
///   per cached level:
///     [4B num_nodes LE]
///     [num_nodes × 32B hashes]
/// ```
pub fn parse_onion_tree_top_cache(data: &[u8]) -> PirResult<Vec<OnionTreeTopCache>> {
    if data.len() < 4 {
        return Err(PirError::Decode(
            "onionpir tree-tops blob too short (need 4B num_trees)".into(),
        ));
    }
    let num_trees = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let mut off = 4usize;
    let mut out = Vec::with_capacity(num_trees);

    for t in 0..num_trees {
        let header_end = off.checked_add(8).ok_or_else(|| {
            PirError::Decode(format!(
                "onionpir tree-tops: header offset overflow for tree {}",
                t
            ))
        })?;
        if header_end > data.len() {
            return Err(PirError::Decode(format!(
                "onionpir tree-tops: truncated header for tree {}",
                t
            )));
        }
        let cache_from_level = data[off] as usize;
        off += 1;
        let _total_nodes = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        off += 4;
        let arity = u16::from_le_bytes(data[off..off + 2].try_into().unwrap()) as usize;
        off += 2;
        let num_levels = data[off] as usize;
        off += 1;
        if arity == 0 {
            return Err(PirError::Decode(format!(
                "onionpir tree-tops: tree {} has arity=0",
                t
            )));
        }

        let mut levels = Vec::with_capacity(num_levels);
        for l in 0..num_levels {
            let count_end = off.checked_add(4).ok_or_else(|| {
                PirError::Decode(format!(
                    "onionpir tree-tops: level count offset overflow for tree {}",
                    t
                ))
            })?;
            if count_end > data.len() {
                return Err(PirError::Decode(format!(
                    "onionpir tree-tops: truncated level-{} count for tree {}",
                    l, t
                )));
            }
            let n = u32::from_le_bytes(data[off..count_end].try_into().unwrap()) as usize;
            off = count_end;
            let hash_bytes = n.checked_mul(32).ok_or_else(|| {
                PirError::Decode(format!(
                    "onionpir tree-tops: hash byte count overflow for tree {} level {}",
                    t, l
                ))
            })?;
            let hashes_end = off.checked_add(hash_bytes).ok_or_else(|| {
                PirError::Decode(format!(
                    "onionpir tree-tops: hash offset overflow for tree {} level {}",
                    t, l
                ))
            })?;
            if hashes_end > data.len() {
                return Err(PirError::Decode(format!(
                    "onionpir tree-tops: truncated hashes for tree {} level {}",
                    t, l
                )));
            }
            let mut nodes = Vec::with_capacity(n);
            for _ in 0..n {
                let mut h = ZERO_HASH;
                h.copy_from_slice(&data[off..off + 32]);
                nodes.push(h);
                off += 32;
            }
            levels.push(nodes);
        }
        out.push(OnionTreeTopCache {
            cache_from_level,
            arity,
            levels,
        });
    }
    if off != data.len() {
        return Err(PirError::Decode(format!(
            "onionpir tree-tops: {} trailing bytes",
            data.len() - off
        )));
    }
    Ok(out)
}

// ─── Wire encoders ──────────────────────────────────────────────────────────

/// Encode a tree-top-cache request. Wire: `[4B len][1B variant]([1B db_id] if non-zero)`.
pub fn encode_tree_top_request(variant: u8, db_id: u8) -> Vec<u8> {
    let payload_len: usize = if db_id != 0 { 2 } else { 1 };
    let mut buf = Vec::with_capacity(4 + payload_len);
    buf.extend_from_slice(&(payload_len as u32).to_le_bytes());
    buf.push(variant);
    if db_id != 0 {
        buf.push(db_id);
    }
    buf
}

/// Encode an FHE sibling batch query.
/// Same wire format as `REQ_ONIONPIR_INDEX_QUERY` / `REQ_ONIONPIR_CHUNK_QUERY`
/// (`OnionPirBatchQuery` in `crates/protocol/runtime/src/onionpir.rs` — UNCHANGED by Phase 3).
///
/// `round_id` is vestigial under the per-group design (the server no longer
/// decodes a sibling level from `round_id / 100`); callers pass `0`.
pub fn encode_sibling_batch_query(
    variant: u8,
    round_id: u16,
    queries: &[Vec<u8>],
    db_id: u8,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(variant);
    payload.extend_from_slice(&round_id.to_le_bytes());
    payload.push(queries.len() as u8);
    for q in queries {
        payload.extend_from_slice(&(q.len() as u32).to_le_bytes());
        payload.extend_from_slice(q);
    }
    if db_id != 0 {
        payload.push(db_id);
    }
    let mut msg = Vec::with_capacity(4 + payload.len());
    msg.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    msg.extend_from_slice(&payload);
    msg
}

/// Decode an FHE batch response payload (after the length prefix and variant byte).
///
/// Wire: `[2B round_id][1B num_groups]({ [4B len][bytes] })*`.
pub fn decode_sibling_batch_result(
    data: &[u8],
    expected_round_id: u16,
    expected_results: usize,
    context: &str,
) -> PirResult<Vec<Vec<u8>>> {
    if data.len() < 3 {
        return Err(PirError::Decode(format!(
            "{context}: sibling result batch too short"
        )));
    }
    let round_id = u16::from_le_bytes(data[..2].try_into().unwrap());
    if round_id != expected_round_id {
        return Err(PirError::Protocol(format!(
            "{context}: sibling round_id mismatch: expected {expected_round_id}, got {round_id}"
        )));
    }
    let mut pos = 2;
    let num_groups = data[pos] as usize;
    pos += 1;
    if num_groups != expected_results {
        return Err(PirError::Protocol(format!(
            "{context}: sibling result count mismatch: expected {expected_results}, got {num_groups}"
        )));
    }
    let mut results = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        let length_end = pos.checked_add(4).ok_or_else(|| {
            PirError::Decode(format!("{context}: sibling result length overflow"))
        })?;
        if length_end > data.len() {
            return Err(PirError::Decode(format!(
                "{context}: truncated sibling result len"
            )));
        }
        let len = u32::from_le_bytes(data[pos..length_end].try_into().unwrap()) as usize;
        pos = length_end;
        let result_end = pos.checked_add(len).ok_or_else(|| {
            PirError::Decode(format!("{context}: sibling result data length overflow"))
        })?;
        if result_end > data.len() {
            return Err(PirError::Decode(format!(
                "{context}: truncated sibling result bytes"
            )));
        }
        results.push(data[pos..result_end].to_vec());
        pos = result_end;
    }
    if pos != data.len() {
        return Err(PirError::Decode(format!(
            "{context}: trailing bytes after sibling result batch: {}",
            data.len() - pos
        )));
    }
    Ok(results)
}

fn response_payload<'a>(
    body: &'a [u8],
    expected_variant: u8,
    context: &str,
) -> PirResult<&'a [u8]> {
    if body.is_empty() {
        return Err(PirError::Decode(format!("{context}: empty response body")));
    }
    reject_error_response(body, context)?;
    if body[0] != expected_variant {
        return Err(PirError::UnexpectedResponse {
            expected: "OnionPIR response opcode",
            actual: format!("{context}: 0x{:02x}", body[0]),
        });
    }
    Ok(&body[1..])
}

// ─── Anchor-consistency check (advisory or proof-verified super_root) ──────

/// Bind the fetched tree-top blob to the selected `super_root` anchor.
///
/// **Scope of the guarantee.** `info.super_root` is selected by the caller.
/// Advisory callers leave the value parsed from server info, so this proves
/// only internal consistency with a server-declared root. Strict callers
/// substitute the proof-verified `onion_super_root`, turning the same check
/// into the trust-anchor binding that closes CODE_REVIEW_2026-06 C1.
///
/// Returns `true` iff the blob is bound to the selected anchor. Three
/// checks, all required:
///
/// 1. The blob has exactly `index.k + data.k` trees.
/// 2. The blob length / `SHA256` match the JSON-declared `tree_tops_size` /
///    `tree_tops_hash` (integrity — both come from the same server JSON as
///    `super_root`; this just yields a clearer diagnostic on corruption).
/// 3. **`SHA256(concat of the 155 per-group roots) == super_root`** — the
///    anchor-consistency check proper. Do not skip or weaken it: without it
///    even the internal-consistency guarantee collapses (any blob would
///    pass), and an attested anchor would have nothing to bind to.
fn check_tree_top_anchor(
    info: &OnionMerkleInfo,
    blob: &[u8],
    all_tops: &[OnionTreeTopCache],
) -> bool {
    let expected_trees = info.index.k + info.data.k;
    if all_tops.len() != expected_trees {
        log::error!(
            "[PIR-AUDIT] OnionPIR Merkle: tree-top blob has {} trees, \
             expected {} (index_k={} + data_k={}) — REJECTING ALL LEAVES",
            all_tops.len(),
            expected_trees,
            info.index.k,
            info.data.k,
        );
        return false;
    }

    // Integrity: blob size + hash vs the JSON-declared values.
    if blob.len() != info.tree_tops_size {
        log::error!(
            "[PIR-AUDIT] OnionPIR Merkle: tree-top blob is {} B, JSON \
             declared tree_tops_size={} — REJECTING ALL LEAVES",
            blob.len(),
            info.tree_tops_size,
        );
        return false;
    }
    if sha256(blob) != info.tree_tops_hash {
        log::error!(
            "[PIR-AUDIT] OnionPIR Merkle: tree-top blob hash != JSON \
             tree_tops_hash — REJECTING ALL LEAVES (blob corrupt or server lied)",
        );
        return false;
    }

    if info.in_bin_levels > 0 {
        return check_in_bin_tree_tops(info, all_tops);
    }

    // Per-tree arity must match the JSON arity (build/JSON drift guard).
    for (t, top) in all_tops.iter().enumerate() {
        if top.arity != info.arity {
            log::error!(
                "[PIR-AUDIT] OnionPIR Merkle: tree {} arity {} != JSON \
                 arity {} — REJECTING ALL LEAVES",
                t,
                top.arity,
                info.arity,
            );
            return false;
        }
    }

    // The load-bearing consistency check: the 155 per-group roots must hash
    // to the (server-declared) super_root.
    let mut preimage: Vec<u8> = Vec::with_capacity(all_tops.len() * 32);
    for (t, top) in all_tops.iter().enumerate() {
        match top.root() {
            Some(r) => preimage.extend_from_slice(&r),
            None => {
                log::error!(
                    "[PIR-AUDIT] OnionPIR Merkle: tree-top {} has no root \
                     level — REJECTING ALL LEAVES",
                    t,
                );
                return false;
            }
        }
    }
    let computed = sha256(&preimage);
    if computed != info.super_root {
        log::error!(
            "[PIR-AUDIT] OnionPIR Merkle: SUPER-ROOT MISMATCH — computed \
             {:02x}{:02x}{:02x}{:02x}.. from {} per-group roots, pinned \
             anchor is {:02x}{:02x}{:02x}{:02x}.. — REJECTING ALL LEAVES",
            computed[0],
            computed[1],
            computed[2],
            computed[3],
            all_tops.len(),
            info.super_root[0],
            info.super_root[1],
            info.super_root[2],
            info.super_root[3],
        );
        return false;
    }
    true
}

/// The tree-tops bound to `info`: the connection's cached copy, else a fetch
/// on `tree`'s TREE_TOP opcode that is cached once it matches the anchor.
/// `Ok(None)` when the fetched blob does not match the anchor.
async fn bound_tree_tops(
    conn: &mut dyn PirTransport,
    tree: OnionTreeKind,
    info: &OnionMerkleInfo,
    db_id: u8,
    leakage_recorder: Option<&Arc<dyn LeakageRecorder>>,
    cache: &mut ConnectionTreeTops,
) -> PirResult<Option<Arc<Vec<OnionTreeTopCache>>>> {
    if let Some(tops) = cache.get(db_id, info) {
        return Ok(Some(tops));
    }
    let req = encode_tree_top_request(tree.req_tree_top(), db_id);
    let request_bytes = req.len() as u64;
    let resp = conn.roundtrip(&req).await?;
    if let Some(rec) = leakage_recorder {
        rec.record_round(
            "onion",
            RoundProfile {
                kind: RoundKind::MerkleTreeTops,
                server_id: 0,
                db_id: Some(db_id),
                request_bytes,
                response_bytes: (resp.len() as u64).saturating_add(4),
                items: Vec::new(),
            },
        );
    }
    let response_context = format!("OnionPIR {} tree-top response", tree.name());
    let blob = response_payload(&resp, tree.resp_tree_top(), &response_context)?;
    let all_tops = parse_onion_tree_top_cache(blob)?;
    log::info!(
        "[PIR-AUDIT] OnionPIR Merkle {} tree-top: {} trees parsed (arity={})",
        tree.name(),
        all_tops.len(),
        info.arity,
    );
    if !check_tree_top_anchor(info, blob, &all_tops) {
        return Ok(None);
    }
    let all_tops = Arc::new(all_tops);
    cache.0.insert(db_id, (info.clone(), all_tops.clone()));
    Ok(Some(all_tops))
}

/// The DB V3 half of [`check_tree_top_anchor`]: every tree-top is the single
/// level-8 node list of a binary tree, and the roots computed from them —
/// the INDEX roots, then the CHUNK root — hash to the selected `super_root`
/// under the DB V3 domain.
fn check_in_bin_tree_tops(info: &OnionMerkleInfo, all_tops: &[OnionTreeTopCache]) -> bool {
    let mut roots = Vec::with_capacity(all_tops.len());
    for (t, top) in all_tops.iter().enumerate() {
        let root = match top.levels.as_slice() {
            [level] if top.arity == 2 && top.cache_from_level == onion_merkle_v3::IN_BIN_LEVELS => {
                onion_merkle_v3::root_of_top(level)
            }
            _ => None,
        };
        match root {
            Some(root) => roots.push(root),
            None => {
                log::error!(
                    "[PIR-AUDIT] OnionPIR Merkle: tree-top {} is not the level-{} \
                     nodes of a binary tree — REJECTING ALL LEAVES",
                    t,
                    onion_merkle_v3::IN_BIN_LEVELS,
                );
                return false;
            }
        }
    }
    // `data.k == 1` (parse_onionpir_merkle), and the tree count was checked.
    let (index_roots, chunk_root) = roots.split_at(info.index.k);
    if chunk_root.len() != 1
        || onion_merkle_v3::super_root(index_roots, &chunk_root[0]) != info.super_root
    {
        log::error!(
            "[PIR-AUDIT] OnionPIR Merkle: DB V3 SUPER-ROOT MISMATCH over {} \
             tree-tops — REJECTING ALL LEAVES",
            all_tops.len(),
        );
        return false;
    }
    true
}

/// Verify DB V3 leaves against the connection's tree-tops: no sibling round.
///
/// A leaf verifies iff its in-bin path leads from its hash to the level-8
/// node of its tree at `bin >> 8`. One coordinate may be probed more than
/// once in a batch; it verifies iff every probe does.
async fn verify_in_bin(
    conn: &mut dyn PirTransport,
    info: &OnionMerkleInfo,
    leaves: &[OnionMerkleLeaf],
    db_id: u8,
    leakage_recorder: Option<&Arc<dyn LeakageRecorder>>,
    tree_tops: &mut ConnectionTreeTops,
) -> PirResult<OnionMerkleVerdicts> {
    let all_tops = bound_tree_tops(
        conn,
        OnionTreeKind::Index,
        info,
        db_id,
        leakage_recorder,
        tree_tops,
    )
    .await?;
    let mut verdicts: OnionMerkleVerdicts = HashMap::new();
    for leaf in leaves {
        let top_idx = match leaf.tree {
            OnionTreeKind::Index => leaf.pbc_group,
            OnionTreeKind::Data => info.index.k + leaf.pbc_group,
        };
        let in_kind = leaf.pbc_group < info.kind(leaf.tree).k;
        let ok = in_kind
            && all_tops
                .as_ref()
                .and_then(|tops| tops.get(top_idx))
                .is_some_and(|top| {
                    onion_merkle_v3::verify_path(leaf.hash, leaf.bin, &leaf.path, &top.levels[0])
                });
        if !ok {
            log::warn!(
                "[PIR-AUDIT] OnionPIR Merkle {} tree {} leaf {}: in-bin path does not \
                 lead to the tree-top",
                leaf.tree.name(),
                leaf.pbc_group,
                leaf.bin,
            );
        }
        *verdicts
            .entry((leaf.tree, leaf.pbc_group, leaf.bin))
            .or_insert(true) &= ok;
    }
    log::info!(
        "[PIR-AUDIT] OnionPIR Merkle (in-bin): {}/{} leaves verified",
        verdicts.values().filter(|ok| **ok).count(),
        verdicts.len(),
    );
    Ok(verdicts)
}

/// Fetch and bind the consolidated tree-top blob before any address query.
pub(crate) async fn preflight_onion_tree_tops(
    conn: &mut dyn PirTransport,
    info: &OnionMerkleInfo,
    db_id: u8,
    cache: &mut ConnectionTreeTops,
) -> PirResult<()> {
    match bound_tree_tops(conn, OnionTreeKind::Index, info, db_id, None, cache).await? {
        Some(_) => Ok(()),
        None => Err(PirError::VerificationFailed(
            "OnionPIR tree-tops do not match installed onion_super_root".into(),
        )),
    }
}

// ─── Tree-top walk ──────────────────────────────────────────────────────────

/// Walk a per-group tree-top from a known internal node up to the group root.
///
/// `start_hash` is the hash of the level-`cache_from_level` (= level-1) node
/// that the FHE sibling pass reconstructed; `start_idx` is its index within
/// that level. `top.levels[0]` holds that level's nodes, `top.levels[ci]`
/// the next cached levels, and `top.levels[last]` is `[root]`.
///
/// At each step the running hash replaces the child at `idx % arity` of its
/// parent's `arity` children (the rest read from the cached level), the
/// parent is recomputed via `SHA256` of the concatenated children, and `idx`
/// advances to the parent. Returns the reconstructed root.
fn walk_tree_top_to_root(
    start_hash: Hash256,
    start_idx: u32,
    top: &OnionTreeTopCache,
    arity: usize,
) -> Hash256 {
    let mut hash = start_hash;
    let mut idx = start_idx;
    // Walk every cached level except the last (which IS the root).
    for ci in 0..top.levels.len().saturating_sub(1) {
        let level_nodes = &top.levels[ci];
        let parent_start = (idx / arity as u32) * arity as u32;
        let child_pos = (idx as usize) % arity;
        let mut children: Vec<Hash256> = Vec::with_capacity(arity);
        for c in 0..arity {
            let node_i = parent_start as usize + c;
            if c == child_pos {
                children.push(hash);
            } else if node_i < level_nodes.len() {
                children.push(level_nodes[node_i]);
            } else {
                children.push(ZERO_HASH);
            }
        }
        hash = compute_parent_n(&children);
        idx /= arity as u32;
    }
    hash
}

// ─── Verifier ───────────────────────────────────────────────────────────────

/// Per-leaf verification verdict: `(tree_kind, pbc_group, bin) → verified`.
///
/// `verified == true` means the leaf hash reconstructed to the per-group
/// root, and that per-group root is bound to the server-declared
/// `super_root` (internal consistency — see the module-level trust-model
/// notes for what this does and does not guarantee).
pub type OnionMerkleVerdicts = HashMap<(OnionTreeKind, usize, u32), bool>;

/// Reject contradictory claims for one Merkle leaf coordinate before any
/// verification traffic is sent.
///
/// Repeating the same `(tree, pbc_group, bin, hash)` is harmless: the
/// per-sub-tree verifier deduplicates it below. Repeating the coordinate with
/// a different hash is ambiguous and must fail the whole batch. In
/// particular, silently keeping the first hash would make the outcome depend
/// on caller-controlled input order.
fn validate_duplicate_leaf_hashes(leaves: &[OnionMerkleLeaf]) -> PirResult<()> {
    let mut hashes: HashMap<(OnionTreeKind, usize, u32), Hash256> = HashMap::new();
    for leaf in leaves {
        let key = (leaf.tree, leaf.pbc_group, leaf.bin);
        match hashes.get(&key) {
            Some(hash) if hash != &leaf.hash => {
                return Err(PirError::Protocol(format!(
                    "OnionPIR Merkle {} group {} bin {} has conflicting duplicate leaf hashes",
                    leaf.tree.name(),
                    leaf.pbc_group,
                    leaf.bin,
                )));
            }
            Some(_) => {}
            None => {
                hashes.insert(key, leaf.hash);
            }
        }
    }
    Ok(())
}

/// Verify all OnionPIR Merkle leaves across both INDEX and DATA sub-trees.
///
/// * `conn` — the same WebSocket used for the regular queries. The caller
///   must have already registered FHE keys for `db_id`.
/// * `info` — parsed [`OnionMerkleInfo`] for the current DB.
/// * `leaves` — one entry per probed leaf, pre-populated with
///   `(tree, pbc_group, bin, hash, result_idx)`. Duplicates (same
///   `(tree, pbc_group, bin, hash)`) are deduplicated internally. If one
///   coordinate appears with different hashes, the whole batch is rejected
///   before any verification request is sent.
/// * `client_id`, `secret_key` — FHE state from the `OnionClient`'s
///   `FheState`. The sibling FHE client is created from these. Unused for a
///   DB V3 database, whose leaves carry their siblings (`info.in_bin_levels`).
/// * `db_id` — DB under verification.
/// * `tree_tops` — the connection's tree-top cache; the blob is fetched
///   only when it holds none bound to `info`.
///
/// **Both** sub-trees are always verified, even when one has no leaves —
/// `verify_sub_tree` issues one all-dummy K-padded sibling pass for an empty
/// sub-tree so a not-found / whale batch (0 DATA leaves) is wire-
/// indistinguishable from a found batch (CHUNK-Merkle round-presence).
///
/// On decode / protocol error the function propagates; on individual leaf
/// verification failure the verdict map entry is `false` (not an error).
#[allow(clippy::too_many_arguments)]
pub async fn verify_onion_merkle_batch(
    conn: &mut dyn PirTransport,
    info: &OnionMerkleInfo,
    leaves: &[OnionMerkleLeaf],
    client_id: u64,
    secret_key: &[u8],
    db_id: u8,
    leakage_recorder: Option<Arc<dyn LeakageRecorder>>,
    tree_tops: &mut ConnectionTreeTops,
) -> PirResult<OnionMerkleVerdicts> {
    // Validate the whole INDEX + DATA batch before issuing either sub-tree's
    // tree-top request. A contradictory duplicate in DATA must not allow the
    // INDEX half to run first, and vice versa.
    validate_duplicate_leaf_hashes(leaves)?;

    if info.in_bin_levels > 0 {
        return verify_in_bin(
            conn,
            info,
            leaves,
            db_id,
            leakage_recorder.as_ref(),
            tree_tops,
        )
        .await;
    }

    let mut verdicts: OnionMerkleVerdicts = HashMap::new();

    let index_leaves: Vec<&OnionMerkleLeaf> = leaves
        .iter()
        .filter(|l| l.tree == OnionTreeKind::Index)
        .collect();
    let data_leaves: Vec<&OnionMerkleLeaf> = leaves
        .iter()
        .filter(|l| l.tree == OnionTreeKind::Data)
        .collect();

    // Verify the INDEX sub-tree.
    let index_verdicts = verify_sub_tree(
        conn,
        OnionTreeKind::Index,
        info,
        &index_leaves,
        client_id,
        secret_key,
        db_id,
        leakage_recorder.as_ref(),
        tree_tops,
    )
    .await?;
    for ((g, b), ok) in index_verdicts {
        verdicts.insert((OnionTreeKind::Index, g, b), ok);
    }

    // Verify the DATA sub-tree — ALWAYS, even with zero DATA leaves. An
    // all-not-found / whale batch contributes 0 DATA leaves; `verify_sub_tree`
    // still issues one all-dummy K_CHUNK sibling pass, so found-vs-not-found
    // cannot be inferred from CHUNK-Merkle traffic (CLAUDE.md "CHUNK
    // Round-Presence Symmetry"; see docs/VERIFICATION_OVERVIEW.md).
    let data_verdicts = verify_sub_tree(
        conn,
        OnionTreeKind::Data,
        info,
        &data_leaves,
        client_id,
        secret_key,
        db_id,
        leakage_recorder.as_ref(),
        tree_tops,
    )
    .await?;
    for ((g, b), ok) in data_verdicts {
        verdicts.insert((OnionTreeKind::Data, g, b), ok);
    }

    Ok(verdicts)
}

/// Verify a single sub-tree (INDEX or DATA). Returns `(pbc_group, bin) → verified`.
///
/// Per-group walk: take the anchor-checked tree-tops (fetching them when the
/// connection has none cached), then for each
/// "pass" issue one K-padded FHE sibling round (one query per PBC group,
/// real-row for groups with a leaf, random-row dummy for the rest), fold the
/// decrypted sibling row into the leaf's running hash, and walk the cached
/// per-group tree-top to the group root.
///
/// `max(1, max_items_per_group)` passes run: ≥1 even for an empty sub-tree
/// (round-presence) and one extra per within-group collision (e.g. the two
/// INDEX cuckoo positions of a not-found query land in the same group).
#[allow(clippy::too_many_arguments)]
async fn verify_sub_tree(
    conn: &mut dyn PirTransport,
    tree: OnionTreeKind,
    info: &OnionMerkleInfo,
    leaves: &[&OnionMerkleLeaf],
    client_id: u64,
    secret_key: &[u8],
    db_id: u8,
    leakage_recorder: Option<&Arc<dyn LeakageRecorder>>,
    tree_tops: &mut ConnectionTreeTops,
) -> PirResult<HashMap<(usize, u32), bool>> {
    let arity = info.arity;
    let kind = *info.kind(tree);
    let k = kind.k;
    let num_pt = kind.num_pt;

    let mut out: HashMap<(usize, u32), bool> = HashMap::new();

    // ── 1–2. Tree-tops bound to the super-root (cached per connection) ──
    //
    // A super-root mismatch means the blob contradicts the selected anchor
    // (corruption, DB-version skew, or equivocation). Every probed leaf
    // fails; the sibling rounds would prove nothing, so skip them.
    let Some(all_tops) =
        bound_tree_tops(conn, tree, info, db_id, leakage_recorder, tree_tops).await?
    else {
        for l in leaves {
            out.insert((l.pbc_group, l.bin), false);
        }
        return Ok(out);
    };
    let index_k = info.index.k;

    // ── 3. Deduplicate leaves by (pbc_group, bin) ───────────────────────
    let mut unique: HashMap<(usize, u32), Hash256> = HashMap::new();
    for l in leaves {
        unique.entry((l.pbc_group, l.bin)).or_insert(l.hash);
    }
    let keys: Vec<(usize, u32)> = unique.keys().copied().collect();
    let n = keys.len();
    // Per-leaf running state.
    let mut current_hash: Vec<Hash256> = keys.iter().map(|k| unique[k]).collect();
    let mut node_idx: Vec<u32> = keys.iter().map(|(_, bin)| *bin).collect();
    let mut failed: Vec<bool> = vec![false; n];

    log::info!(
        "[PIR-AUDIT] OnionPIR Merkle {}: verifying {} unique leaves (k={})",
        tree.name(),
        n,
        k,
    );

    // ── 4. Group leaves by PBC group ────────────────────────────────────
    // Multiple leaves share a group only for the INDEX-not-found case
    // (both cuckoo positions) or batch collisions; each surplus leaf
    // becomes one extra pass, each pass itself fully K-padded.
    let mut items_by_group: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, &(g, _)) in keys.iter().enumerate() {
        items_by_group.entry(g).or_default().push(i);
    }
    // ≥1: an empty sub-tree still issues one all-dummy pass (round-presence).
    let max_items_per_group = items_by_group
        .values()
        .map(|v| v.len())
        .max()
        .unwrap_or(0)
        .max(1);

    // ── 5. FHE sibling client (one per sub-tree — fixed num_pt) ─────────
    let sib_client = SibSendClient(
        onionpir::Client::from_secret_key(num_pt as u64, client_id, secret_key).ok_or_else(
            || {
                PirError::InvalidState(format!(
                    "OnionPIR sib Client::from_secret_key returned None \
                     (num_pt={}, client_id={}, sk_len={}). \
                     Likely cause: onionpir rev / ACTIVE_CONFIG drift \
                     between this binary and the session-master key. \
                     Recovery: drop FheState + restart the session.",
                    num_pt,
                    client_id,
                    secret_key.len()
                ))
            },
        )?,
    );
    let pinfo = onionpir::params_info(num_pt as u64);
    if pinfo.entry_size as usize != arity * 32 {
        return Err(PirError::Protocol(format!(
            "OnionPIR Merkle {}: sibling DB entry_size {} != arity*32 ({}) \
             — onionpir rev / build-shape drift",
            tree.name(),
            pinfo.entry_size,
            arity * 32,
        )));
    }
    let mut rng = SimpleRng::new();

    // ── 6. Sibling passes: one K-padded FHE round per pass ──────────────
    //
    // There is exactly ONE PIR sibling level (leaf → level-1). Each pass
    // handles at most one leaf per group, and every leaf is in exactly one
    // pass, so per-pass updates of `node_idx` / `current_hash` never
    // interfere — no deferred-update bookkeeping is needed (unlike the
    // multi-level per-bucket walk in `crate::merkle_verify`).
    for pass in 0..max_items_per_group {
        // Which leaf (if any) each group contributes at this pass.
        let mut pass_group_to_item: HashMap<usize, usize> = HashMap::new();
        for (&g, arr) in &items_by_group {
            if let Some(&item) = arr.get(pass) {
                pass_group_to_item.insert(g, item);
            }
        }

        // K FHE queries — real row for a group with a pass-`pass` leaf,
        // random-row dummy for the rest. K-padding: the server sees K
        // indistinguishable FHE queries every pass, regardless of how many
        // leaves are real (privacy requirement, CLAUDE.md "Query Padding").
        let mut queries: Vec<Vec<u8>> = Vec::with_capacity(k);
        for g in 0..k {
            let row = match pass_group_to_item.get(&g) {
                Some(&item) => node_idx[item] as u64 / arity as u64,
                None => rng.next_u64() % num_pt as u64,
            };
            queries.push(sib_client.0.generate_query(row));
        }

        // round_id is vestigial under the per-group design — send 0.
        let msg = encode_sibling_batch_query(tree.req_sibling(), 0, &queries, db_id);
        let request_bytes = msg.len() as u64;
        let resp = conn.roundtrip(&msg).await?;
        if let Some(rec) = leakage_recorder {
            // One PIR sibling level ⇒ level is always 0.
            let kind = match tree {
                OnionTreeKind::Index => RoundKind::IndexMerkleSiblings { level: 0 },
                OnionTreeKind::Data => RoundKind::ChunkMerkleSiblings { level: 0 },
            };
            // K FHE queries, one per PBC group — items[g] = 1 each.
            rec.record_round(
                "onion",
                RoundProfile {
                    kind,
                    server_id: 0,
                    db_id: Some(db_id),
                    request_bytes,
                    response_bytes: (resp.len() as u64).saturating_add(4),
                    items: vec![1u32; k],
                },
            );
        }
        let response_context = format!("OnionPIR {} sibling response", tree.name());
        let payload = response_payload(&resp, tree.resp_sibling(), &response_context)?;
        let batch = decode_sibling_batch_result(payload, 0, k, &response_context)?;

        // Fold each real group's decrypted sibling row into its leaf.
        for (&g, &item) in &pass_group_to_item {
            if failed[item] {
                continue;
            }
            if g >= batch.len() {
                log::warn!(
                    "[PIR-AUDIT] OnionPIR Merkle {} pass {}: result batch \
                     truncated at group {} (len {})",
                    tree.name(),
                    pass,
                    g,
                    batch.len(),
                );
                failed[item] = true;
                continue;
            }
            let raw_pt = sib_client.0.decrypt_response(&batch[g]);
            let row = pir_core::onion_unpack::unpack_onion_plaintext(
                &raw_pt,
                pinfo.poly_degree as usize,
                pinfo.entry_size as usize,
            )
            .ok_or_else(|| {
                PirError::Protocol(format!(
                    "onion_unpack rejected {} sibling plaintext (len={} N={} es={})",
                    tree.name(),
                    raw_pt.len(),
                    pinfo.poly_degree,
                    pinfo.entry_size
                ))
            })?;

            // Recompute the level-1 parent of bin `node_idx[item]`: the
            // decrypted row holds that parent's `arity` leaf children;
            // replace the child at `bin % arity` with the leaf's own
            // committed hash, then hash the `arity` children. If the
            // server lied about any sibling, the parent — and hence the
            // root — will not match (root propagation, see §7).
            let child_pos = (node_idx[item] as usize) % arity;
            let mut children: Vec<Hash256> = Vec::with_capacity(arity);
            for c in 0..arity {
                if c == child_pos {
                    children.push(current_hash[item]);
                } else {
                    let off = c * 32;
                    let mut h = ZERO_HASH;
                    if off + 32 <= row.len() {
                        h.copy_from_slice(&row[off..off + 32]);
                    }
                    children.push(h);
                }
            }
            current_hash[item] = compute_parent_n(&children);
            node_idx[item] /= arity as u32;
        }
    }

    // ── 7. Walk each leaf's cached tree-top to its per-group root ───────
    for i in 0..n {
        let (pbc_group, bin) = keys[i];
        if failed[i] {
            out.insert((pbc_group, bin), false);
            continue;
        }
        // 75 INDEX trees first, then 80 DATA trees.
        let top_idx = match tree {
            OnionTreeKind::Index => pbc_group,
            OnionTreeKind::Data => index_k + pbc_group,
        };
        let top = match all_tops.get(top_idx) {
            Some(t) => t,
            None => {
                log::warn!(
                    "[PIR-AUDIT] OnionPIR Merkle {}: no tree-top for group {} \
                     (leaf bin {})",
                    tree.name(),
                    pbc_group,
                    bin,
                );
                out.insert((pbc_group, bin), false);
                continue;
            }
        };
        let walked = walk_tree_top_to_root(current_hash[i], node_idx[i], top, arity);
        // `top.root()` is `Some` here — `check_tree_top_anchor` already
        // rejected any tree-top without a root level.
        let expected = top.root().unwrap_or(ZERO_HASH);
        let ok = walked == expected;
        if !ok {
            log::warn!(
                "[PIR-AUDIT] OnionPIR Merkle {} group {} bin {}: root MISMATCH \
                 (walked {:02x}{:02x}{:02x}{:02x}.., expected {:02x}{:02x}{:02x}{:02x}..)",
                tree.name(),
                pbc_group,
                bin,
                walked[0],
                walked[1],
                walked[2],
                walked[3],
                expected[0],
                expected[1],
                expected[2],
                expected[3],
            );
        }
        out.insert((pbc_group, bin), ok);
    }

    let verified = out.values().filter(|b| **b).count();
    log::info!(
        "[PIR-AUDIT] OnionPIR Merkle {}: {}/{} leaves verified",
        tree.name(),
        verified,
        n
    );

    Ok(out)
}

/// Convenience: hash a decrypted OnionPIR bin (`SHA256(bytes)`).
///
/// OnionPIR leaves are raw `SHA256` over the decrypted bin bytes — no
/// `bin_idx` prefix (that's the per-bucket convention, not OnionPIR's; see
/// MERKLE_COLOCATION_REVIEW.md §2e).
///
/// Not currently called from the in-crate verifier (which inlines `sha256`
/// at the INDEX / CHUNK decrypt sites in `onion.rs`), but exported as part of
/// the public onion Merkle API surface so external consumers of the `onion`
/// feature can reproduce leaf hashing without reaching into `pir_core::merkle`.
/// Exercised by `test_onion_leaf_hash_matches_sha256` in the tests module.
#[allow(dead_code)]
#[inline]
pub fn onion_leaf_hash(bin_bytes: &[u8]) -> Hash256 {
    sha256(bin_bytes)
}

#[cfg(test)]
mod tests;
