//! OnionPIR Merkle verification.
//!
//! An OnionPIR database commits to its bins with binary Merkle trees whose
//! bottom levels travel inside the bins (`pir_core::onion_merkle_v3`,
//! docs/DB_V3_DESIGN.md §3):
//!
//! * one INDEX tree per PBC group, over that group's cuckoo bins, and one
//!   CHUNK tree over all packed entries, whose leaves bind `entry_id`;
//! * every decrypted INDEX bin and packed CHUNK entry ends in the sibling
//!   hashes of the bottom 8 levels of its tree;
//! * the tree-top blob holds the level-8 nodes of every tree, INDEX trees
//!   first, then the CHUNK tree.
//!
//! [`verify_onion_merkle_batch`] folds each leaf's in-bin path and compares
//! the result with the tree-top the connection holds. It sends no query of
//! its own beyond the tree-top fetch, so the verification traffic does not
//! depend on what was found.
//!
//! The tree-top blob does not depend on the query. It is fetched and
//! anchor-checked once per connection and database ([`ConnectionTreeTops`])
//! and reused by every later verification on that connection.
//!
//! # Trust model
//!
//! The verification anchor is `super_root`, the hash of the tree roots
//! (`onion_merkle_v3::super_root`). In advisory mode, `super_root` is
//! server-supplied and proves internal consistency only. When the native
//! client explicitly installs verified database roots, it replaces that
//! diagnostic value with the attested `onion_super_root` and preflights the
//! tree-tops before any address query.
//!
//! # Privacy invariant
//!
//! **INDEX leaf symmetry** — the caller submits `INDEX_CUCKOO_NUM_HASHES = 2`
//! INDEX leaves per query (both probed cuckoo positions), regardless of
//! outcome (CLAUDE.md "Merkle INDEX item-count symmetry").
//!
//! The module is only compiled under the `onion` feature flag, with the
//! OnionPIR client that uses it.

#![cfg(feature = "onion")]

use crate::protocol::reject_error_response;
use crate::transport::PirTransport;
use pir_core::merkle::{sha256, Hash256, ZERO_HASH};
use pir_core::onion_merkle_v3;
use pir_sdk::{LeakageRecorder, PirError, PirResult, RoundKind, RoundProfile};
use std::collections::HashMap;
use std::sync::Arc;

// ─── Wire codes (match crates/protocol/runtime/src/onionpir.rs) ─────────────

/// Request: fetch the tree-top blob.
pub const REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP: u8 = 0x54;
/// Response: the tree-top blob.
pub const RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP: u8 = 0x54;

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
    fn name(self) -> &'static str {
        match self {
            OnionTreeKind::Index => "index",
            OnionTreeKind::Data => "data",
        }
    }
}

/// OnionPIR Merkle metadata for one DB, parsed from the server's
/// `onionpir_merkle` JSON section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionMerkleInfo {
    /// The verification anchor (`onion_merkle_v3::super_root` of the tree
    /// roots). Advisory callers keep the value parsed from server info,
    /// which proves only internal consistency. Strict callers replace it
    /// with the proof-verified `onion_super_root` before
    /// [`check_tree_top_anchor`] runs, binding the fetched tree-tops to the
    /// attested database commitment.
    pub super_root: Hash256,
    /// `SHA256` of the whole tree-top blob — a JSON-declared integrity
    /// value. `super_root` is the verification anchor; this is a cheap
    /// check that catches blob truncation / corruption with a clearer
    /// diagnostic.
    pub tree_tops_hash: Hash256,
    /// Byte length of the tree-top blob, as declared in the JSON.
    pub tree_tops_size: usize,
    /// Number of INDEX trees, one per PBC group. There is one CHUNK tree.
    pub index_trees: usize,
}

impl OnionMerkleInfo {
    /// Number of trees of `tree`'s kind.
    fn trees(&self, tree: OnionTreeKind) -> usize {
        match tree {
            OnionTreeKind::Index => self.index_trees,
            OnionTreeKind::Data => CHUNK_TREES,
        }
    }
}

/// The CHUNK level has one tree over all packed entries.
const CHUNK_TREES: usize = 1;

/// One leaf to be verified.
#[derive(Clone, Debug)]
pub struct OnionMerkleLeaf {
    /// Which tree kind this leaf lives in.
    pub tree: OnionTreeKind,
    /// PBC group index — selects the INDEX tree. 0 for a DATA leaf: there
    /// is one CHUNK tree.
    pub pbc_group: usize,
    /// Leaf index in the tree: the cuckoo bin within the group for an INDEX
    /// leaf, the `entry_id` for a DATA leaf.
    pub bin: u32,
    /// The position-binding hash of the bin's payload
    /// (`onion_merkle_v3::{index,entry}_leaf_hash`).
    pub hash: Hash256,
    /// The sibling hashes the bin carried after its payload.
    pub path: Vec<u8>,
    /// Back-reference to the query this leaf belongs to, so callers can
    /// aggregate per-query verification verdicts.
    pub result_idx: usize,
}

/// Parsed tree-top of **one** Merkle tree.
#[derive(Clone, Debug)]
pub struct OnionTreeTopCache {
    /// Tree level of the cached nodes: the number of levels the bins carry.
    pub cache_from_level: usize,
    /// Merkle arity recorded in this tree's header.
    pub arity: usize,
    /// Cached hashes, bottom-up. A supported tree-top has one level: the
    /// nodes [`check_tree_top_anchor`] hashes to the tree root.
    pub levels: Vec<Vec<Hash256>>,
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
/// ```json
/// "onionpir_merkle": {
///   "arity": 2,
///   "in_bin_levels": 8,
///   "super_root": "<64 hex>",
///   "tree_tops_hash": "<64 hex>",
///   "tree_tops_size": 122000,
///   "index": {"k": 75},
///   "data":  {"k": 1}
/// }
/// ```
///
/// `Ok(None)` when the JSON has no `onionpir_merkle` section: the server
/// publishes no OnionPIR Merkle commitment for this DB, and its results stay
/// unverified (analogous to `has_bucket_merkle = false`).
///
/// A section that is present must describe the in-bin layout: binary trees,
/// 8 sibling levels in every bin, one CHUNK tree. Anything else, a missing
/// field included, is an error: the client has no other way to verify or to
/// split a bin, so such a database is not queried.
pub fn parse_onionpir_merkle(json: &str) -> PirResult<Option<OnionMerkleInfo>> {
    let Some(section) = extract_json_object(json, "onionpir_merkle") else {
        return Ok(None);
    };
    let unsupported = |what: &str| {
        PirError::Protocol(format!(
            "unsupported OnionPIR Merkle layout: {what} (expected binary trees with {} sibling \
             levels in every bin and one CHUNK tree)",
            onion_merkle_v3::IN_BIN_LEVELS
        ))
    };
    let field = |object: &str, key: &str| {
        json_u64(object, key).ok_or_else(|| unsupported(&format!("{key} is missing")))
    };
    let kind_trees = |key: &str| {
        let object =
            extract_json_object(section, key).ok_or_else(|| unsupported(&format!("no {key}")))?;
        field(object, "k")
    };

    let arity = field(section, "arity")?;
    if arity != 2 {
        return Err(unsupported(&format!("arity {arity}")));
    }
    let in_bin_levels = field(section, "in_bin_levels")?;
    if in_bin_levels != onion_merkle_v3::IN_BIN_LEVELS as u64 {
        return Err(unsupported(&format!("in_bin_levels {in_bin_levels}")));
    }
    let index_trees = kind_trees("index")? as usize;
    if index_trees == 0 {
        return Err(unsupported("no INDEX tree"));
    }
    let chunk_trees = kind_trees("data")?;
    if chunk_trees != CHUNK_TREES as u64 {
        return Err(unsupported(&format!("{chunk_trees} CHUNK trees")));
    }
    let super_root =
        json_hex32(section, "super_root").ok_or_else(|| unsupported("invalid super_root"))?;
    let tree_tops_hash = json_hex32(section, "tree_tops_hash")
        .ok_or_else(|| unsupported("invalid tree_tops_hash"))?;
    let tree_tops_size = field(section, "tree_tops_size")? as usize;

    Ok(Some(OnionMerkleInfo {
        super_root,
        tree_tops_hash,
        tree_tops_size,
        index_trees,
    }))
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

/// Parse the tree-top blob `merkle_onion_tree_tops.bin`: the INDEX trees
/// first, then the CHUNK tree.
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
/// into the trust-anchor binding.
///
/// Returns `true` iff the blob is bound to the selected anchor. Three
/// checks, all required:
///
/// 1. The blob has exactly `index_trees + 1` trees.
/// 2. The blob length / `SHA256` match the JSON-declared `tree_tops_size` /
///    `tree_tops_hash` (integrity — both come from the same server JSON as
///    `super_root`; this just yields a clearer diagnostic on corruption).
/// 3. Every tree-top is the single level-8 node list of a binary tree, and
///    the roots computed from them — the INDEX roots, then the CHUNK root —
///    hash to `super_root`. Do not skip or weaken it: without it any blob
///    would pass, and an attested anchor would have nothing to bind to.
fn check_tree_top_anchor(
    info: &OnionMerkleInfo,
    blob: &[u8],
    all_tops: &[OnionTreeTopCache],
) -> bool {
    let expected_trees = info.index_trees + CHUNK_TREES;
    if all_tops.len() != expected_trees {
        log::error!(
            "[PIR-AUDIT] OnionPIR Merkle: tree-top blob has {} trees, \
             expected {} ({} INDEX + {} CHUNK) — REJECTING ALL LEAVES",
            all_tops.len(),
            expected_trees,
            info.index_trees,
            CHUNK_TREES,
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
    // The tree count was checked: the last root is the CHUNK root.
    let (index_roots, chunk_root) = roots.split_at(info.index_trees);
    if chunk_root.len() != CHUNK_TREES
        || onion_merkle_v3::super_root(index_roots, &chunk_root[0]) != info.super_root
    {
        log::error!(
            "[PIR-AUDIT] OnionPIR Merkle: SUPER-ROOT MISMATCH over {} \
             tree-tops — REJECTING ALL LEAVES",
            all_tops.len(),
        );
        return false;
    }
    true
}

/// The tree-tops bound to `info`: the connection's cached copy, else a fetch
/// that is cached once it matches the anchor. `Ok(None)` when the fetched
/// blob does not match the anchor.
async fn bound_tree_tops(
    conn: &mut dyn PirTransport,
    info: &OnionMerkleInfo,
    db_id: u8,
    leakage_recorder: Option<&Arc<dyn LeakageRecorder>>,
    cache: &mut ConnectionTreeTops,
) -> PirResult<Option<Arc<Vec<OnionTreeTopCache>>>> {
    if let Some(tops) = cache.get(db_id, info) {
        return Ok(Some(tops));
    }
    let req = encode_tree_top_request(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, db_id);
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
    let blob = response_payload(
        &resp,
        RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP,
        "OnionPIR tree-top response",
    )?;
    let all_tops = parse_onion_tree_top_cache(blob)?;
    log::info!(
        "[PIR-AUDIT] OnionPIR Merkle tree-top: {} trees parsed",
        all_tops.len(),
    );
    if !check_tree_top_anchor(info, blob, &all_tops) {
        return Ok(None);
    }
    let all_tops = Arc::new(all_tops);
    cache.0.insert(db_id, (info.clone(), all_tops.clone()));
    Ok(Some(all_tops))
}

/// Fetch and bind the tree-top blob before any address query.
pub(crate) async fn preflight_onion_tree_tops(
    conn: &mut dyn PirTransport,
    info: &OnionMerkleInfo,
    db_id: u8,
    cache: &mut ConnectionTreeTops,
) -> PirResult<()> {
    match bound_tree_tops(conn, info, db_id, None, cache).await? {
        Some(_) => Ok(()),
        None => Err(PirError::VerificationFailed(
            "OnionPIR tree-tops do not match installed onion_super_root".into(),
        )),
    }
}

// ─── Verifier ───────────────────────────────────────────────────────────────

/// Per-leaf verification verdict: `(tree_kind, pbc_group, bin) → verified`.
///
/// `verified == true` means the leaf's in-bin path leads to the tree-top of
/// its tree, and the tree-tops are bound to the selected `super_root` (see
/// the module-level trust-model notes for what that anchor guarantees).
pub type OnionMerkleVerdicts = HashMap<(OnionTreeKind, usize, u32), bool>;

/// Reject contradictory claims for one Merkle leaf coordinate before any
/// verification traffic is sent.
///
/// Repeating the same `(tree, pbc_group, bin, hash)` is harmless: the
/// verdict of a coordinate covers every probe of it. Repeating the coordinate with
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

/// Verify OnionPIR Merkle leaves of both kinds against the connection's
/// tree-tops.
///
/// * `conn` — the connection used for the regular queries.
/// * `info` — parsed [`OnionMerkleInfo`] for the current DB.
/// * `leaves` — one entry per probed leaf. If one coordinate
///   `(tree, pbc_group, bin)` appears with different hashes, the whole batch
///   is rejected before any request is sent.
/// * `db_id` — DB under verification.
/// * `tree_tops` — the connection's tree-top cache; the blob is fetched
///   only when it holds none bound to `info`.
///
/// A leaf verifies iff its in-bin path leads from its hash to the level-8
/// node of its tree at `bin >> 8`. One coordinate may be probed more than
/// once in a batch; it verifies iff every probe does.
///
/// On decode / protocol error the function propagates; on individual leaf
/// verification failure the verdict map entry is `false` (not an error).
pub async fn verify_onion_merkle_batch(
    conn: &mut dyn PirTransport,
    info: &OnionMerkleInfo,
    leaves: &[OnionMerkleLeaf],
    db_id: u8,
    leakage_recorder: Option<Arc<dyn LeakageRecorder>>,
    tree_tops: &mut ConnectionTreeTops,
) -> PirResult<OnionMerkleVerdicts> {
    // Validate the whole INDEX + DATA batch before the tree-top request.
    validate_duplicate_leaf_hashes(leaves)?;

    let all_tops = bound_tree_tops(conn, info, db_id, leakage_recorder.as_ref(), tree_tops).await?;
    let mut verdicts: OnionMerkleVerdicts = HashMap::new();
    for leaf in leaves {
        let top_idx = match leaf.tree {
            OnionTreeKind::Index => leaf.pbc_group,
            OnionTreeKind::Data => info.index_trees + leaf.pbc_group,
        };
        let in_kind = leaf.pbc_group < info.trees(leaf.tree);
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
        "[PIR-AUDIT] OnionPIR Merkle: {}/{} leaves verified",
        verdicts.values().filter(|ok| **ok).count(),
        verdicts.len(),
    );
    Ok(verdicts)
}

#[cfg(test)]
mod tests;
