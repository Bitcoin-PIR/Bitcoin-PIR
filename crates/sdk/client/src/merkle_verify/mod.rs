//! Per-bucket bin Merkle verification for native DPF clients.
//!
//! This mirrors the web TypeScript implementation in
//! `web/src/merkle-verify-bucket.ts`.
//!
//! Each PBC group (K=75 INDEX, K_CHUNK=80 CHUNK) has its own arity-8 Merkle
//! tree over the cuckoo bins. Sibling tables are flat (row = 8 × 32B child
//! hashes), indexed directly by `bin_index / 8` at each level.
//!
//! ## Flow
//!
//! 1. Compute `leaf = SHA256(bin_index_u32_LE || bin_content)` (see
//!    `pir_core::merkle::compute_bin_leaf_hash`).
//! 2. For each sibling level, issue a padded batch DPF query (`REQ_BUCKET_MERKLE_SIB_BATCH`
//!    = 0x33) across all K groups. Real queries target the group's current
//!    `node_idx / 8`; empty groups get random dummies so the server cannot
//!    distinguish real from padding (privacy requirement in CLAUDE.md).
//! 3. XOR server0 / server1 responses → 256-byte row of 8 child hashes.
//!    Replace the child at `node_idx % 8` with the running hash, recompute
//!    parent, and advance `node_idx /= 8`.
//! 4. Walk the per-group tree-top cache (fetched via `REQ_BUCKET_MERKLE_TREE_TOPS`
//!    = 0x34) to the root.
//! 5. Compare with the per-group root from the tree-top blob.
//!
//! ## Padding preservation
//!
//! Within each sibling-level round, exactly K (INDEX) / K_CHUNK (CHUNK) DPF
//! queries are sent — one per group. When two items share the same PBC group
//! (e.g. both cuckoo positions of a not-found query), we run multiple passes;
//! each pass is itself fully padded to K. Never optimize this away — it is a
//! privacy requirement, not an artifact.
//!
//! ## Trust model (what "verified" means here)
//!
//! Without an installed root, the per-group roots come from the server's
//! tree-tops blob and prove internal consistency only. When a client installs
//! [`crate::VerifiedDatabaseRoots`], the SDK first checks the exact ordered
//! root list against its attested `bucket_super_root` and caches the tree-tops
//! only after that binding succeeds.

use crate::protocol::decode_error_response_message;
use crate::transport::PirTransport;
use async_trait::async_trait;
use libdpf::Dpf;
use pir_core::merkle::{compute_bin_leaf_hash, compute_parent_n, Hash256, ZERO_HASH};
use pir_core::params::compute_dpf_n;
use pir_sdk::{LeakageRecorder, PirError, PirResult, RoundKind, RoundProfile};
use sha2::{Digest, Sha256};

use std::collections::HashMap;
use std::sync::Arc;

// ─── Constants ──────────────────────────────────────────────────────────────

/// Arity of the per-bucket bin Merkle tree (matches web client / pir-core).
pub const BUCKET_MERKLE_ARITY: usize = 8;

/// One sibling row is `arity × 32B = 256B` child hashes.
pub const BUCKET_MERKLE_SIB_ROW_SIZE: usize = BUCKET_MERKLE_ARITY * 32;

const REQ_BUCKET_MERKLE_SIB_BATCH: u8 = 0x33;
const RESP_BUCKET_MERKLE_SIB_BATCH: u8 = 0x33;
const REQ_BUCKET_MERKLE_TREE_TOPS: u8 = 0x34;
const RESP_BUCKET_MERKLE_TREE_TOPS: u8 = 0x34;

// ─── Types ──────────────────────────────────────────────────────────────────

/// One verifiable Merkle "item" — all bins that must pass for a single query
/// to be considered verified.
///
/// The mapping from scripthash queries to items is:
///
/// * FOUND query → exactly one item (one INDEX bin + N CHUNK bins).
/// * NOT-FOUND query → `INDEX_CUCKOO_NUM_HASHES` items, one per bin checked,
///   each with empty chunk vectors. All must pass to prove absence.
#[derive(Clone, Debug)]
pub struct BucketMerkleItem {
    /// PBC group for this INDEX bin (0..K-1).
    pub index_pbc_group: usize,
    /// Cuckoo bin index within the group (the leaf index in the group's tree).
    pub index_bin_index: u32,
    /// Raw XOR'd bin content from PIR (INDEX_SLOTS_PER_BIN × INDEX_SLOT_SIZE bytes).
    pub index_bin_content: Vec<u8>,
    /// Per-chunk PBC group (0..K_CHUNK-1).
    pub chunk_pbc_groups: Vec<usize>,
    /// Per-chunk bin index.
    pub chunk_bin_indices: Vec<u32>,
    /// Per-chunk XOR'd bin content (CHUNK_SLOTS_PER_BIN × CHUNK_SLOT_SIZE bytes).
    pub chunk_bin_contents: Vec<Vec<u8>>,
}

/// Parsed tree-top cache for one per-group Merkle tree.
#[derive(Clone, Debug)]
pub struct TreeTop {
    /// The sibling-level depth below the first cached level.
    /// Equals the number of DPF sibling rounds needed per item.
    pub cache_from_level: usize,
    /// Cached hashes, bottom-up. Last level is always `[root]` (length 1).
    pub levels: Vec<Vec<Hash256>>,
}

impl TreeTop {
    /// Returns the root hash for this group, or `None` if the top is empty.
    pub fn root(&self) -> Option<Hash256> {
        self.levels.last().and_then(|lvl| lvl.first().copied())
    }
}

/// Bind the protocol-ordered INDEX + CHUNK roots to an attested super-root.
pub(crate) fn verify_tree_tops_super_root(
    tree_tops: &[TreeTop],
    index_k: usize,
    chunk_k: usize,
    expected: &[u8; 32],
) -> PirResult<()> {
    let exact = index_k + chunk_k;
    if tree_tops.len() != exact {
        return Err(PirError::VerificationFailed(format!(
            "bucket tree-tops count mismatch: expected {} ({} INDEX + {} CHUNK), got {}",
            exact,
            index_k,
            chunk_k,
            tree_tops.len()
        )));
    }
    let mut hasher = Sha256::new();
    for (position, top) in tree_tops.iter().enumerate() {
        let root = top.root().ok_or_else(|| {
            PirError::VerificationFailed(format!("bucket tree-top {} has no root", position))
        })?;
        hasher.update(root);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if &actual != expected {
        return Err(PirError::VerificationFailed(format!(
            "bucket tree-tops super-root mismatch: expected {}, got {}",
            hex::encode(expected),
            hex::encode(actual)
        )));
    }
    Ok(())
}

mod wire;
use wire::decode_sibling_batch_frame;
pub use wire::{encode_sibling_batch, fetch_tree_tops};

// ─── Sibling querier trait ──────────────────────────────────────────────────

/// Abstract one K-padded sibling-query round at a given Merkle level.
///
/// Separates the DPF- vs. HarmonyPIR-specific wire plumbing from the
/// shared Merkle-walk logic. Implementors are responsible for issuing
/// exactly one server round-trip covering `table_k = pass_targets.len()`
/// groups — both real targets and random/synthetic dummies — and
/// returning the XOR-reconstructed 256-byte sibling rows for the real
/// slots.
///
/// # Contract
///
/// * **`pass_targets[g] = Some(target_group_idx)`** — real query. `target_group_idx`
///   is the child-group index at this Merkle level (i.e. `node_idx / arity`).
///   The querier MUST send a genuine query for that index and return the
///   reconstructed row in `Ok(rows[g] = Some(..))`.
/// * **`pass_targets[g] = None`** — padding slot. The querier MUST still
///   issue a dummy query for that group (K-padding preservation is a
///   privacy requirement — see CLAUDE.md "Query Padding"). The returned
///   `rows[g]` must be `None`.
///
/// Returned rows MUST be exactly [`BUCKET_MERKLE_SIB_ROW_SIZE`] (= 256)
/// bytes. The caller records missing or wrong-sized rows as malformed
/// evidence, completes every padded sibling round, and then forces that
/// item's result to verification failure.
///
/// `table_type` is `0` for INDEX trees and `1` for CHUNK trees. `level` is
/// the sibling level (0-indexed, bottom-up).
/// `level_bins_per_table` is the number of bins per group at *this* level
/// (= `ceil(main_bins / arity^(level+1))`). Querier impls that use DPF
/// internally need it to size the DPF domain; HarmonyPIR impls need it
/// when sizing/building group state.
#[async_trait]
pub trait BucketMerkleSiblingQuerier: Send {
    async fn query_pass(
        &mut self,
        table_type: u8,
        level: usize,
        level_bins_per_table: u32,
        pass_targets: &[Option<u32>],
        db_id: u8,
    ) -> PirResult<Vec<Option<Vec<u8>>>>;

    /// Pipelined batch of passes at the same `(table_type, level)`.
    ///
    /// All passes share `level_bins_per_table` and a single PBC-group
    /// partitioning per level — they only differ in `pass_targets`
    /// (which child each item under each group walks). Passes at the
    /// same level are INDEPENDENT (each item appears in exactly one
    /// pass, items in different passes have different `node_idx` at
    /// this level), so they can be sent back-to-back over the same
    /// transport without changing the result.
    ///
    /// The default implementation falls back to one
    /// [`query_pass`](Self::query_pass) call per pass, preserving the
    /// pre-2026-05-13 wire shape for any impl that doesn't override.
    /// Overriding impls (e.g. `HarmonySiblingQuerier`) issue all sends
    /// before reading any response, collapsing N sequential RTTs into
    /// one wall-clock RTT plus N server-walks pipelined on the same
    /// socket.
    ///
    /// Returns one `Vec<Option<Vec<u8>>>` per pass, in the same order
    /// as `passes`. The order MUST match — callers walk both vectors
    /// in lockstep.
    async fn query_passes(
        &mut self,
        table_type: u8,
        level: usize,
        level_bins_per_table: u32,
        passes: &[Vec<Option<u32>>],
        db_id: u8,
    ) -> PirResult<Vec<Vec<Option<Vec<u8>>>>> {
        let mut out = Vec::with_capacity(passes.len());
        for pass_targets in passes {
            let rows = self
                .query_pass(table_type, level, level_bins_per_table, pass_targets, db_id)
                .await?;
            out.push(rows);
        }
        Ok(out)
    }

    /// Ordered batch spanning every sibling level for one table type.
    /// Targets depend only on the leaf position, so implementations may send
    /// all levels before receiving any response. The default keeps the legacy
    /// sequential-level behaviour.
    async fn query_levels(
        &mut self,
        table_type: u8,
        levels: &[SiblingLevelPlan],
        db_id: u8,
    ) -> PirResult<Vec<Vec<Vec<Option<Vec<u8>>>>>> {
        let mut out = Vec::with_capacity(levels.len());
        for level in levels {
            out.push(
                self.query_passes(
                    table_type,
                    level.level,
                    level.level_bins_per_table,
                    &level.passes,
                    db_id,
                )
                .await?,
            );
        }
        Ok(out)
    }
}

/// All padded passes required for one Merkle sibling level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingLevelPlan {
    pub level: usize,
    pub level_bins_per_table: u32,
    pub passes: Vec<Vec<Option<u32>>>,
}

// ─── DPF sibling querier ────────────────────────────────────────────────────

/// `BucketMerkleSiblingQuerier` impl that fulfils each pass with a two-server
/// DPF sibling batch (variant `REQ_BUCKET_MERKLE_SIB_BATCH = 0x33`).
///
/// Borrows both transports mutably for its lifetime so one pass = exactly
/// one request/response per server. Generic over `&mut dyn PirTransport` so
/// callers can plug in `WsConnection` (the production path) or any other
/// transport (tests, future WASM WebSocket impl).
pub struct DpfSiblingQuerier<'a> {
    conn0: &'a mut dyn PirTransport,
    conn1: &'a mut dyn PirTransport,
    dpf: Dpf,
    rng: SimpleRng,
    /// Optional leakage recorder. When installed, every
    /// [`query_pass`](Self::query_pass) emits two `RoundProfile`s
    /// (one per server) tagged `IndexMerkleSiblings` or
    /// `ChunkMerkleSiblings` per the `table_type` it was called with.
    leakage_recorder: Option<Arc<dyn LeakageRecorder>>,
}

struct PreparedDpfSiblingRound {
    table_type: u8,
    level: usize,
    db_id: u8,
    pass_targets: Vec<Option<u32>>,
    request0: Vec<u8>,
    request1: Vec<u8>,
    request0_bytes: u64,
    request1_bytes: u64,
    items_per_group: Vec<u32>,
}

impl<'a> DpfSiblingQuerier<'a> {
    pub fn new(conn0: &'a mut dyn PirTransport, conn1: &'a mut dyn PirTransport) -> Self {
        Self {
            conn0,
            conn1,
            dpf: Dpf::with_default_key(),
            rng: SimpleRng::new(),
            leakage_recorder: None,
        }
    }

    /// Install (or replace) a leakage recorder. Subsequent passes emit
    /// structured `RoundProfile`s; passing `None` silences emission.
    pub fn set_leakage_recorder(&mut self, recorder: Option<Arc<dyn LeakageRecorder>>) {
        self.leakage_recorder = recorder;
    }

    fn prepare_round(
        &mut self,
        table_type: u8,
        level: usize,
        level_bins_per_table: u32,
        pass_targets: &[Option<u32>],
        db_id: u8,
    ) -> PreparedDpfSiblingRound {
        let num_groups = level_bins_per_table as u64;
        let dpf_n = compute_dpf_n(num_groups as usize);
        let mut s0_keys = Vec::with_capacity(pass_targets.len());
        let mut s1_keys = Vec::with_capacity(pass_targets.len());
        for target in pass_targets {
            let alpha = match *target {
                Some(target) => target as u64,
                None if num_groups == 0 => 0,
                None => self.rng.next_u64() % num_groups,
            };
            let (key0, key1) = self.dpf.gen(alpha, dpf_n);
            s0_keys.push(key0.to_bytes());
            s1_keys.push(key1.to_bytes());
        }
        let round_id = (table_type as u16) * 100 + level as u16;
        let request0 = encode_sibling_batch(db_id, round_id, &s0_keys);
        let request1 = encode_sibling_batch(db_id, round_id, &s1_keys);
        PreparedDpfSiblingRound {
            table_type,
            level,
            db_id,
            pass_targets: pass_targets.to_vec(),
            request0_bytes: request0.len() as u64,
            request1_bytes: request1.len() as u64,
            items_per_group: s0_keys.iter().map(|_| 1).collect(),
            request0,
            request1,
        }
    }

    fn finish_round(
        &self,
        round: &PreparedDpfSiblingRound,
        response0: &[u8],
        response1: &[u8],
    ) -> PirResult<Vec<Option<Vec<u8>>>> {
        if let Some(recorder) = &self.leakage_recorder {
            let kind = match round.table_type {
                1 => RoundKind::ChunkMerkleSiblings {
                    level: round.level as u8,
                },
                _ => RoundKind::IndexMerkleSiblings {
                    level: round.level as u8,
                },
            };
            for (server_id, request_bytes, response_bytes) in [
                (0, round.request0_bytes, response0.len() as u64),
                (1, round.request1_bytes, response1.len() as u64),
            ] {
                recorder.record_round(
                    "dpf",
                    RoundProfile {
                        kind,
                        server_id,
                        db_id: Some(round.db_id),
                        request_bytes,
                        response_bytes,
                        items: round.items_per_group.clone(),
                    },
                );
            }
        }
        let expected_round_id = (round.table_type as u16) * 100 + round.level as u16;
        let expected_groups = round.pass_targets.len();
        let rows0 = decode_sibling_batch_frame(
            response0,
            expected_round_id,
            expected_groups,
            "DPF Merkle server0",
        )?;
        let rows1 = decode_sibling_batch_frame(
            response1,
            expected_round_id,
            expected_groups,
            "DPF Merkle server1",
        )?;
        let mut out = vec![None; round.pass_targets.len()];
        for (group, target) in round.pass_targets.iter().enumerate() {
            if target.is_none()
                || group >= rows0.len()
                || group >= rows1.len()
                || rows0[group].is_empty()
                || rows1[group].is_empty()
            {
                continue;
            }
            let mut row = rows0[group][0].clone();
            xor_into(&mut row, &rows1[group][0]);
            out[group] = Some(row);
        }
        Ok(out)
    }
}

#[async_trait]
impl BucketMerkleSiblingQuerier for DpfSiblingQuerier<'_> {
    async fn query_pass(
        &mut self,
        table_type: u8,
        level: usize,
        level_bins_per_table: u32,
        pass_targets: &[Option<u32>],
        db_id: u8,
    ) -> PirResult<Vec<Option<Vec<u8>>>> {
        let table_k = pass_targets.len();
        let num_groups_at_level = level_bins_per_table as u64;
        let level_dpf_n = compute_dpf_n(num_groups_at_level as usize);

        let mut s0_keys: Vec<Vec<u8>> = Vec::with_capacity(table_k);
        let mut s1_keys: Vec<Vec<u8>> = Vec::with_capacity(table_k);
        for target in pass_targets.iter() {
            let alpha = match *target {
                Some(t) => t as u64,
                None => {
                    if num_groups_at_level == 0 {
                        0
                    } else {
                        self.rng.next_u64() % num_groups_at_level
                    }
                }
            };
            let (k0, k1) = self.dpf.gen(alpha, level_dpf_n);
            s0_keys.push(k0.to_bytes());
            s1_keys.push(k1.to_bytes());
        }

        // round_id mirrors the TS convention: table_type * 100 + level.
        let round_id = (table_type as u16) * 100 + level as u16;
        let req0 = encode_sibling_batch(db_id, round_id, &s0_keys);
        let req1 = encode_sibling_batch(db_id, round_id, &s1_keys);

        // Capture wire shape before `send` consumes the buffers. The
        // K-padding invariant says every Merkle sibling pass emits exactly
        // K (INDEX) or K_CHUNK (CHUNK) queries, one per group — the
        // `items` length below is what tests assert.
        let req0_bytes = req0.len() as u64;
        let req1_bytes = req1.len() as u64;
        let items_per_group: Vec<u32> = s0_keys.iter().map(|_| 1u32).collect();

        self.conn0.send(req0).await?;
        self.conn1.send(req1).await?;
        let resp0_raw = self.conn0.recv().await?;
        let resp1_raw = self.conn1.recv().await?;

        if let Some(rec) = &self.leakage_recorder {
            // table_type matches the convention in `verify_sibling_levels`:
            // 0 → INDEX trees, 1 → CHUNK trees. Treat any other value as
            // INDEX (defensive — current callers only pass 0 or 1).
            let kind = match table_type {
                1 => RoundKind::ChunkMerkleSiblings { level: level as u8 },
                _ => RoundKind::IndexMerkleSiblings { level: level as u8 },
            };
            for (sid, req_bytes, resp_bytes) in [
                (0u8, req0_bytes, resp0_raw.len() as u64),
                (1u8, req1_bytes, resp1_raw.len() as u64),
            ] {
                rec.record_round(
                    "dpf",
                    RoundProfile {
                        kind,
                        server_id: sid,
                        db_id: Some(db_id),
                        request_bytes: req_bytes,
                        response_bytes: resp_bytes,
                        items: items_per_group.clone(),
                    },
                );
            }
        }
        let r0 = decode_sibling_batch_frame(&resp0_raw, round_id, table_k, "DPF Merkle server0")?;
        let r1 = decode_sibling_batch_frame(&resp1_raw, round_id, table_k, "DPF Merkle server1")?;

        let mut out: Vec<Option<Vec<u8>>> = vec![None; table_k];
        for (g, target) in pass_targets.iter().enumerate() {
            if target.is_none() {
                continue;
            }
            if g >= r0.len() || g >= r1.len() || r0[g].is_empty() || r1[g].is_empty() {
                // Let the caller handle the missing row by coercing to ZERO_HASH.
                continue;
            }
            let mut row = r0[g][0].clone();
            xor_into(&mut row, &r1[g][0]);
            out[g] = Some(row);
        }
        Ok(out)
    }

    async fn query_levels(
        &mut self,
        table_type: u8,
        levels: &[SiblingLevelPlan],
        db_id: u8,
    ) -> PirResult<Vec<Vec<Vec<Option<Vec<u8>>>>>> {
        let mut prepared = Vec::with_capacity(levels.len());
        for level in levels {
            let mut rounds = Vec::with_capacity(level.passes.len());
            for pass in &level.passes {
                rounds.push(self.prepare_round(
                    table_type,
                    level.level,
                    level.level_bins_per_table,
                    pass,
                    db_id,
                ));
            }
            prepared.push(rounds);
        }

        for rounds in &mut prepared {
            for round in rounds {
                self.conn0.send(std::mem::take(&mut round.request0)).await?;
                self.conn1.send(std::mem::take(&mut round.request1)).await?;
            }
        }

        // Drain the entire ordered response wave before decoding evidence.
        let mut responses = Vec::with_capacity(prepared.len());
        for rounds in &prepared {
            let mut level_responses = Vec::with_capacity(rounds.len());
            for _ in rounds {
                level_responses.push((self.conn0.recv().await?, self.conn1.recv().await?));
            }
            responses.push(level_responses);
        }

        let mut out = Vec::with_capacity(prepared.len());
        for (rounds, level_responses) in prepared.iter().zip(&responses) {
            let mut level_out = Vec::with_capacity(rounds.len());
            for (round, (response0, response1)) in rounds.iter().zip(level_responses) {
                level_out.push(self.finish_round(round, response0, response1)?);
            }
            out.push(level_out);
        }
        Ok(out)
    }
}

// ─── Main verification ──────────────────────────────────────────────────────

/// Batch-verify per-bucket bin Merkle proofs using DPF sibling queries.
///
/// Convenience wrapper: builds a [`DpfSiblingQuerier`] and calls
/// [`verify_bucket_merkle_batch_generic`]. See that function for details.
///
/// Preserves K / K_CHUNK query padding at every sibling level. When two items
/// share a PBC group, multiple passes are run — each pass itself padded.
#[allow(clippy::too_many_arguments)]
pub async fn verify_bucket_merkle_batch_dpf(
    conn0: &mut dyn PirTransport,
    conn1: &mut dyn PirTransport,
    items: &[BucketMerkleItem],
    index_bins: u32,
    chunk_bins: u32,
    index_k: usize,
    chunk_k: usize,
    db_id: u8,
    tree_tops: &[TreeTop],
    leakage_recorder: Option<Arc<dyn LeakageRecorder>>,
) -> PirResult<Vec<bool>> {
    let mut querier = DpfSiblingQuerier::new(conn0, conn1);
    querier.set_leakage_recorder(leakage_recorder);
    verify_bucket_merkle_batch_generic(
        &mut querier,
        items,
        index_bins,
        chunk_bins,
        index_k,
        chunk_k,
        db_id,
        tree_tops,
    )
    .await
}

/// Backend-agnostic per-bucket Merkle batch verifier.
///
/// Drives the shared sibling-walk via an arbitrary
/// [`BucketMerkleSiblingQuerier`]. Used directly by the HarmonyPIR client;
/// [`verify_bucket_merkle_batch_dpf`] wraps it with a DPF-specific querier.
///
/// # Parameters
///
/// * `querier` — per-pass sibling fetcher. See the trait docs.
/// * `items` — one per bin to verify (multiple per query for not-found proofs).
/// * `index_bins` — bins per table at the INDEX level (`DatabaseInfo::index_bins`).
/// * `chunk_bins` — bins per table at the CHUNK level.
/// * `index_k`, `chunk_k` — K and K_CHUNK from `DatabaseInfo`.
/// * `db_id` — active database id.
/// * `tree_tops` — parsed tree-tops blob (exactly `index_k + chunk_k` entries).
///
/// # Returns
///
/// `Vec<bool>` of length `items.len()`; `true` iff the item's Merkle path
/// reconstructs to the expected per-group root.
#[allow(clippy::too_many_arguments)]
pub async fn verify_bucket_merkle_batch_generic(
    querier: &mut dyn BucketMerkleSiblingQuerier,
    items: &[BucketMerkleItem],
    index_bins: u32,
    chunk_bins: u32,
    index_k: usize,
    chunk_k: usize,
    db_id: u8,
    tree_tops: &[TreeTop],
) -> PirResult<Vec<bool>> {
    if tree_tops.len() < index_k + chunk_k {
        // Catalog declared K_INDEX / K_CHUNK but the server's tree-tops
        // blob has fewer entries — client and server disagree on the
        // PBC group count. This is a version/feature skew, not a
        // transient wire corruption.
        return Err(PirError::ProtocolSkew {
            expected: format!(
                "at least {} tree-top entries (K_INDEX={}, K_CHUNK={})",
                index_k + chunk_k,
                index_k,
                chunk_k
            ),
            actual: format!("{} tree-top entries", tree_tops.len()),
        });
    }

    log::info!(
        "[PIR-AUDIT] Merkle verify: {} items (K_INDEX={}, K_CHUNK={}, arity={})",
        items.len(),
        index_k,
        chunk_k,
        BUCKET_MERKLE_ARITY
    );

    // ── Step 1: INDEX verification ─────────────────────────────────────
    let index_sub_items: Vec<SubItem> = items
        .iter()
        .map(|it| SubItem {
            pbc_group: it.index_pbc_group,
            bin_index: it.index_bin_index,
            bin_content: it.index_bin_content.clone(),
        })
        .collect();

    log::info!(
        "[PIR-AUDIT] Merkle INDEX: verifying {} bins across {} groups",
        index_sub_items.len(),
        index_k
    );

    let index_verified = verify_sibling_levels(
        querier,
        &index_sub_items,
        index_bins,
        index_k,
        /* table_type = */ 0,
        &tree_tops[..index_k],
        db_id,
    )
    .await?;

    // ── Step 2: CHUNK verification ─────────────────────────────────────
    let mut chunk_sub_items: Vec<SubItem> = Vec::new();
    // Map chunk_sub_items index → (outer item index, which chunk within).
    let mut chunk_item_map: Vec<(usize, usize)> = Vec::new();
    for (i, it) in items.iter().enumerate() {
        for c in 0..it.chunk_pbc_groups.len() {
            chunk_sub_items.push(SubItem {
                pbc_group: it.chunk_pbc_groups[c],
                bin_index: it.chunk_bin_indices[c],
                bin_content: it.chunk_bin_contents[c].clone(),
            });
            chunk_item_map.push((i, c));
        }
    }

    log::info!(
        "[PIR-AUDIT] Merkle CHUNK: verifying {} bins across {} groups",
        chunk_sub_items.len(),
        chunk_k
    );

    // Always run the CHUNK sibling walk — even with zero chunk items
    // (an all-not-found batch). `verify_sibling_levels` then issues one
    // all-dummy K_CHUNK-padded pass per sibling level, so found and
    // not-found batches are wire-indistinguishable (found-vs-not-found
    // round-presence). The old `if chunk_sub_items.is_empty()` skip was
    // safe only while M=16 padding guaranteed >=1 item per query.
    let chunk_verified = verify_sibling_levels(
        querier,
        &chunk_sub_items,
        chunk_bins,
        chunk_k,
        /* table_type = */ 1,
        &tree_tops[index_k..index_k + chunk_k],
        db_id,
    )
    .await?;

    // ── Step 3: Combine results ────────────────────────────────────────
    let mut result = vec![true; items.len()];
    for (i, ok) in index_verified.iter().enumerate() {
        if !ok {
            result[i] = false;
        }
    }
    for (j, ok) in chunk_verified.iter().enumerate() {
        if !ok {
            let (i, _) = chunk_item_map[j];
            result[i] = false;
        }
    }

    let passed = result.iter().filter(|&&v| v).count();
    let failed = result.len() - passed;
    if failed == 0 {
        log::info!(
            "[PIR-AUDIT] Merkle verify: {}/{} PASSED",
            passed,
            result.len()
        );
    } else {
        log::warn!(
            "[PIR-AUDIT] Merkle verify: {}/{} passed, {} FAILED",
            passed,
            result.len(),
            failed
        );
    }

    Ok(result)
}

/// Two-querier parallel variant of [`verify_bucket_merkle_batch_generic`].
///
/// Identical semantics, but runs INDEX and CHUNK sub-tree verification
/// **concurrently** by polling both `verify_sibling_levels` futures via
/// `tokio::try_join!` (or `futures::future::try_join` on wasm32). The
/// two trees share no state — different sibling group maps, different
/// `tree_tops` slices, different per-table_type wire bytes — so they
/// can run on independent connections without any synchronization.
///
/// This unlocks ~3 s wall-time savings against a far-away client where
/// each socket is bandwidth-delay-product-capped. With single-socket
/// pipelining, INDEX and CHUNK Merkle responses serialize on one TCP
/// congestion window; with two sockets they each get their own.
///
/// `index_querier` is expected to serve `table_type = 0` only;
/// `chunk_querier` is expected to serve `table_type = 1` only. The
/// callers are responsible for constructing queriers that hold the
/// appropriate sibling group state — see HarmonyClient's
/// `verify_merkle_items` for the production wiring.
#[allow(clippy::too_many_arguments)]
pub async fn verify_bucket_merkle_batch_parallel(
    index_querier: &mut dyn BucketMerkleSiblingQuerier,
    chunk_querier: &mut dyn BucketMerkleSiblingQuerier,
    items: &[BucketMerkleItem],
    index_bins: u32,
    chunk_bins: u32,
    index_k: usize,
    chunk_k: usize,
    db_id: u8,
    tree_tops: &[TreeTop],
) -> PirResult<Vec<bool>> {
    if tree_tops.len() < index_k + chunk_k {
        return Err(PirError::ProtocolSkew {
            expected: format!(
                "at least {} tree-top entries (K_INDEX={}, K_CHUNK={})",
                index_k + chunk_k,
                index_k,
                chunk_k
            ),
            actual: format!("{} tree-top entries", tree_tops.len()),
        });
    }

    log::info!(
        "[PIR-AUDIT] Merkle verify (parallel): {} items (K_INDEX={}, K_CHUNK={}, arity={})",
        items.len(),
        index_k,
        chunk_k,
        BUCKET_MERKLE_ARITY
    );

    // ── Build INDEX + CHUNK sub-item lists up front ────────────────────
    let index_sub_items: Vec<SubItem> = items
        .iter()
        .map(|it| SubItem {
            pbc_group: it.index_pbc_group,
            bin_index: it.index_bin_index,
            bin_content: it.index_bin_content.clone(),
        })
        .collect();

    let mut chunk_sub_items: Vec<SubItem> = Vec::new();
    let mut chunk_item_map: Vec<(usize, usize)> = Vec::new();
    for (i, it) in items.iter().enumerate() {
        for c in 0..it.chunk_pbc_groups.len() {
            chunk_sub_items.push(SubItem {
                pbc_group: it.chunk_pbc_groups[c],
                bin_index: it.chunk_bin_indices[c],
                bin_content: it.chunk_bin_contents[c].clone(),
            });
            chunk_item_map.push((i, c));
        }
    }

    log::info!(
        "[PIR-AUDIT] Merkle parallel: INDEX={} bins/{} groups, CHUNK={} bins/{} groups",
        index_sub_items.len(),
        index_k,
        chunk_sub_items.len(),
        chunk_k,
    );

    // ── Run both sub-trees in parallel ─────────────────────────────────
    // `tree_tops[..index_k]` and `tree_tops[index_k..index_k+chunk_k]`
    // are disjoint subslices — two shared borrows are fine. The two
    // queriers have disjoint &mut state (different connections,
    // different sibling group maps), so polling both futures
    // concurrently is sound.
    let index_tree_tops = &tree_tops[..index_k];
    let chunk_tree_tops = &tree_tops[index_k..index_k + chunk_k];

    let index_fut = verify_sibling_levels(
        index_querier,
        &index_sub_items,
        index_bins,
        index_k,
        0, // table_type = INDEX
        index_tree_tops,
        db_id,
    );
    // Always run the CHUNK sibling walk — see the note in
    // `verify_bucket_merkle_batch_generic`. Zero chunk items still
    // yields one all-dummy pass per level (found-vs-not-found
    // round-presence).
    let chunk_fut = verify_sibling_levels(
        chunk_querier,
        &chunk_sub_items,
        chunk_bins,
        chunk_k,
        1, // table_type = CHUNK
        chunk_tree_tops,
        db_id,
    );

    #[cfg(not(target_arch = "wasm32"))]
    let (index_verified, chunk_verified) = tokio::try_join!(index_fut, chunk_fut)?;
    #[cfg(target_arch = "wasm32")]
    let (index_verified, chunk_verified) = futures::future::try_join(index_fut, chunk_fut).await?;

    // ── Combine results ────────────────────────────────────────────────
    let mut result = vec![true; items.len()];
    for (i, ok) in index_verified.iter().enumerate() {
        if !ok {
            result[i] = false;
        }
    }
    for (j, ok) in chunk_verified.iter().enumerate() {
        if !ok {
            let (i, _) = chunk_item_map[j];
            result[i] = false;
        }
    }

    let passed = result.iter().filter(|&&v| v).count();
    let failed = result.len() - passed;
    if failed == 0 {
        log::info!(
            "[PIR-AUDIT] Merkle verify (parallel): {}/{} PASSED",
            passed,
            result.len()
        );
    } else {
        log::warn!(
            "[PIR-AUDIT] Merkle verify (parallel): {}/{} passed, {} FAILED",
            passed,
            result.len(),
            failed
        );
    }

    Ok(result)
}

// ─── Per-table-type sibling walk ────────────────────────────────────────────

/// A flattened (pbc_group, bin_index, bin_content) triple used internally.
#[derive(Clone)]
struct SubItem {
    pbc_group: usize,
    bin_index: u32,
    bin_content: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
async fn verify_sibling_levels(
    querier: &mut dyn BucketMerkleSiblingQuerier,
    items: &[SubItem],
    bins: u32,
    table_k: usize,
    table_type: u8,
    tree_tops: &[TreeTop],
    db_id: u8,
) -> PirResult<Vec<bool>> {
    let arity = BUCKET_MERKLE_ARITY;
    let n_items = items.len();

    // Per-item running state.
    let mut current_hash: Vec<Hash256> = Vec::with_capacity(n_items);
    let mut node_idx: Vec<u32> = Vec::with_capacity(n_items);
    // Keep evidence quality separate from the running hash. Substituting a
    // sentinel hash alone is unsafe as an API contract: a later refactor (or
    // an unusual tree whose root happens to match the sentinel-derived walk)
    // could mistake a completed walk for a well-formed proof. We still finish
    // every padded round before reporting failure so malformed evidence cannot
    // change the privacy-visible request shape.
    let mut malformed_evidence = vec![false; n_items];
    for it in items {
        current_hash.push(compute_bin_leaf_hash(it.bin_index, &it.bin_content));
        node_idx.push(it.bin_index);
    }

    // Group items by PBC group. Multiple items share a group only for the
    // INDEX-not-found case (both cuckoo positions); K-padding is still
    // preserved because each pass sends its own fully-padded batch.
    let mut items_by_group: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, it) in items.iter().enumerate() {
        items_by_group.entry(it.pbc_group).or_default().push(i);
    }
    let max_items_per_group = items_by_group.values().map(|v| v.len()).max().unwrap_or(1);

    // Compute per-level group count (bins_per_table at each Merkle level).
    // This MUST match the server's table layout exactly.
    let max_sib_levels = tree_tops
        .iter()
        .map(|t| t.cache_from_level)
        .max()
        .unwrap_or(0);
    let mut level_groups_count: Vec<u32> = Vec::with_capacity(max_sib_levels);
    {
        let mut nodes: u64 = bins as u64;
        for _ in 0..max_sib_levels {
            let groups = nodes.div_ceil(arity as u64);
            level_groups_count.push(groups as u32);
            nodes = groups;
        }
    }

    // Precompute every level target from the leaf position. Earlier sibling
    // hashes affect only the local hash walk, never a later query index.
    let mut level_plans = Vec::with_capacity(level_groups_count.len());
    let mut level_pass_groups = Vec::with_capacity(level_groups_count.len());
    let mut planned_node_idx = node_idx.clone();
    for (level, &groups_at_level) in level_groups_count.iter().enumerate() {
        let mut all_passes: Vec<Vec<Option<u32>>> = Vec::with_capacity(max_items_per_group);
        let mut pass_groups: Vec<HashMap<usize, usize>> = Vec::with_capacity(max_items_per_group);
        for pass in 0..max_items_per_group {
            let mut pass_group_to_item: HashMap<usize, usize> = HashMap::new();
            for (&g, arr) in &items_by_group {
                if pass < arr.len() {
                    pass_group_to_item.insert(g, arr[pass]);
                }
            }
            let pass_targets: Vec<Option<u32>> = (0..table_k)
                .map(|g| {
                    pass_group_to_item
                        .get(&g)
                        .map(|&item_idx| planned_node_idx[item_idx] / arity as u32)
                })
                .collect();
            all_passes.push(pass_targets);
            pass_groups.push(pass_group_to_item);
        }
        level_plans.push(SiblingLevelPlan {
            level,
            level_bins_per_table: groups_at_level,
            passes: all_passes,
        });
        level_pass_groups.push(pass_groups);
        for idx in &mut planned_node_idx {
            *idx /= arity as u32;
        }
    }

    // Transport implementations can now send every level in one wave. Decode
    // and walk locally only after all responses have been drained.
    let all_level_rows = querier
        .query_levels(table_type, &level_plans, db_id)
        .await?;
    if all_level_rows.len() != level_plans.len() {
        return Err(PirError::Protocol(format!(
            "Merkle querier returned {} level results, expected {}",
            all_level_rows.len(),
            level_plans.len()
        )));
    }
    for (level_idx, batch_rows) in all_level_rows.into_iter().enumerate() {
        let level = level_plans[level_idx].level;
        let pass_groups = &level_pass_groups[level_idx];
        if batch_rows.len() != pass_groups.len() {
            return Err(PirError::Protocol(format!(
                "Merkle L{}: querier returned {} pass results, expected {}",
                level,
                batch_rows.len(),
                pass_groups.len()
            )));
        }

        // ── Update running hashes for ALL passes at this level ────────
        for (pass, rows) in batch_rows.into_iter().enumerate() {
            let pass_group_to_item = &pass_groups[pass];
            for (&g, &item_idx) in pass_group_to_item {
                let row_opt = rows.get(g).and_then(|r| r.as_ref());
                let Some(row) = row_opt else {
                    log::warn!(
                        "[PIR-AUDIT] Merkle L{} pass {}: missing sibling row for group {} (item {})",
                        level, pass, g, item_idx
                    );
                    malformed_evidence[item_idx] = true;
                    current_hash[item_idx] = ZERO_HASH;
                    node_idx[item_idx] /= arity as u32;
                    continue;
                };
                if row.len() != BUCKET_MERKLE_SIB_ROW_SIZE {
                    log::warn!(
                        "[PIR-AUDIT] Merkle L{} group {}: sibling row has wrong size ({} bytes, expected {})",
                        level,
                        g,
                        row.len(),
                        BUCKET_MERKLE_SIB_ROW_SIZE
                    );
                    malformed_evidence[item_idx] = true;
                    current_hash[item_idx] = ZERO_HASH;
                    node_idx[item_idx] /= arity as u32;
                    continue;
                }

                let child_pos = (node_idx[item_idx] as usize) % arity;
                let mut children: Vec<Hash256> = Vec::with_capacity(arity);
                for c in 0..arity {
                    if c == child_pos {
                        children.push(current_hash[item_idx]);
                    } else {
                        let off = c * 32;
                        let mut h: Hash256 = ZERO_HASH;
                        h.copy_from_slice(&row[off..off + 32]);
                        children.push(h);
                    }
                }
                current_hash[item_idx] = compute_parent_n(&children);
                node_idx[item_idx] /= arity as u32;
            }
        }
    }

    // ── Walk tree-top cache to root for each item ──────────────────────
    let mut verified = Vec::with_capacity(n_items);
    for i in 0..n_items {
        let g = items[i].pbc_group;
        let Some(top) = tree_tops.get(g) else {
            log::warn!(
                "[PIR-AUDIT] Merkle: no tree-top for group {} (item {})",
                g,
                i
            );
            verified.push(false);
            continue;
        };

        let mut hash = current_hash[i];
        let mut idx = node_idx[i];

        if top.levels.is_empty() {
            log::warn!("[PIR-AUDIT] Merkle: tree-top for group {} is empty", g);
            verified.push(false);
            continue;
        }

        // Walk cached levels except the last (which IS the root).
        let cached_len = top.levels.len();
        for cl in 0..cached_len.saturating_sub(1) {
            let level_nodes = &top.levels[cl];
            let parent_start = (idx / arity as u32) * arity as u32;
            let child_pos = (idx as usize) % arity;
            let mut children: Vec<Hash256> = Vec::with_capacity(arity);
            for c in 0..arity {
                let node_i = (parent_start as usize) + c;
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

        // `top` comes from the server's own tree-tops blob (`fetch_tree_tops`,
        // server 0) and is trusted verbatim — it is never compared to the
        // attested `manifest_roots` (`crate::attest`). This equality is thus
        // a self-consistency check against the root the server declared, not
        // soundness against a malicious server; that currently rests on the
        // attestation/pinning path. Anchoring this root to the attested
        // manifest roots is tracked follow-up (docs/history/CODE_REVIEW_2026-06.md,
        // C1 — opt-in strict mode).
        let expected_root = top.root().unwrap_or(ZERO_HASH);
        let ok = !malformed_evidence[i] && hash == expected_root;
        if malformed_evidence[i] {
            log::warn!(
                "[PIR-AUDIT] Merkle: group {} item {} FAILED due to malformed sibling evidence",
                g,
                i
            );
        }
        if !ok {
            log::warn!(
                "[PIR-AUDIT] Merkle: group {} item {} root MISMATCH (got {:02x}{:02x}{:02x}{:02x}..., expected {:02x}{:02x}{:02x}{:02x}...)",
                g,
                i,
                hash[0],
                hash[1],
                hash[2],
                hash[3],
                expected_root[0],
                expected_root[1],
                expected_root[2],
                expected_root[3],
            );
        }
        verified.push(ok);
    }

    Ok(verified)
}

// ─── Utilities ──────────────────────────────────────────────────────────────

pub(crate) fn xor_into(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len(), "xor_into: length mismatch");
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// Same splitmix64-based PRNG as `dpf.rs::SimpleRng`.
/// Duplicated here to keep this module self-contained (it's tiny).
pub(crate) struct SimpleRng {
    state: u64,
}

impl SimpleRng {
    pub(crate) fn new() -> Self {
        let seed = crate::platform_time::seed_nanos();
        Self {
            state: pir_core::hash::splitmix64(seed.wrapping_add(0xbadc0ffee0ddf00d)),
        }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e3779b97f4a7c15);
        pir_core::hash::splitmix64(self.state)
    }
}

#[cfg(test)]
mod tests;
