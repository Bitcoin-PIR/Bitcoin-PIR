//! Sync planning and delta merging.
//!
//! This module provides:
//! - `compute_sync_plan()`: Find optimal path from current height to tip
//! - `merge_delta()`: Apply delta data to a snapshot result
//!
//! The sync algorithm uses BFS to find the shortest delta chain, with a
//! maximum chain length of 5 steps. Longer chains fall back to a full snapshot.

use crate::error::{PirError, PirResult};
use crate::types::{DatabaseCatalog, DatabaseInfo, DatabaseKind, DbSchema, QueryResult, UtxoEntry};
use std::collections::{HashMap, HashSet, VecDeque};

/// Maximum number of delta steps in a chain before falling back to full snapshot.
pub const MAX_DELTA_CHAIN_LENGTH: usize = 5;

/// A single step in a sync plan.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SyncStep {
    /// Database ID to query.
    pub db_id: u8,
    /// Database kind (full or delta).
    pub kind: DatabaseKind,
    /// Database name.
    pub name: String,
    /// Base height (0 for full snapshots).
    pub base_height: u32,
    /// Tip height after this step.
    pub tip_height: u32,
}

impl SyncStep {
    /// Create a step from a DatabaseInfo.
    pub fn from_db_info(db: &DatabaseInfo) -> Self {
        Self {
            db_id: db.db_id,
            kind: db.kind,
            name: db.name.clone(),
            base_height: db.base_height(),
            tip_height: db.height,
        }
    }

    /// Returns true if this is a full snapshot step.
    pub fn is_full(&self) -> bool {
        self.kind.is_full()
    }

    /// Returns true if this is a delta step.
    pub fn is_delta(&self) -> bool {
        self.kind.is_delta()
    }
}

/// A complete sync plan.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SyncPlan {
    /// Steps to execute (in order).
    pub steps: Vec<SyncStep>,
    /// Whether this is a fresh sync (starts from full snapshot).
    pub is_fresh_sync: bool,
    /// Target height after executing all steps.
    pub target_height: u32,
}

impl SyncPlan {
    /// Create an empty plan (already at tip).
    pub fn empty(current_height: u32) -> Self {
        Self {
            steps: Vec::new(),
            is_fresh_sync: false,
            target_height: current_height,
        }
    }

    /// Returns true if no steps are needed.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Number of steps in the plan.
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// Get a step by index.
    pub fn get(&self, index: usize) -> Option<&SyncStep> {
        self.steps.get(index)
    }

    /// Iterate over steps.
    pub fn iter(&self) -> impl Iterator<Item = &SyncStep> {
        self.steps.iter()
    }
}

/// Check that `PirClient::sync` was asked for a full sync.
///
/// `sync` keeps no results between calls, so it has nothing to apply a delta
/// chain to. A non-zero `last_height` is rejected before any network I/O;
/// resuming from a previous sync goes through `sync_with_plan` with that
/// sync's results.
pub fn require_fresh_sync(last_height: Option<u32>) -> PirResult<()> {
    match last_height {
        Some(height) if height > 0 => Err(PirError::InvalidState(format!(
            "sync() keeps no previous results, so it cannot resume from height {height}: \
             pass last_height = None for a full sync, or call sync_with_plan with the \
             previous sync's results"
        ))),
        _ => Ok(()),
    }
}

/// Check that `plan` can run on top of `base`.
///
/// A fresh plan starts from a full snapshot and ignores `base`. Any other
/// plan (a delta chain, or the empty plan at the tip) only describes what
/// changed since the previous sync, so it needs that sync's results, one per
/// script hash in the same order. Merging onto a missing base would report
/// every unchanged address as absent and lose every spend.
pub fn require_sync_base(
    plan: &SyncPlan,
    num_script_hashes: usize,
    base: Option<&[Option<QueryResult>]>,
) -> PirResult<()> {
    match base {
        Some(base) if base.len() != num_script_hashes => Err(PirError::InvalidState(format!(
            "sync base has {} results for {num_script_hashes} script hashes",
            base.len()
        ))),
        None if !plan.is_fresh_sync => Err(PirError::InvalidState(
            "this sync plan only applies changes since the previous sync: pass that \
             sync's results to sync_with_plan, or plan a full sync with last_height = None"
                .into(),
        )),
        _ => Ok(()),
    }
}

/// Compute an optimal sync plan from `last_height` to the catalog tip.
///
/// # Algorithm
///
/// 1. **Fresh sync** (`last_height` is `None` or 0):
///    - Pick the highest full snapshot
///    - Chain deltas from that snapshot to the catalog tip
///
/// 2. **Incremental sync**:
///    - If `last_height` == catalog tip, return empty plan
///    - Try BFS to find delta chain from `last_height` to tip
///    - If chain is too long (> [`MAX_DELTA_CHAIN_LENGTH`]) or doesn't
///      exist, fall back to full snapshot + deltas
///
/// The plan uses the DB V2 (HASH160) databases only: this is the planner for
/// `ScriptHash` callers. DB V3 keys plan with
/// [`compute_sync_plan_for_schema`].
///
/// # Arguments
///
/// * `catalog` - Database catalog from server
/// * `last_height` - Last synced height, or `None` for fresh sync
pub fn compute_sync_plan(
    catalog: &DatabaseCatalog,
    last_height: Option<u32>,
) -> PirResult<SyncPlan> {
    compute_sync_plan_for_schema(catalog, DbSchema::V2, last_height)
}

/// [`compute_sync_plan`] over the databases of one script-key schema.
///
/// A sync chain never crosses schemas: a script key is valid for one of
/// them, and a snapshot result cannot be merged with a delta of the other.
pub fn compute_sync_plan_for_schema(
    catalog: &DatabaseCatalog,
    schema: DbSchema,
    last_height: Option<u32>,
) -> PirResult<SyncPlan> {
    if catalog.databases.is_empty() {
        return Err(PirError::InvalidCatalog("empty catalog".into()));
    }
    let catalog = &catalog.with_schema(schema);
    let latest_tip = catalog
        .latest_tip()
        .ok_or_else(|| PirError::NoSyncPath(format!("catalog has no DB {schema:?} database")))?;
    let last = last_height.unwrap_or(0);
    if last > 0 && last >= latest_tip {
        return Ok(SyncPlan::empty(last));
    }

    let mut by_base: HashMap<u32, Vec<&DatabaseInfo>> = HashMap::new();
    for db in catalog.deltas() {
        by_base.entry(db.base_height()).or_default().push(db);
    }

    if last > 0 {
        if let Some(chain) = find_delta_chain(&by_base, last, latest_tip) {
            return Ok(SyncPlan {
                steps: chain.into_iter().map(SyncStep::from_db_info).collect(),
                is_fresh_sync: false,
                target_height: latest_tip,
            });
        }
    }

    // Fresh sync, or no usable chain: the best full snapshot plus a delta
    // chain from it to the tip when one exists.
    let best_full = catalog
        .best_full_snapshot()
        .ok_or_else(|| PirError::NoSyncPath("no full snapshot available".into()))?;
    let mut steps = vec![SyncStep::from_db_info(best_full)];
    if let Some(chain) = find_delta_chain(&by_base, best_full.height, latest_tip) {
        steps.extend(chain.into_iter().map(SyncStep::from_db_info));
    }
    let target_height = steps[steps.len() - 1].tip_height;
    Ok(SyncPlan {
        steps,
        is_fresh_sync: true,
        target_height,
    })
}

/// The shortest delta chain (BFS) from `start` to `end`, at most
/// [`MAX_DELTA_CHAIN_LENGTH`] steps long, if any.
fn find_delta_chain<'a>(
    by_base: &HashMap<u32, Vec<&'a DatabaseInfo>>,
    start: u32,
    end: u32,
) -> Option<Vec<&'a DatabaseInfo>> {
    if start >= end {
        return Some(Vec::new());
    }
    let mut queue = VecDeque::from([(start, Vec::new())]);
    let mut visited = HashSet::from([start]);
    while let Some((height, path)) = queue.pop_front() {
        if path.len() >= MAX_DELTA_CHAIN_LENGTH {
            continue;
        }
        for &delta in by_base.get(&height).into_iter().flatten() {
            if !visited.insert(delta.height) {
                continue;
            }
            let mut next = path.clone();
            next.push(delta);
            if delta.height >= end {
                return Some(next);
            }
            queue.push_back((delta.height, next));
        }
    }
    None
}

// ─── Delta Merging ──────────────────────────────────────────────────────────

/// Decoded delta data from a delta query result.
#[derive(Clone, Debug, Default)]
pub struct DeltaData {
    /// Outpoints that were spent (txid || vout_le, 36 bytes each).
    pub spent: Vec<[u8; 36]>,
    /// New UTXOs added.
    pub new_utxos: Vec<UtxoEntry>,
}

/// Decode delta data from raw chunk bytes.
///
/// Delta format (matches `tools/db-builder/src/delta_gen_1_build_chunks.rs` and
/// `web/src/codec.ts::decodeDeltaData`):
/// ```text
/// [varint num_spent]
///   per spent: [32B txid][varint vout]
/// [varint num_new]
///   per new:   [32B txid][varint vout][varint amount]
/// ```
///
/// Spent outpoints are materialized as `[32B txid][4B vout_le]` (36 bytes)
/// in memory so they match `UtxoEntry::outpoint()` for the spent-set lookup
/// in `apply_delta_data`; the wire format itself is varint-encoded.
pub fn decode_delta_data(raw: &[u8]) -> PirResult<DeltaData> {
    let mut pos = 0;

    // Read num_spent as varint
    let (num_spent, consumed) = read_varint(&raw[pos..])?;
    pos += consumed;

    // Read spent outpoints: [32B txid][varint vout]. The counts come from
    // the server, so the allocation is bounded by what the bytes can hold
    // (at least 33 bytes per spent entry, 34 per new UTXO).
    let mut spent = Vec::with_capacity((num_spent as usize).min(raw.len() / 33));
    for _ in 0..num_spent {
        if pos + 32 > raw.len() {
            return Err(PirError::Decode("truncated spent txid".into()));
        }
        let mut outpoint = [0u8; 36];
        outpoint[..32].copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;

        let (vout, consumed) = read_varint(&raw[pos..])?;
        pos += consumed;
        if vout > u32::MAX as u64 {
            return Err(PirError::Decode("spent vout exceeds u32".into()));
        }
        outpoint[32..36].copy_from_slice(&(vout as u32).to_le_bytes());
        spent.push(outpoint);
    }

    // Read num_new as varint
    let (num_new, consumed) = read_varint(&raw[pos..])?;
    pos += consumed;

    // Read new UTXOs: [32B txid][varint vout][varint amount]
    let mut new_utxos = Vec::with_capacity((num_new as usize).min(raw.len() / 34));
    for _ in 0..num_new {
        if pos + 32 > raw.len() {
            return Err(PirError::Decode("truncated new UTXO txid".into()));
        }
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;

        let (vout, consumed) = read_varint(&raw[pos..])?;
        pos += consumed;
        if vout > u32::MAX as u64 {
            return Err(PirError::Decode("new UTXO vout exceeds u32".into()));
        }

        let (amount_sats, consumed) = read_varint(&raw[pos..])?;
        pos += consumed;

        new_utxos.push(UtxoEntry {
            txid,
            vout: vout as u32,
            amount_sats,
        });
    }

    Ok(DeltaData { spent, new_utxos })
}

/// Read a varint from the buffer, returning (value, bytes_consumed).
fn read_varint(buf: &[u8]) -> PirResult<(u64, usize)> {
    pir_core::codec::try_read_varint(buf).map_err(|e| PirError::Decode(format!("varint: {e:?}")))
}

/// Merge delta data into a snapshot result.
///
/// This applies the delta's spent/new UTXOs to produce an updated result:
/// 1. Remove any UTXOs whose outpoints are in `delta.spent`
/// 2. Append `delta.new_utxos` to the remaining entries
///
/// # Arguments
///
/// * `snapshot` - The snapshot result to update
/// * `delta_raw` - Raw delta chunk data from the delta query
///
/// # Returns
///
/// A new QueryResult with the delta applied.
pub fn merge_delta(snapshot: &QueryResult, delta_raw: &[u8]) -> PirResult<QueryResult> {
    // A whale snapshot has no entries to apply the delta to; applying it
    // anyway would report only the delta's new UTXOs as the balance.
    if snapshot.is_whale || delta_raw.is_empty() {
        return Ok(snapshot.clone());
    }

    let delta = decode_delta_data(delta_raw)?;
    let merged = apply_delta_data(&snapshot.entries, &delta);

    Ok(QueryResult {
        entries: merged,
        is_whale: snapshot.is_whale,
        // Inherit the snapshot's verification status. Callers that have
        // separately verified the delta should AND in its `merkle_verified`
        // on the returned value; `merge_delta_batch` does this automatically.
        merkle_verified: snapshot.merkle_verified,
        raw_chunk_data: None,
        // Inspector fields stay empty after a merge — the Merkle-trace view
        // is per-query, not per-merged-history, and re-verifying a merged
        // result would require re-querying anyway.
        index_bins: Vec::new(),
        chunk_bins: Vec::new(),
        matched_index_idx: None,
    })
}

/// Apply delta data to an entry list (pure function).
fn apply_delta_data(entries: &[UtxoEntry], delta: &DeltaData) -> Vec<UtxoEntry> {
    // Build a set of spent outpoints for O(1) lookup
    let spent_set: std::collections::HashSet<[u8; 36]> = delta.spent.iter().copied().collect();

    // Filter out spent entries
    let mut result: Vec<UtxoEntry> = entries
        .iter()
        .filter(|e| !spent_set.contains(&e.outpoint()))
        .cloned()
        .collect();

    // Append new UTXOs
    result.extend(delta.new_utxos.iter().cloned());

    result
}

/// Merge delta batch results into snapshot batch results.
///
/// This is a batch variant of `merge_delta` that processes multiple script hashes.
///
/// # Arguments
///
/// * `snapshots` - Snapshot results (one per script hash)
/// * `delta_results` - Delta query results (one per script hash)
///
/// # Returns
///
/// Merged results for each script hash.
pub fn merge_delta_batch(
    snapshots: &[Option<QueryResult>],
    delta_results: &[Option<QueryResult>],
) -> PirResult<Vec<Option<QueryResult>>> {
    if snapshots.len() != delta_results.len() {
        return Err(PirError::MergeError(format!(
            "batch size mismatch: {} snapshots vs {} deltas",
            snapshots.len(),
            delta_results.len()
        )));
    }

    let mut merged = Vec::with_capacity(snapshots.len());

    for (snapshot, delta) in snapshots.iter().zip(delta_results.iter()) {
        let result = match (snapshot, delta) {
            // The delta record was too large to store, so the changes are
            // unknown: the merged result is a whale, not the old snapshot.
            (Some(snap), Some(del)) if del.is_whale && !snap.is_whale => {
                Some(delta_whale(snap.merkle_verified && del.merkle_verified))
            }
            (None, Some(del)) if del.is_whale => Some(delta_whale(del.merkle_verified)),
            (Some(snap), Some(del)) => {
                // A merged result is Merkle-verified iff BOTH inputs were.
                // One untrusted source taints the merge.
                let merkle_verified = snap.merkle_verified && del.merkle_verified;
                if let Some(raw) = &del.raw_chunk_data {
                    let mut m = merge_delta(snap, raw)?;
                    m.merkle_verified = merkle_verified;
                    Some(m)
                } else {
                    // No delta data means no changes for this script hash
                    let mut m = snap.clone();
                    m.merkle_verified = merkle_verified;
                    Some(m)
                }
            }
            (Some(snap), None) => {
                // No delta entry means no changes
                Some(snap.clone())
            }
            (None, Some(del)) => {
                // New entry from delta (script hash didn't exist in snapshot).
                // Verification state inherits from the delta query alone —
                // there is no snapshot side to AND against.
                if let Some(raw) = &del.raw_chunk_data {
                    let delta_data = decode_delta_data(raw)?;
                    Some(QueryResult {
                        entries: delta_data.new_utxos,
                        is_whale: false,
                        merkle_verified: del.merkle_verified,
                        raw_chunk_data: None,
                        index_bins: Vec::new(),
                        chunk_bins: Vec::new(),
                        matched_index_idx: None,
                    })
                } else {
                    None
                }
            }
            (None, None) => None,
        };
        merged.push(result);
    }

    Ok(merged)
}

fn delta_whale(merkle_verified: bool) -> QueryResult {
    QueryResult {
        is_whale: true,
        merkle_verified,
        ..QueryResult::empty()
    }
}

#[cfg(test)]
mod whale_merge_tests;

#[cfg(test)]
mod tests;
