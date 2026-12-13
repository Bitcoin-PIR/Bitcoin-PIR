use super::*;
use crate::DbSchema;

#[test]
fn decode_delta_data_rejects_a_hostile_count_without_allocating_it() {
    // num_spent = u64::MAX (10-byte varint), then nothing.
    let mut raw = vec![0xff; 9];
    raw.push(0x01);
    assert!(decode_delta_data(&raw).is_err());
}

fn make_entry(txid_byte: u8, vout: u32, amount: u64) -> UtxoEntry {
    let mut txid = [0u8; 32];
    txid[0] = txid_byte;
    UtxoEntry {
        txid,
        vout,
        amount_sats: amount,
    }
}

#[test]
fn test_apply_delta_empty() {
    let entries = vec![make_entry(1, 0, 1000), make_entry(2, 1, 2000)];
    let delta = DeltaData::default();
    let result = apply_delta_data(&entries, &delta);
    assert_eq!(result.len(), 2);
}

#[test]
fn test_apply_delta_spend() {
    let entries = vec![make_entry(1, 0, 1000), make_entry(2, 1, 2000)];
    let delta = DeltaData {
        spent: vec![entries[0].outpoint()],
        new_utxos: Vec::new(),
    };
    let result = apply_delta_data(&entries, &delta);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].txid[0], 2);
}

#[test]
fn test_apply_delta_add() {
    let entries = vec![make_entry(1, 0, 1000)];
    let delta = DeltaData {
        spent: Vec::new(),
        new_utxos: vec![make_entry(3, 0, 3000)],
    };
    let result = apply_delta_data(&entries, &delta);
    assert_eq!(result.len(), 2);
}

#[test]
fn test_apply_delta_both() {
    let entries = vec![make_entry(1, 0, 1000), make_entry(2, 1, 2000)];
    let delta = DeltaData {
        spent: vec![entries[0].outpoint()],
        new_utxos: vec![make_entry(3, 0, 3000)],
    };
    let result = apply_delta_data(&entries, &delta);
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].txid[0], 2);
    assert_eq!(result[1].txid[0], 3);
}

#[test]
fn test_read_varint() {
    // Single byte
    assert_eq!(read_varint(&[0x00]).unwrap(), (0, 1));
    assert_eq!(read_varint(&[0x01]).unwrap(), (1, 1));
    assert_eq!(read_varint(&[0x7F]).unwrap(), (127, 1));

    // Two bytes
    assert_eq!(read_varint(&[0x80, 0x01]).unwrap(), (128, 2));
    assert_eq!(read_varint(&[0xFF, 0x01]).unwrap(), (255, 2));

    // Three bytes
    assert_eq!(read_varint(&[0x80, 0x80, 0x01]).unwrap(), (16384, 3));
}

#[test]
fn test_compute_sync_plan_empty_catalog() {
    let catalog = DatabaseCatalog::new();
    let result = compute_sync_plan(&catalog, None);
    assert!(result.is_err());
}

fn pair_db(db_id: u8, schema: DbSchema, name: &str) -> DatabaseInfo {
    DatabaseInfo {
        db_id,
        kind: DatabaseKind::Full,
        name: name.into(),
        height: 100,
        index_bins: 1000,
        chunk_bins: 2000,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 7,
        dpf_n_index: 10,
        dpf_n_chunk: 11,
        has_bucket_merkle: true,
        index_master_seed: 1,
        chunk_master_seed: 2,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema,
    }
}

#[test]
fn a_pair_shares_the_databases_both_servers_list() {
    // The first server lists a DB V2 and a DB V3 snapshot; the second holds
    // the DB V2 one only, under another name.
    let first = DatabaseCatalog {
        databases: vec![
            pair_db(0, DbSchema::V2, "main"),
            pair_db(1, DbSchema::V3, "main-v3"),
        ],
    };
    let second = DatabaseCatalog {
        databases: vec![pair_db(0, DbSchema::V2, "pir2")],
    };
    let shared = first.shared_with(&second);
    assert_eq!(shared.databases.len(), 1);
    assert_eq!(
        (shared.databases[0].db_id, shared.databases[0].name.as_str()),
        (0, "main")
    );
    assert_eq!(second.shared_with(&first).databases.len(), 1);

    // 32-byte keys have no database on the pair; 20-byte keys plan db 0.
    assert!(compute_sync_plan_for_schema(&shared, DbSchema::V3, None).is_err());
    let plan = compute_sync_plan_for_schema(&shared, DbSchema::V2, None).unwrap();
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.steps[0].db_id, 0);

    // One `db_id`, two different databases: not shared.
    let mut other = pair_db(0, DbSchema::V2, "main");
    other.index_master_seed = 9;
    let differing = DatabaseCatalog {
        databases: vec![other],
    };
    assert!(first.shared_with(&differing).databases.is_empty());
    let mut other = pair_db(0, DbSchema::V2, "main");
    other.height = 101;
    let differing = DatabaseCatalog {
        databases: vec![other],
    };
    assert!(first.shared_with(&differing).databases.is_empty());

    assert!(first
        .shared_with(&DatabaseCatalog::new())
        .databases
        .is_empty());
}

#[test]
fn test_compute_sync_plan_at_tip() {
    let mut catalog = DatabaseCatalog::new();
    catalog.databases.push(DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Full,
        name: "main".into(),
        height: 100,
        index_bins: 1000,
        chunk_bins: 2000,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 10,
        dpf_n_chunk: 11,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });

    let plan = compute_sync_plan(&catalog, Some(100)).unwrap();
    assert!(plan.is_empty());
    assert_eq!(plan.target_height, 100);
}

#[test]
fn test_compute_sync_plan_fresh() {
    let mut catalog = DatabaseCatalog::new();
    catalog.databases.push(DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Full,
        name: "main".into(),
        height: 100,
        index_bins: 1000,
        chunk_bins: 2000,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 10,
        dpf_n_chunk: 11,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });

    let plan = compute_sync_plan(&catalog, None).unwrap();
    assert!(plan.is_fresh_sync);
    assert_eq!(plan.steps.len(), 1);
    assert!(plan.steps[0].is_full());
}

// ─── Multi-hop BFS tests ─────────────────────────────────────────────
//
// The original test surface only covered 1-entry catalogs (full
// snapshot only). These exercise the BFS, the in-bound + over-bound
// chain length cases, the fall-back path, and the SyncPlanner reuse
// contract.

/// Build a catalog with 1 full snapshot at `base` plus `num_deltas`
/// chained deltas of `step` blocks each.
fn build_chained_catalog(base: u32, step: u32, num_deltas: u8) -> DatabaseCatalog {
    let mut catalog = DatabaseCatalog::new();
    catalog.databases.push(DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Full,
        name: format!("full_{}", base),
        height: base,
        index_bins: 1024,
        chunk_bins: 2048,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 10,
        dpf_n_chunk: 11,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });
    let mut prev = base;
    for i in 0..num_deltas {
        let next = prev + step;
        catalog.databases.push(DatabaseInfo {
            db_id: 1 + i,
            kind: DatabaseKind::Delta { base_height: prev },
            name: format!("delta_{}_{}", prev, next),
            height: next,
            index_bins: 256,
            chunk_bins: 512,
            index_k: 75,
            chunk_k: 80,
            tag_seed: 0,
            dpf_n_index: 8,
            dpf_n_chunk: 9,
            has_bucket_merkle: false,
            index_master_seed: 0,
            chunk_master_seed: 0,
            anchor_kind: 0,
            anchor_bytes: Vec::new(),
            schema: DbSchema::V2,
        });
        prev = next;
    }
    catalog
}

#[test]
fn test_compute_sync_plan_incremental_max_chain() {
    // 1 full + 5 deltas; ask for last_height = base, so we need to
    // walk ALL 5 deltas. That's exactly MAX_DELTA_CHAIN_LENGTH and
    // must be returned as an incremental plan (NOT a fresh-sync).
    let catalog = build_chained_catalog(1_000_000, 4_000, 5);
    let plan = compute_sync_plan(&catalog, Some(1_000_000)).unwrap();
    assert!(!plan.is_fresh_sync, "5-step chain is at-bound, not over");
    assert_eq!(plan.steps.len(), 5);
    assert!(plan.steps.iter().all(|s| s.is_delta()));
    assert_eq!(plan.target_height, 1_020_000);
}

#[test]
fn test_compute_sync_plan_incremental_over_bound_falls_back() {
    // 1 full + 6 deltas; ask for last_height = base. 6 > MAX (5)
    // so the BFS pruning short-circuits and the planner falls back
    // to fresh sync.
    let catalog = build_chained_catalog(1_000_000, 4_000, 6);
    let plan = compute_sync_plan(&catalog, Some(1_000_000)).unwrap();
    assert!(plan.is_fresh_sync, "over-bound chain forces fresh sync");
    // Fresh-sync plan = full snapshot + the (necessarily-bounded)
    // deltas chained off it. The full snapshot is at height
    // 1_000_000 and the tip is at 1_024_000, so even if the BFS
    // can't span all 6 deltas in one go it should at minimum
    // include the full snapshot.
    assert!(!plan.steps.is_empty());
    assert!(plan.steps[0].is_full());
}

#[test]
fn test_compute_sync_plan_incremental_short_chain() {
    // 1 full + 3 deltas; ask for last_height = anchor + 1 step.
    // Should return a 2-step incremental plan.
    let catalog = build_chained_catalog(1_000_000, 4_000, 3);
    let plan = compute_sync_plan(&catalog, Some(1_004_000)).unwrap();
    assert!(!plan.is_fresh_sync);
    assert_eq!(plan.steps.len(), 2);
    assert_eq!(plan.target_height, 1_012_000);
}

#[test]
fn test_compute_sync_plan_no_full_snapshot() {
    // Catalog with deltas but no full snapshot. Fresh sync must
    // surface NoSyncPath.
    let mut catalog = DatabaseCatalog::new();
    catalog.databases.push(DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Delta { base_height: 100 },
        name: "delta_100_200".into(),
        height: 200,
        index_bins: 256,
        chunk_bins: 512,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 8,
        dpf_n_chunk: 9,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });
    // last_height = None → fresh sync → NoSyncPath
    assert!(compute_sync_plan(&catalog, None).is_err());
    // last_height matches a delta base → incremental works
    let p = compute_sync_plan(&catalog, Some(100)).unwrap();
    assert!(!p.is_fresh_sync);
    assert_eq!(p.steps.len(), 1);
}

#[test]
fn test_find_delta_chain_picks_shortest_path() {
    // Build a catalog with TWO ways to reach the tip from the
    // anchor: a 1-step "shortcut" delta and a 3-step "scenic
    // route". BFS must pick the shortcut.
    let mut catalog = DatabaseCatalog::new();
    catalog.databases.push(DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Full,
        name: "anchor".into(),
        height: 1_000_000,
        index_bins: 1024,
        chunk_bins: 2048,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 10,
        dpf_n_chunk: 11,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });
    // 3-step scenic route (1m → 1.005m → 1.010m → 1.020m).
    for (id, base, tip) in [
        (1, 1_000_000, 1_005_000),
        (2, 1_005_000, 1_010_000),
        (3, 1_010_000, 1_020_000),
    ] {
        catalog.databases.push(DatabaseInfo {
            db_id: id,
            kind: DatabaseKind::Delta { base_height: base },
            name: format!("scenic_{}_{}", base, tip),
            height: tip,
            index_bins: 256,
            chunk_bins: 512,
            index_k: 75,
            chunk_k: 80,
            tag_seed: 0,
            dpf_n_index: 8,
            dpf_n_chunk: 9,
            has_bucket_merkle: false,
            index_master_seed: 0,
            chunk_master_seed: 0,
            anchor_kind: 0,
            anchor_bytes: Vec::new(),
            schema: DbSchema::V2,
        });
    }
    // 1-step shortcut (1m → 1.020m).
    catalog.databases.push(DatabaseInfo {
        db_id: 4,
        kind: DatabaseKind::Delta {
            base_height: 1_000_000,
        },
        name: "shortcut_1000000_1020000".into(),
        height: 1_020_000,
        index_bins: 256,
        chunk_bins: 512,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 8,
        dpf_n_chunk: 9,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });

    let plan = compute_sync_plan(&catalog, Some(1_000_000)).unwrap();
    assert!(!plan.is_fresh_sync);
    assert_eq!(
        plan.steps.len(),
        1,
        "BFS must pick the 1-step shortcut, not the 3-step scenic route"
    );
    assert_eq!(plan.target_height, 1_020_000);
}

#[test]
fn test_find_delta_chain_no_path_returns_fresh() {
    // Catalog with deltas that don't connect from the anchor
    // (orphan deltas). Should fall back to fresh sync.
    let mut catalog = DatabaseCatalog::new();
    catalog.databases.push(DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Full,
        name: "anchor".into(),
        height: 1_000_000,
        index_bins: 1024,
        chunk_bins: 2048,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 10,
        dpf_n_chunk: 11,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });
    // Orphan delta (base height doesn't match anything in the
    // catalog reachable from last_height).
    catalog.databases.push(DatabaseInfo {
        db_id: 1,
        kind: DatabaseKind::Delta {
            base_height: 999_999,
        },
        name: "orphan".into(),
        height: 1_010_000,
        index_bins: 256,
        chunk_bins: 512,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0,
        dpf_n_index: 8,
        dpf_n_chunk: 9,
        has_bucket_merkle: false,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: DbSchema::V2,
    });

    // last_height = 500_000 → no chain to tip → fresh sync.
    let plan = compute_sync_plan(&catalog, Some(500_000)).unwrap();
    assert!(plan.is_fresh_sync, "no reachable chain → fresh sync");
    assert!(plan.steps[0].is_full());
}

// ─── merkle_verified propagation tests ───────────────────────────────

/// Encode a delta payload containing no spends and a single new UTXO.
/// Mirrors the on-wire format built by `delta_gen_1_build_chunks.rs`
/// and consumed by `decode_delta_data`.
fn encode_delta_one_new(new: &UtxoEntry) -> Vec<u8> {
    let mut out = Vec::new();
    // spent_count varint = 0
    push_varint(&mut out, 0);
    // new_count varint = 1
    push_varint(&mut out, 1);
    // Per entry: txid(32) || varint vout || varint amount
    out.extend_from_slice(&new.txid);
    push_varint(&mut out, new.vout as u64);
    push_varint(&mut out, new.amount_sats);
    out
}

#[test]
fn test_merge_delta_inherits_verified_from_snapshot() {
    let snap_entry = make_entry(1, 0, 1000);
    let mut snap = QueryResult::with_entries(vec![snap_entry]);
    snap.merkle_verified = true;

    let raw = encode_delta_one_new(&make_entry(2, 0, 2000));
    let merged = merge_delta(&snap, &raw).unwrap();
    assert!(merged.merkle_verified, "verified snapshot stays verified");
    assert_eq!(merged.entries.len(), 2);
}

#[test]
fn test_merge_delta_inherits_unverified_from_snapshot() {
    let mut snap = QueryResult::with_entries(vec![make_entry(1, 0, 1000)]);
    snap.merkle_verified = false;

    let raw = encode_delta_one_new(&make_entry(2, 0, 2000));
    let merged = merge_delta(&snap, &raw).unwrap();
    assert!(
        !merged.merkle_verified,
        "unverified snapshot taints the merge (merge_delta inherits from snapshot)"
    );
}

#[test]
fn test_merge_delta_batch_ands_verified_flags() {
    let raw = encode_delta_one_new(&make_entry(2, 0, 2000));

    // Base case: both verified -> merged verified.
    {
        let mut snap = QueryResult::with_entries(vec![make_entry(1, 0, 1000)]);
        snap.merkle_verified = true;
        let mut del = QueryResult::with_entries(vec![]);
        del.merkle_verified = true;
        del.raw_chunk_data = Some(raw.clone());

        let out = merge_delta_batch(&[Some(snap)], &[Some(del)]).unwrap();
        assert!(out[0].as_ref().unwrap().merkle_verified);
    }

    // Unverified snapshot -> merged unverified.
    {
        let mut snap = QueryResult::with_entries(vec![make_entry(1, 0, 1000)]);
        snap.merkle_verified = false;
        let mut del = QueryResult::with_entries(vec![]);
        del.merkle_verified = true;
        del.raw_chunk_data = Some(raw.clone());

        let out = merge_delta_batch(&[Some(snap)], &[Some(del)]).unwrap();
        assert!(!out[0].as_ref().unwrap().merkle_verified);
    }

    // Unverified delta -> merged unverified.
    {
        let mut snap = QueryResult::with_entries(vec![make_entry(1, 0, 1000)]);
        snap.merkle_verified = true;
        let mut del = QueryResult::with_entries(vec![]);
        del.merkle_verified = false;
        del.raw_chunk_data = Some(raw.clone());

        let out = merge_delta_batch(&[Some(snap)], &[Some(del)]).unwrap();
        assert!(
            !out[0].as_ref().unwrap().merkle_verified,
            "unverified delta taints the merge"
        );
    }
}

#[test]
fn test_merge_delta_batch_new_from_delta_only() {
    // (None, Some(del)) path: no snapshot entry, delta introduces a new
    // UTXO set. The merged verification flag should come from the delta.
    let raw = encode_delta_one_new(&make_entry(5, 0, 5000));

    let mut del = QueryResult::with_entries(vec![]);
    del.merkle_verified = false;
    del.raw_chunk_data = Some(raw);

    let out = merge_delta_batch(&[None], &[Some(del)]).unwrap();
    let merged = out[0].as_ref().unwrap();
    assert!(!merged.merkle_verified, "unverified delta propagates");
    assert_eq!(merged.entries.len(), 1);
}

#[test]
fn test_query_result_merkle_failed() {
    let qr = QueryResult::merkle_failed();
    assert!(!qr.merkle_verified);
    assert!(qr.entries.is_empty());
    assert!(!qr.is_whale);
    assert!(qr.raw_chunk_data.is_none());
}

#[test]
fn test_query_result_constructors_default_unverified() {
    assert!(!QueryResult::empty().merkle_verified);
    assert!(!QueryResult::with_entries(vec![]).merkle_verified);
    assert!(!QueryResult::default().merkle_verified);
}

// ─── Wire-format compatibility tests ─────────────────────────────────
//
// The build pipeline (`tools/db-builder/src/delta_gen_1_build_chunks.rs:88-108`
// and `delta_gen_1_onion.rs:300-317`) encodes delta chunks as:
//   [varint num_spent]
//     per spent: [32B txid][varint vout]
//   [varint num_new]
//     per new:   [32B txid][varint vout][varint amount]
// The TS decoder in `web/src/codec.ts::decodeDeltaData` matches this.
// `decode_delta_data` must agree byte-for-byte.

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Encode one spent + two new entries using the real on-wire varint
/// format. Mirrors `tools/db-builder/src/delta_gen_1_build_chunks.rs`.
fn encode_wire_format_sample() -> (Vec<u8>, UtxoEntry, UtxoEntry, [u8; 36]) {
    let spent_txid = [0xAAu8; 32];
    let spent_vout: u32 = 3;
    let mut spent_outpoint = [0u8; 36];
    spent_outpoint[..32].copy_from_slice(&spent_txid);
    spent_outpoint[32..36].copy_from_slice(&spent_vout.to_le_bytes());

    let new1 = UtxoEntry {
        txid: [0xBBu8; 32],
        vout: 0,
        amount_sats: 42,
    };
    let new2 = UtxoEntry {
        txid: [0xCCu8; 32],
        vout: 500,                // > 127 to force a 2-byte varint
        amount_sats: 100_000_000, // 1 BTC — multi-byte varint
    };

    let mut out = Vec::new();
    // num_spent
    push_varint(&mut out, 1);
    out.extend_from_slice(&spent_txid);
    push_varint(&mut out, spent_vout as u64);
    // num_new
    push_varint(&mut out, 2);
    out.extend_from_slice(&new1.txid);
    push_varint(&mut out, new1.vout as u64);
    push_varint(&mut out, new1.amount_sats);
    out.extend_from_slice(&new2.txid);
    push_varint(&mut out, new2.vout as u64);
    push_varint(&mut out, new2.amount_sats);

    (out, new1, new2, spent_outpoint)
}

#[test]
fn decode_delta_data_matches_wire_format() {
    let (raw, new1, new2, spent_outpoint) = encode_wire_format_sample();
    let decoded = decode_delta_data(&raw).expect("decode must succeed");

    assert_eq!(decoded.spent.len(), 1, "exactly one spent outpoint");
    assert_eq!(decoded.spent[0], spent_outpoint);

    assert_eq!(decoded.new_utxos.len(), 2, "exactly two new utxos");
    assert_eq!(decoded.new_utxos[0], new1);
    assert_eq!(decoded.new_utxos[1], new2);
}

#[test]
fn decode_delta_data_rejects_truncated_varint_amount() {
    // Build a valid prefix: 0 spent + 1 new whose amount varint is cut off.
    let mut out = Vec::new();
    push_varint(&mut out, 0); // num_spent = 0
    push_varint(&mut out, 1); // num_new = 1
    out.extend_from_slice(&[0xDDu8; 32]);
    push_varint(&mut out, 0); // vout = 0
    out.push(0x80); // amount varint: continuation bit set but no follow-up
    assert!(decode_delta_data(&out).is_err());
}
