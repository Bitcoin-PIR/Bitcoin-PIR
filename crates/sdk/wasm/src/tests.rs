use super::*;

fn make_info(db_id: u8, has_bucket_merkle: bool) -> DatabaseInfo {
    DatabaseInfo {
        db_id,
        kind: DatabaseKind::Full,
        name: format!("db{}", db_id),
        height: 900_000 + db_id as u32,
        index_bins: 8192,
        chunk_bins: 16_384,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 0xdead_beef,
        dpf_n_index: 13,
        dpf_n_chunk: 14,
        has_bucket_merkle,
        // Chain-anchored fields added to DatabaseInfo after this helper
        // was written; default to legacy (no seeds / no anchor).
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
    }
}

// ─── parse_bucket_refs / bucket_refs_to_json ────────────────────────

#[test]
fn parse_bucket_refs_none_gives_empty_vec() {
    // Missing `indexBins` field in a caller's JSON ⇒ empty inspector
    // state (legacy shape). `JsError::new` is NOT called on this
    // path — the early `return Ok(Vec::new())` happens before.
    let out = parse_bucket_refs(None).unwrap();
    assert!(out.is_empty());
}

#[test]
fn parse_bucket_refs_happy_path() {
    let json = serde_json::json!([
        { "pbcGroup": 3, "binIndex": 17, "binContent": "abcd" },
        { "pbcGroup": 5, "binIndex": 42, "binContent": "" },
    ]);
    let refs = parse_bucket_refs(Some(&json)).unwrap();
    assert_eq!(refs.len(), 2);
    assert_eq!(refs[0].pbc_group, 3);
    assert_eq!(refs[0].bin_index, 17);
    assert_eq!(refs[0].bin_content, vec![0xab, 0xcd]);
    assert_eq!(refs[1].pbc_group, 5);
    assert_eq!(refs[1].bin_index, 42);
    assert!(refs[1].bin_content.is_empty());
}

#[test]
fn bucket_refs_to_json_round_trip() {
    let refs = vec![
        BucketRef {
            pbc_group: 0,
            bin_index: 1,
            bin_content: vec![0x01, 0x02, 0x03],
        },
        BucketRef {
            pbc_group: 10,
            bin_index: 999,
            bin_content: vec![],
        },
    ];
    let json = bucket_refs_to_json(&refs);
    let parsed = parse_bucket_refs(Some(&json)).unwrap();
    assert_eq!(parsed.len(), refs.len());
    for (a, b) in refs.iter().zip(parsed.iter()) {
        assert_eq!(a.pbc_group, b.pbc_group);
        assert_eq!(a.bin_index, b.bin_index);
        assert_eq!(a.bin_content, b.bin_content);
    }
}

#[test]
fn bucket_refs_to_json_empty_input() {
    let json = bucket_refs_to_json(&[]);
    assert!(json.is_array());
    assert_eq!(json.as_array().unwrap().len(), 0);
}

// ─── parse_query_result_json ────────────────────────────────────────

#[test]
fn parse_query_result_json_minimal() {
    // Minimal legacy shape: just `entries`. Every other field
    // defaults to empty / None / false.
    let json = serde_json::json!({ "entries": [] });
    let qr = parse_query_result_json(&json).unwrap();
    assert!(qr.entries.is_empty());
    assert!(!qr.is_whale);
    assert!(!qr.merkle_verified);
    assert!(qr.index_bins.is_empty());
    assert!(qr.chunk_bins.is_empty());
    assert!(qr.matched_index_idx.is_none());
}

#[test]
fn parse_query_result_json_with_inspector_fields() {
    let json = serde_json::json!({
        "entries": [{
            "txid": "00".repeat(31) + "ab",
            "vout": 7,
            "amountSats": 12345,
        }],
        "isWhale": false,
        "merkleVerified": false,
        "indexBins": [
            { "pbcGroup": 0, "binIndex": 1, "binContent": "aa" },
            { "pbcGroup": 0, "binIndex": 2, "binContent": "bb" },
        ],
        "chunkBins": [
            { "pbcGroup": 1, "binIndex": 50, "binContent": "cc" },
        ],
        "matchedIndexIdx": 1,
    });
    let qr = parse_query_result_json(&json).unwrap();
    assert_eq!(qr.entries.len(), 1);
    assert_eq!(qr.entries[0].vout, 7);
    assert_eq!(qr.entries[0].amount_sats, 12345);
    assert_eq!(qr.entries[0].txid[31], 0xab);
    assert!(!qr.merkle_verified);
    assert_eq!(qr.index_bins.len(), 2);
    assert_eq!(qr.index_bins[0].bin_content, vec![0xaa]);
    assert_eq!(qr.index_bins[1].bin_content, vec![0xbb]);
    assert_eq!(qr.chunk_bins.len(), 1);
    assert_eq!(qr.chunk_bins[0].bin_content, vec![0xcc]);
    assert_eq!(qr.matched_index_idx, Some(1));
}

#[test]
fn parse_query_result_json_accepts_legacy_amount_key() {
    // Historical JSON uses `amount` instead of `amountSats`; the
    // parser accepts either for back-compat with existing web
    // callers.
    let json = serde_json::json!({
        "entries": [{
            "txid": "00".repeat(32),
            "vout": 0,
            "amount": 999,
        }],
    });
    let qr = parse_query_result_json(&json).unwrap();
    assert_eq!(qr.entries[0].amount_sats, 999);
}

#[test]
fn parse_query_result_json_round_trips_raw_chunk_data() {
    // `to_json` emits `rawChunkData` as lowercase hex when the inner
    // QueryResult carries delta bytes. The parser round-trips that
    // hex back to `Vec<u8>` so persisted delta results keep their
    // payload across page reloads. Missing / empty field ⇒ `None`
    // (preserves full-snapshot shape). The invalid-hex error path
    // is exercised indirectly — `JsError::new` is a wasm-bindgen
    // import that panics on non-wasm targets, so asserting `is_err()`
    // here would crash; the error path is covered by the same
    // `map_err(|e| JsError::new(...))` pattern that already guards
    // the `txid` field.
    let json_with = serde_json::json!({
        "entries": [],
        "rawChunkData": "deadbeef01",
    });
    let qr = parse_query_result_json(&json_with).unwrap();
    assert_eq!(
        qr.raw_chunk_data.as_deref(),
        Some(&[0xde, 0xad, 0xbe, 0xef, 0x01][..]),
    );

    let json_missing = serde_json::json!({ "entries": [] });
    let qr = parse_query_result_json(&json_missing).unwrap();
    assert!(qr.raw_chunk_data.is_none());

    let json_empty = serde_json::json!({
        "entries": [],
        "rawChunkData": "",
    });
    let qr = parse_query_result_json(&json_empty).unwrap();
    assert!(qr.raw_chunk_data.is_none());
}

// ─── database_info_to_json + catalog accessors ──────────────────────

#[test]
fn database_info_to_json_includes_has_bucket_merkle() {
    let db = make_info(3, true);
    let json = database_info_to_json(&db);
    assert_eq!(json["dbId"], 3);
    assert_eq!(json["hasBucketMerkle"], true);
    assert_eq!(json["indexBins"], 8192);
    assert_eq!(json["chunkBins"], 16_384);
}

#[test]
fn database_info_to_json_has_bucket_merkle_false() {
    let db = make_info(5, false);
    let json = database_info_to_json(&db);
    assert_eq!(json["hasBucketMerkle"], false);
}

#[test]
fn database_info_to_json_preserves_catalog_anchor_bytes() {
    let mut db = make_info(1, true);
    db.anchor_kind = 2;
    db.anchor_bytes = vec![0xabu8; 72];
    let json = database_info_to_json(&db);
    assert_eq!(json["anchorKind"], 2);
    assert_eq!(json["anchorHex"], hex_encode(&db.anchor_bytes));
}

#[test]
fn catalog_json_schema_must_be_exactly_3() {
    use serde_json::json;
    check_db_schema(&json!({ "schemaVersion": 3 })).unwrap();
    check_db_schema(&json!({ "schema_version": 3 })).unwrap();
    check_db_schema(&json!({
        "schemaVersion": 3, "scriptHashLength": 32, "tagSize": 8, "indexSlotSize": 13
    }))
    .unwrap();

    // Absent: an entry is never given a schema it does not state.
    assert!(check_db_schema(&json!({})).is_err());
    assert!(check_db_schema(&json!({ "scriptHashLength": 32 })).is_err());
    // Present but not the number 3.
    for invalid in [
        json!(2),
        json!("3"),
        json!(null),
        json!(3.5),
        json!(4),
        json!(true),
    ] {
        assert!(check_db_schema(&json!({ "schemaVersion": invalid })).is_err());
    }
    // A width the schema does not have.
    for (field, width) in [
        ("scriptHashLength", 20),
        ("tagSize", 16),
        ("indexSlotSize", 21),
    ] {
        assert!(check_db_schema(&json!({ "schemaVersion": 3, field: width })).is_err());
    }
}

/// The catalog JSON states the schema fields the web client checks.
#[test]
fn database_info_to_json_states_the_schema_fields() {
    let json = database_info_to_json(&make_info(0, true));
    assert_eq!(json["schemaVersion"], 3);
    assert_eq!(json["scriptHashLength"], 32);
    assert_eq!(json["tagSize"], 8);
    assert_eq!(json["indexSlotSize"], 13);
    check_db_schema(&json).unwrap();
}
