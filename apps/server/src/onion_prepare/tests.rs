use super::*;
use std::path::PathBuf;

/// Deterministic bytes that differ per file and position.
fn bytes(tag: u64, len: usize) -> Vec<u8> {
    let mut state = tag.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect()
}

/// The raw OnionPIR tables of a small DB V3 database: 5 packed entries and
/// 2 INDEX groups of 3 bins, under a snapshot header.
fn raw_database() -> (tempfile::TempDir, PathBuf) {
    let entry_size = onionpir::params_info(1).entry_size as usize;
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("server-db");
    std::fs::create_dir_all(&db).unwrap();
    let write = |name: &str, content: Vec<u8>| std::fs::write(db.join(name), content).unwrap();

    write(PACKED_ENTRIES_FILENAME, bytes(1, 5 * entry_size));
    write(INDEX_BINS_FILENAME, bytes(2, 2 * 3 * entry_size));
    write(
        INDEX_META_FILENAME,
        index_meta(ANCHOR_MAGIC_V4_SNAPSHOT_XOR, &[0x5a; CHAIN_ANCHOR_BYTES]),
    );
    (root, db)
}

/// `onion_index_meta.bin`: the header under `magic_xor`, then `anchor`.
fn index_meta(magic_xor: u64, anchor: &[u8]) -> Vec<u8> {
    let entry_size = onionpir::params_info(1).entry_size as usize;
    let mut meta = (INDEX_META_MAGIC ^ magic_xor).to_le_bytes().to_vec();
    // K, cuckoo hashes, slots per bin, bins per group.
    for word in [2u32, 2, (entry_size / 15) as u32, 3] {
        meta.extend_from_slice(&word.to_le_bytes());
    }
    meta.extend_from_slice(&7u64.to_le_bytes()); // master seed
    meta.extend_from_slice(&9u64.to_le_bytes()); // tag seed
    meta.extend_from_slice(&15u32.to_le_bytes()); // slot bytes
    assert_eq!(meta.len(), INDEX_META_HEADER_BYTES);
    meta.extend_from_slice(anchor);
    meta
}

/// The tables are derived, answer real queries with the raw bytes, and carry
/// a sidecar the server accepts. A second run gives the same bytes.
#[test]
fn tables_are_derived_verified_and_reproducible() {
    let (root, db) = raw_database();
    let derived = root.path().join("derived");
    let report = prepare(&db, &derived, true).unwrap();
    let info = onionpir::params_info(1);
    assert_eq!(report.entry_size as u64, info.entry_size);
    assert_eq!(
        (
            report.packed_entries,
            report.index_groups,
            report.index_bins_per_group
        ),
        (5, 2, 3)
    );
    // 5 entries and the zero entry, one u64 per coefficient.
    assert_eq!(report.shared_ntt_bytes, 6 * info.coeff_val_cnt * 8);

    let params_id = onionpir::params_id();
    OnionDerived::load_and_check(&db, &derived, &params_id, true).unwrap();
    assert!(OnionDerived::load_and_check(&db, &derived, "other parameters", true).is_err());

    let again = root.path().join("derived-again");
    assert_eq!(prepare(&db, &again, false).unwrap().verified_queries, 0);
    assert_eq!(
        std::fs::read(derived.join(DERIVED_FILENAME)).unwrap(),
        std::fs::read(again.join(DERIVED_FILENAME)).unwrap(),
        "two runs hash to different tables"
    );
}

/// A DB V3 database has its Merkle siblings in the bins: there are no sibling
/// rows to read and no sibling tables to derive.
#[test]
fn a_db_v3_database_derives_no_sibling_tables() {
    let (root, db) = raw_database();

    let derived = root.path().join("derived");
    let report = prepare(&db, &derived, true).unwrap();
    // The shared store and the INDEX tables only.
    assert_eq!(report.verified_queries, 4 + 4);
    assert!(!derived.join("merkle_onion_sib_index.bin").exists());
    assert!(!derived.join("merkle_onion_sib_data.bin").exists());
    let sidecar =
        OnionDerived::load_and_check(&db, &derived, &onionpir::params_id(), true).unwrap();
    assert_eq!(
        sidecar.outputs.keys().collect::<Vec<_>>(),
        [INDEX_ALL_FILENAME, SHARED_NTT_FILENAME]
    );
    let index_all = std::fs::read(derived.join(INDEX_ALL_FILENAME)).unwrap();
    assert_eq!(
        u64_at(&index_all, 0),
        INDEX_ALL_MAGIC ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR
    );
}

#[test]
fn bad_inputs_and_a_used_directory_are_refused() {
    let (root, db) = raw_database();
    let entry_size = onionpir::params_info(1).entry_size as usize;

    // A directory that already holds something is left alone.
    let used = root.path().join("used");
    std::fs::create_dir_all(&used).unwrap();
    std::fs::write(used.join("note.txt"), "keep").unwrap();
    assert!(prepare(&db, &used, false)
        .unwrap_err()
        .contains("not empty"));
    assert_eq!(std::fs::read_dir(&used).unwrap().count(), 1);

    // Bins of another size: the database was built for other parameters.
    std::fs::write(
        db.join(PACKED_ENTRIES_FILENAME),
        bytes(1, 5 * entry_size - 1),
    )
    .unwrap();
    let error = prepare(&db, &root.path().join("a"), false).unwrap_err();
    assert!(
        error.contains("not a multiple of the entry size"),
        "{error}"
    );
    std::fs::write(db.join(PACKED_ENTRIES_FILENAME), bytes(1, 5 * entry_size)).unwrap();

    std::fs::write(db.join(INDEX_BINS_FILENAME), bytes(2, 5 * entry_size)).unwrap();
    let error = prepare(&db, &root.path().join("b"), false).unwrap_err();
    assert!(error.contains("expected K * bins * entry_size"), "{error}");
    // No sidecar was written by any failed run.
    for name in ["a", "b"] {
        assert!(!root.path().join(name).join(DERIVED_FILENAME).exists());
    }
}

/// A database of another schema is not derived from: the header without a
/// chain anchor and the DB V2 snapshot and delta headers (markers 1 and 2
/// where DB V3 has 3 and 4).
#[test]
fn a_database_that_is_not_db_v4_is_refused() {
    let (root, db) = raw_database();
    let headers: [(u64, usize); 6] = [
        (0, 0),
        (0x0000_0001_0000_0000, CHAIN_ANCHOR_BYTES),
        (0x0000_0002_0000_0000, DELTA_ANCHOR_BYTES),
        (0x0000_0003_0000_0000, CHAIN_ANCHOR_BYTES),
        (0x0000_0004_0000_0000, DELTA_ANCHOR_BYTES),
        (0x0000_0007_0000_0000, CHAIN_ANCHOR_BYTES),
    ];
    for (case, (magic_xor, anchor_len)) in headers.into_iter().enumerate() {
        std::fs::write(
            db.join(INDEX_META_FILENAME),
            index_meta(magic_xor, &vec![0x5a; anchor_len]),
        )
        .unwrap();
        let derived = root.path().join(format!("derived-{case}"));
        let error = prepare(&db, &derived, false).unwrap_err();
        assert!(
            error.contains("is not a DB V4 Onion INDEX header"),
            "{error}"
        );
        assert!(!derived.join(DERIVED_FILENAME).exists());
        assert!(!derived.join(INDEX_ALL_FILENAME).exists());
    }
}

/// Exercise `prepare_shared_store_tiled` across multiple tiles, multiple
/// concurrent batches per tile, and a partial trailing tile (`tile=3, batch=2`
/// over 8 entries), comparing every byte against a single-call reference store.
#[test]
fn multi_tile_multi_batch_shared_store_matches_single_call_reference() {
    let info = onionpir::params_info(1);
    let (entry_size, n, levels) = (
        info.entry_size as usize,
        info.poly_degree as usize,
        info.coeff_val_cnt as usize,
    );
    let root = tempfile::tempdir().unwrap();
    let packed_path = root.path().join(PACKED_ENTRIES_FILENAME);
    let out_path = root.path().join(SHARED_NTT_FILENAME);

    let entries = 8usize;
    let raw = bytes(42, entries * entry_size);
    std::fs::write(&packed_path, &raw).unwrap();

    let (got_entries, got_bytes) =
        prepare_shared_store_tiled(&packed_path, &out_path, entry_size, 3, 2).unwrap();
    assert_eq!(got_entries, entries as u64);
    assert_eq!(got_bytes, ((entries + 1) * levels * 8) as u64);

    let mut coeffs = Vec::with_capacity(entries * n);
    for e in 0..entries {
        coeffs.extend_from_slice(&pack_bytes_into_coefficients(
            &raw[e * entry_size..(e + 1) * entry_size],
            entry_size,
            n,
        ));
    }
    let mut reference = vec![0u64; (entries + 1) * levels];
    assert!(onionpir::ntt_into_shared_store(
        &mut reference,
        (entries + 1) as u64,
        &coeffs,
        entries as u64,
        0,
    ));
    let ref_bytes: Vec<u8> = reference.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(std::fs::read(&out_path).unwrap(), ref_bytes);
    assert_eq!(sample(2, 3), vec![0, 1]);
}

#[test]
fn anchored_index_meta_roundtrips_and_rejects_a_truncated_anchor() {
    let (root, db) = raw_database();
    let anchor = [0x5au8; CHAIN_ANCHOR_BYTES];
    let mut meta = index_meta(ANCHOR_MAGIC_V4_SNAPSHOT_XOR, &anchor);

    let derived = root.path().join("derived-anchored");
    let report = prepare(&db, &derived, true).unwrap();
    let index_all = std::fs::read(derived.join(INDEX_ALL_FILENAME)).unwrap();
    assert_eq!(index_all.len() as u64, report.index_all_bytes);
    assert_eq!(
        u64_at(&index_all, 0),
        INDEX_ALL_MAGIC ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR
    );
    assert_eq!(&index_all[index_all.len() - CHAIN_ANCHOR_BYTES..], &anchor);

    // A delta header carries the 72-byte delta anchor.
    let delta_anchor = [0xa5u8; DELTA_ANCHOR_BYTES];
    std::fs::write(
        db.join(INDEX_META_FILENAME),
        index_meta(ANCHOR_MAGIC_V4_DELTA_XOR, &delta_anchor),
    )
    .unwrap();
    let derived = root.path().join("derived-delta");
    prepare(&db, &derived, false).unwrap();
    let index_all = std::fs::read(derived.join(INDEX_ALL_FILENAME)).unwrap();
    assert_eq!(
        u64_at(&index_all, 0),
        INDEX_ALL_MAGIC ^ ANCHOR_MAGIC_V4_DELTA_XOR
    );
    assert_eq!(
        &index_all[index_all.len() - DELTA_ANCHOR_BYTES..],
        &delta_anchor
    );

    // Truncating the anchor trailer must be rejected.
    meta.pop();
    std::fs::write(db.join(INDEX_META_FILENAME), &meta).unwrap();
    assert!(prepare(&db, &root.path().join("bad-anchor"), false)
        .unwrap_err()
        .contains("anchor length"));
}
