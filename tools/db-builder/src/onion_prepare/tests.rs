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

fn sibling_rows(magic: u64, k: u32, rows: u32, entry_size: usize, tag: u64) -> Vec<u8> {
    let mut file = magic.to_le_bytes().to_vec();
    file.extend_from_slice(&k.to_le_bytes());
    file.extend_from_slice(&((entry_size / 32) as u32).to_le_bytes());
    file.extend_from_slice(&rows.to_le_bytes());
    file.extend_from_slice(&(entry_size as u32).to_le_bytes());
    file.extend_from_slice(&bytes(tag, k as usize * rows as usize * entry_size));
    file
}

/// The raw OnionPIR tables of a small database: 5 packed entries, 2 INDEX
/// groups of 3 bins, sibling tables of `index_rows` and 2 rows per group.
fn raw_database(index_rows: u32) -> (tempfile::TempDir, PathBuf) {
    let entry_size = onionpir::params_info(1).entry_size as usize;
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("server-db");
    std::fs::create_dir_all(&db).unwrap();
    let write = |name: &str, content: Vec<u8>| std::fs::write(db.join(name), content).unwrap();

    write(PACKED_ENTRIES_FILENAME, bytes(1, 5 * entry_size));
    write(INDEX_BINS_FILENAME, bytes(2, 2 * 3 * entry_size));
    let mut meta = INDEX_META_MAGIC.to_le_bytes().to_vec();
    // K, cuckoo hashes, slots per bin, bins per group.
    for word in [2u32, 2, (entry_size / 15) as u32, 3] {
        meta.extend_from_slice(&word.to_le_bytes());
    }
    meta.extend_from_slice(&7u64.to_le_bytes()); // master seed
    meta.extend_from_slice(&9u64.to_le_bytes()); // tag seed
    meta.extend_from_slice(&15u32.to_le_bytes()); // slot bytes
    assert_eq!(meta.len(), INDEX_META_HEADER_BYTES);
    write(INDEX_META_FILENAME, meta);
    write(
        SIB_ROWS_INDEX_FILENAME,
        sibling_rows(SIB_ROWS_INDEX_MAGIC, 2, index_rows, entry_size, 3),
    );
    write(
        SIB_ROWS_DATA_FILENAME,
        sibling_rows(SIB_ROWS_DATA_MAGIC, 3, 2, entry_size, 4),
    );
    (root, db)
}

/// The tables are derived, answer real queries with the raw bytes, and carry
/// a sidecar the server accepts. A second run gives the same bytes.
#[test]
fn tables_are_derived_verified_and_reproducible() {
    let (root, db) = raw_database(1);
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
    assert_eq!(
        (report.sibling_rows_index, report.sibling_rows_data),
        (1, 2)
    );
    // 5 entries and the zero entry, one u64 per coefficient.
    assert_eq!(report.shared_ntt_bytes, 6 * info.coeff_val_cnt * 8);
    // 3 shared-store entries and the zero entry, 2 bins of 2 INDEX groups,
    // 1 row of 2 groups and 2 rows of 2 groups.
    assert_eq!(report.verified_queries, 4 + 4 + 2 + 4);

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
    let (root, db) = raw_database(1);
    for name in [SIB_ROWS_INDEX_FILENAME, SIB_ROWS_DATA_FILENAME] {
        std::fs::remove_file(db.join(name)).unwrap();
    }
    // The DB V3 snapshot header: V3 magic, 23-byte slots, the chain anchor.
    let mut meta = std::fs::read(db.join(INDEX_META_FILENAME)).unwrap();
    meta[0..8].copy_from_slice(&(INDEX_META_MAGIC ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR).to_le_bytes());
    meta[40..44].copy_from_slice(&23u32.to_le_bytes());
    meta.extend_from_slice(&[0x5a; CHAIN_ANCHOR_BYTES]);
    std::fs::write(db.join(INDEX_META_FILENAME), meta).unwrap();

    let derived = root.path().join("derived");
    let report = prepare(&db, &derived, true).unwrap();
    assert_eq!(
        (
            report.sibling_rows_index,
            report.sibling_rows_data,
            report.sib_index_bytes,
            report.sib_data_bytes
        ),
        (0, 0, 0, 0)
    );
    // The shared store and the INDEX tables only.
    assert_eq!(report.verified_queries, 4 + 4);
    assert!(!derived.join(SIB_INDEX_FILENAME).exists());
    assert!(!derived.join(SIB_DATA_FILENAME).exists());
    let sidecar =
        OnionDerived::load_and_check(&db, &derived, &onionpir::params_id(), true).unwrap();
    assert!(sidecar.schema_v3());
    let index_all = std::fs::read(derived.join(INDEX_ALL_FILENAME)).unwrap();
    assert_eq!(
        u64_at(&index_all, 0),
        INDEX_ALL_MAGIC ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR
    );
}

/// A tree over a single bin has no sibling rows: its table is a header.
#[test]
fn a_sibling_file_without_rows_becomes_a_header() {
    let (root, db) = raw_database(0);
    let derived = root.path().join("derived");
    let report = prepare(&db, &derived, true).unwrap();
    assert_eq!(report.sibling_rows_index, 0);
    assert_eq!(report.sib_index_bytes, SIB_HEADER_BYTES as u64);
    let header = std::fs::read(derived.join(SIB_INDEX_FILENAME)).unwrap();
    assert_eq!(u64_at(&header, 0), SIB_DB_INDEX_MAGIC);
    assert_eq!(
        (u32_at(&header, 8), u32_at(&header, 16), u32_at(&header, 20)),
        (2, 0, 0)
    );
}

#[test]
fn bad_inputs_and_a_used_directory_are_refused() {
    let (root, db) = raw_database(1);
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
    std::fs::write(db.join(INDEX_BINS_FILENAME), bytes(2, 6 * entry_size)).unwrap();

    // Sibling rows under the other table's magic.
    std::fs::write(
        db.join(SIB_ROWS_INDEX_FILENAME),
        sibling_rows(SIB_ROWS_DATA_MAGIC, 2, 1, entry_size, 3),
    )
    .unwrap();
    let error = prepare(&db, &root.path().join("c"), false).unwrap_err();
    assert!(error.contains("bad header or length"), "{error}");
    // No sidecar was written by any failed run.
    for name in ["a", "b", "c"] {
        assert!(!root.path().join(name).join(DERIVED_FILENAME).exists());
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
fn anchored_index_meta_roundtrips_and_rejects_bad_magic() {
    let (root, db) = raw_database(1);
    let mut meta = std::fs::read(db.join(INDEX_META_FILENAME)).unwrap();
    let anchored_magic = INDEX_META_MAGIC ^ ANCHOR_MAGIC_SNAPSHOT_XOR;
    meta[..8].copy_from_slice(&anchored_magic.to_le_bytes());
    let anchor = [0x5au8; CHAIN_ANCHOR_BYTES];
    meta.extend_from_slice(&anchor);
    std::fs::write(db.join(INDEX_META_FILENAME), &meta).unwrap();

    let derived = root.path().join("derived-anchored");
    let report = prepare(&db, &derived, true).unwrap();
    let index_all = std::fs::read(derived.join(INDEX_ALL_FILENAME)).unwrap();
    assert_eq!(index_all.len() as u64, report.index_all_bytes);
    assert_eq!(
        u64_at(&index_all, 0),
        INDEX_ALL_MAGIC ^ ANCHOR_MAGIC_SNAPSHOT_XOR
    );
    assert_eq!(&index_all[index_all.len() - CHAIN_ANCHOR_BYTES..], &anchor);

    // Truncating the anchor trailer must be rejected.
    meta.pop();
    std::fs::write(db.join(INDEX_META_FILENAME), &meta).unwrap();
    assert!(prepare(&db, &root.path().join("bad-anchor"), false)
        .unwrap_err()
        .contains("anchor length"));
}
