use super::*;
use pir_core::cuckoo::{write_header_with_anchor_v3, HeaderAnchor};
use pir_core::params::{CHUNK_PARAMS, INDEX_PARAMS};
use pir_core::seeds::{ChainAnchor, CHAIN_ANCHOR_BYTES};
use std::io::Write as _;

fn temp_path(tag: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "mst_{}_{}_{}.bin",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    p
}

fn snapshot_anchor() -> HeaderAnchor {
    HeaderAnchor::Snapshot(ChainAnchor {
        block_hash: [0xAB; 32],
        block_height: 976_083,
    })
}

/// A DB V3 INDEX table file of `groups` groups of one bin.
fn index_table_bytes(groups: usize) -> Vec<u8> {
    let params = INDEX_PARAMS;
    let mut bytes = write_header_with_anchor_v3(&params, 1, 0, &snapshot_anchor());
    bytes.extend_from_slice(&vec![0u8; groups * params.table_byte_size(1)]);
    bytes
}

fn write_temp(tag: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = temp_path(tag);
    std::fs::File::create(&path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    path
}

/// On an INDEX cuckoo file the per-group tables begin AFTER the 36-byte
/// snapshot anchor. `group_bytes` must use the anchor-aware `data_offset`
/// (40 + 36 = 76) — not `params.header_size` (40), which reads every group
/// 36 bytes too early and serves misaligned bins.
#[test]
fn group_bytes_skips_snapshot_anchor() {
    let params = INDEX_PARAMS;
    let bins_per_table = 1usize;
    let table_byte_size = params.table_byte_size(bins_per_table);

    let header = write_header_with_anchor_v3(
        &params,
        bins_per_table,
        0xdead_beef_cafe_babe, // tag_seed (load does not verify it)
        &snapshot_anchor(),
    );
    let expected_offset = params.header_size + CHAIN_ANCHOR_BYTES;
    assert_eq!(header.len(), expected_offset, "header = fixed section + 36");

    // Marker at the first byte of group 0's real table. The anchor bytes
    // are never 0x5A, so reading it back proves we skipped the anchor.
    let mut tables = vec![0u8; params.k * table_byte_size];
    tables[0] = 0x5A;
    let mut bytes = header;
    bytes.extend_from_slice(&tables);

    let path = write_temp("snap", &bytes);
    let st = MappedSubTable::try_load(&path, params).unwrap();

    assert_eq!(
        st.data_offset, expected_offset,
        "data_offset must skip the anchor"
    );
    assert_eq!(st.tag_seed, 0xdead_beef_cafe_babe);
    assert_eq!(st.anchor, Some(snapshot_anchor()));
    let g0 = st.group_bytes(0);
    assert_eq!(g0.len(), table_byte_size);
    assert_eq!(
        g0[0], 0x5A,
        "group_bytes(0) must start at real table data, past the anchor"
    );

    std::fs::remove_file(&path).ok();
}

/// S4: wire-supplied group ids must be bounds-checked. With k groups
/// on disk, ids ≥ k (e.g. the 250 a crafted Harmony frame can carry)
/// return None instead of panicking on an out-of-range mmap slice.
#[test]
fn try_group_bytes_rejects_out_of_range_group_id() {
    let k = INDEX_PARAMS.k;
    let path = write_temp("tgb_range", &index_table_bytes(k));
    let st = MappedSubTable::try_load(&path, INDEX_PARAMS).unwrap();

    assert_eq!(st.try_group_bytes(0).unwrap(), st.group_bytes(0));
    assert!(st.try_group_bytes(k - 1).is_some());
    assert!(st.try_group_bytes(k).is_none());
    assert!(st.try_group_bytes(250).is_none());
    assert!(st.try_group_bytes(usize::MAX).is_none());

    std::fs::remove_file(&path).ok();
}

/// A table whose size disagrees with its header is refused at load: one
/// group's worth of table data despite `params.k = 75`.
#[test]
fn a_cuckoo_table_of_the_wrong_size_is_refused() {
    let path = write_temp("short", &index_table_bytes(1));
    let error = MappedSubTable::try_load(&path, INDEX_PARAMS).err().unwrap();
    assert!(error.contains("refusing to serve"), "{error}");
    std::fs::remove_file(&path).ok();
}

/// A table that holds no bins answers no group id.
#[test]
fn a_metadata_only_table_has_no_group_bytes() {
    let st = MappedSubTable::metadata_only(INDEX_PARAMS, 16, 1, 2, snapshot_anchor());
    assert_eq!(st.bins_per_table, 16);
    assert_eq!((st.master_seed, st.tag_seed), (1, 2));
    assert!(st.try_group_bytes(0).is_none());
    assert!(st.try_group_bytes(74).is_none());
}

/// A header with the magic of another schema: the snapshot and delta
/// markers of tables with 20-byte script keys, and no marker at all.
#[test]
fn a_cuckoo_table_that_is_not_db_v3_is_refused() {
    let good = index_table_bytes(INDEX_PARAMS.k);
    assert_eq!(good[4], 3, "byte 4 of the magic holds the marker");
    for (marker, expected) in [
        (1u8, "not a DB V3 table: magic 0xba7cc001c0000004"),
        (0, "not a DB V3 table: magic 0xba7cc000c0000004"),
        (9, "not a DB V3 table: magic 0xba7cc009c0000004"),
    ] {
        let mut bytes = good.clone();
        bytes[4] = marker;
        let path = write_temp("schema", &bytes);
        let error = MappedSubTable::try_load(&path, INDEX_PARAMS).err().unwrap();
        assert!(error.contains(expected), "marker {marker}: {error}");
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        std::fs::remove_file(&path).ok();
    }
    // A delta table of that schema: marker 2, with a 72-byte anchor.
    let mut bytes = write_header_with_anchor_v3(&INDEX_PARAMS, 1, 0, &snapshot_anchor());
    bytes[4] = 2;
    bytes.resize(
        INDEX_PARAMS.header_size + 72 + INDEX_PARAMS.k * INDEX_PARAMS.table_byte_size(1),
        0,
    );
    let path = write_temp("schema_delta", &bytes);
    let error = MappedSubTable::try_load(&path, INDEX_PARAMS).err().unwrap();
    assert!(
        error.contains("not a DB V3 table: magic 0xba7cc002c0000004"),
        "{error}"
    );
    std::fs::remove_file(&path).ok();
}

/// Write a DB V3 one-bin cuckoo table.
fn write_anchored_table(dir: &Path, name: &str, params: &TableParams) {
    let mut bytes = write_header_with_anchor_v3(params, 1, 7, &snapshot_anchor());
    bytes.resize(bytes.len() + params.k * params.table_byte_size(1), 0);
    std::fs::write(dir.join(name), bytes).unwrap();
}

fn descriptor() -> DatabaseDescriptor {
    DatabaseDescriptor {
        name: "synthetic".into(),
        db_type: DatabaseType::Full,
        base_height: 0,
        height: 976_083,
        index_params: INDEX_PARAMS,
        chunk_params: CHUNK_PARAMS,
    }
}

/// A bucket-Merkle sibling table of `k` groups of `rows` rows:
/// `[magic][k][slots_per_bin = 1][rows][num_hashes = 0][seed = 0]`.
fn write_sibling_table(dir: &Path, name: &str, magic: u64, k: usize, rows: usize) {
    let mut bytes = magic.to_le_bytes().to_vec();
    for word in [k as u32, 1, rows as u32, 0] {
        bytes.extend(word.to_le_bytes());
    }
    bytes.extend([0u8; 8]);
    bytes.extend((0..k * rows * 256).map(|i| (i / 256) as u8));
    std::fs::write(dir.join(name), bytes).unwrap();
}

const INDEX_SIBLING_MAGIC: u64 = 0xBA7C_B000_0000_0000;
const CHUNK_SIBLING_MAGIC: u64 = 0xBA7C_B000_0000_0000 | (1 << 40);

#[test]
fn a_database_loads_its_tables_at_the_schema_bin_width() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    let db = load_with_manifest(dir.path()).unwrap();
    assert_eq!(db.index.params.slot_size, 13);
    assert_eq!(db.index.params.bin_size(), 52);
    assert_eq!(db.chunk.params.bin_size(), 132);
    assert_eq!(db.index.tag_seed, 7);
    assert_eq!(db.index.anchor, Some(snapshot_anchor()));
    assert_eq!(db.chunk.anchor, Some(snapshot_anchor()));
    assert!(db.bucket_merkle_index_siblings.is_empty());
    assert!(!db.has_bucket_merkle());
    assert!(db.db_proof_v2.is_none());
}

/// The sibling tables have their own magic per table kind and level, no
/// chain anchor, and their rows start after the 32-byte header.
#[test]
fn a_database_loads_its_bucket_merkle_sibling_tables() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    write_sibling_table(
        dir.path(),
        "merkle_bucket_index_sib_L0.bin",
        INDEX_SIBLING_MAGIC,
        INDEX_PARAMS.k,
        3,
    );
    write_sibling_table(
        dir.path(),
        "merkle_bucket_index_sib_L1.bin",
        INDEX_SIBLING_MAGIC | (1 << 16),
        INDEX_PARAMS.k,
        1,
    );
    write_sibling_table(
        dir.path(),
        "merkle_bucket_chunk_sib_L0.bin",
        CHUNK_SIBLING_MAGIC,
        CHUNK_PARAMS.k,
        2,
    );
    let db = load_with_manifest(dir.path()).unwrap();
    let rows: Vec<usize> = db
        .bucket_merkle_index_siblings
        .iter()
        .map(|table| table.bins_per_table)
        .collect();
    assert_eq!(rows, [3, 1]);
    assert_eq!(db.bucket_merkle_chunk_siblings.len(), 1);
    let chunk = &db.bucket_merkle_chunk_siblings[0];
    assert_eq!(chunk.bins_per_table, 2);
    assert_eq!(chunk.data_offset, 32);
    assert_eq!(chunk.anchor, None);
    assert_eq!(chunk.table_byte_size, 2 * 256);
    // Group 1 starts two rows in: rows 2 and 3 of the file.
    let group = chunk.try_group_bytes(1).unwrap();
    assert!(group[..256].iter().all(|&b| b == 2));
    assert!(group[256..].iter().all(|&b| b == 3));
    assert!(chunk.try_group_bytes(CHUNK_PARAMS.k).is_none());
}

/// A sibling table's size is not asserted at load, so a group id that is
/// below k but maps past the end of the file is refused when read.
#[test]
fn try_group_bytes_rejects_mmap_overrun_on_an_undersized_sibling_table() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    write_sibling_table(
        dir.path(),
        "merkle_bucket_chunk_sib_L0.bin",
        CHUNK_SIBLING_MAGIC,
        CHUNK_PARAMS.k,
        2,
    );
    // Keep the header and one group's two rows of the 80 groups.
    let path = dir.path().join("merkle_bucket_chunk_sib_L0.bin");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(32 + 2 * 256);
    std::fs::write(&path, bytes).unwrap();

    let db = load_with_manifest(dir.path()).unwrap();
    let table = &db.bucket_merkle_chunk_siblings[0];
    assert!(table.try_group_bytes(0).is_some());
    assert!(
        table.try_group_bytes(1).is_none(),
        "id < k but past mmap end"
    );
}

#[test]
fn a_database_refuses_a_sibling_table_with_another_magic() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    // The CHUNK level-0 magic under the INDEX level-0 name.
    write_sibling_table(
        dir.path(),
        "merkle_bucket_index_sib_L0.bin",
        CHUNK_SIBLING_MAGIC,
        INDEX_PARAMS.k,
        3,
    );
    let error = load_with_manifest(dir.path()).err().unwrap();
    assert!(
        error.starts_with("[DB:synthetic] sibling table header parse"),
        "{error}"
    );
}

/// A database whose tables have 20-byte script keys is refused at load,
/// by name, whichever table it is.
#[test]
fn a_database_with_a_table_of_another_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    let chunk = dir.path().join("chunk_pir_cuckoo.bin");
    let mut bytes = std::fs::read(&chunk).unwrap();
    bytes[4] = 1;
    std::fs::write(&chunk, bytes).unwrap();
    let error = load_with_manifest(dir.path()).err().unwrap();
    assert!(
        error.starts_with("[DB:synthetic] cuckoo header parse"),
        "{error}"
    );
}

#[test]
fn a_database_with_index_tables_of_another_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    let index = dir.path().join("batch_pir_cuckoo.bin");
    let mut bytes = std::fs::read(&index).unwrap();
    bytes[4] = 1;
    std::fs::write(&index, bytes).unwrap();
    let error = load_with_manifest(dir.path()).err().unwrap();
    assert!(
        error.ends_with(
            "not a DB V3 table: magic 0xba7cc001c0000004, expected 0xba7cc003c0000004 (snapshot) or 0xba7cc004c0000004 (delta). Refusing to load."
        ),
        "{error}"
    );
}

/// Write the directory's `MANIFEST.toml`, then load it.
fn load_with_manifest(dir: &Path) -> Result<MappedDatabase, String> {
    DbManifest::write_for_dir(dir, "2026-01-01T00:00:00Z").unwrap();
    MappedDatabase::try_load(dir, descriptor())
}

#[test]
fn a_loaded_database_carries_its_manifest_root() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    let root = DbManifest::write_for_dir(dir.path(), "2026-01-01T00:00:00Z").unwrap();
    let raw = std::fs::read(dir.path().join("MANIFEST.toml")).unwrap();
    assert_eq!(root, pir_core::merkle::sha256(&raw));
    let db = MappedDatabase::try_load(dir.path(), descriptor()).unwrap();
    assert_eq!(db.manifest_root, Some(root));
    assert_eq!(db.manifest.unwrap().files.len(), 2);
}

#[test]
fn a_database_directory_without_a_manifest_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    let error = MappedDatabase::try_load(dir.path(), descriptor())
        .err()
        .unwrap();
    assert_eq!(
        error,
        format!(
            "[DB:synthetic] no MANIFEST.toml in {}: generate one with \
             scripts/build_db_manifest.sh. Refusing to load.",
            dir.path().display()
        )
    );
}

#[test]
fn a_database_whose_files_differ_from_its_manifest_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(dir.path(), "batch_pir_cuckoo.bin", &INDEX_PARAMS);
    write_anchored_table(dir.path(), "chunk_pir_cuckoo.bin", &CHUNK_PARAMS);
    std::fs::write(dir.path().join("merkle_bucket_root.bin"), [1u8; 32]).unwrap();
    DbManifest::write_for_dir(dir.path(), "2026-01-01T00:00:00Z").unwrap();
    std::fs::write(dir.path().join("merkle_bucket_root.bin"), [2u8; 32]).unwrap();
    let error = MappedDatabase::try_load(dir.path(), descriptor())
        .err()
        .unwrap();
    assert!(
        error.starts_with("[DB:synthetic] manifest verification failed:")
            && error.contains("merkle_bucket_root.bin")
            && error.ends_with(". Refusing to load."),
        "{error}"
    );
}

#[test]
fn a_database_directory_without_tables_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("merkle_bucket_root.bin"), [1u8; 32]).unwrap();
    let error = load_with_manifest(dir.path()).err().unwrap();
    assert!(
        error.starts_with("[DB:synthetic] open ")
            && error.contains("batch_pir_cuckoo.bin")
            && error.ends_with(". Refusing to load."),
        "{error}"
    );
}

/// An ORAM-only database takes its seeds from the anchor, as DB V3 clients
/// derive them.
#[test]
fn an_oram_only_database_derives_db_v3_seeds() {
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
    let anchor = ChainAnchor {
        block_hash: [0xAB; 32],
        block_height: 976_083,
    };
    let manifest_text = format!(
        "[manifest]\nversion = 1\n\n[direct_oram]\nversion = 2\nscript_hash_len = 32\n\
         index_sha256 = \"{}\"\nindex_bytes = 74\nindex_records = 2\n\
         chunk_sha256 = \"{}\"\nchunk_bytes = 120\nchunk_records = 3\n\
         index_slots_per_bin = 4\nindex_hash_fns = 2\n\
         index_load_factor_ppb = 950000000\nindex_seed = 7\n\n[files]\n",
        "11".repeat(32),
        "22".repeat(32),
    );
    let (manifest, root) = DbManifest::parse(manifest_text.as_bytes(), "manifest").unwrap();
    let db = MappedDatabase::direct_oram_only(
        descriptor(),
        manifest,
        root,
        100,
        200,
        HeaderAnchor::Snapshot(anchor),
    )
    .unwrap();
    let seeds = SnapshotSeeds::derive_v3(&anchor);
    assert_eq!(db.index.master_seed, seeds.index_master);
    assert_eq!(db.index.tag_seed, seeds.index_tag);
    assert_eq!(db.chunk.master_seed, seeds.chunk_master);
    assert_eq!(
        (db.index.bins_per_table, db.chunk.bins_per_table),
        (100, 200)
    );
    assert_eq!(db.manifest_root, Some(root));

    // Without a `[direct_oram]` section there is nothing to bind to.
    let (bare, root) = DbManifest::parse(b"[manifest]\nversion = 1\n\n[files]\n", "m").unwrap();
    let error = MappedDatabase::direct_oram_only(
        descriptor(),
        bare,
        root,
        100,
        200,
        HeaderAnchor::Snapshot(anchor),
    )
    .err()
    .unwrap();
    assert!(error.contains("[DB:synthetic]"), "{error}");
}
