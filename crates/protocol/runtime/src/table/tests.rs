use super::*;
use pir_core::cuckoo::{write_header_with_anchor, write_header_with_anchor_v3, HeaderAnchor};
use pir_core::params::{CHUNK_PARAMS, INDEX_PARAMS, INDEX_PARAMS_V3};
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

/// Regression: on a v2 (chain-anchored) INDEX cuckoo file the per-group
/// tables begin AFTER the 36-byte snapshot anchor. `group_bytes` must use
/// the anchor-aware `data_offset` (40 + 36 = 76) — not `params.header_size`
/// (40), which read every group 36 bytes too early and silently served
/// misaligned bins (the DPF/HarmonyPIR 0-UTXO regression).
#[test]
fn group_bytes_skips_v2_snapshot_anchor() {
    let params = INDEX_PARAMS;
    let bins_per_table = 1usize;
    let table_byte_size = params.table_byte_size(bins_per_table);

    let anchor = ChainAnchor {
        block_hash: [0xAB; 32],
        block_height: 948_454,
    };
    let header = write_header_with_anchor(
        &params,
        bins_per_table,
        0xdead_beef_cafe_babe, // tag_seed (load does not verify it)
        Some(&HeaderAnchor::Snapshot(anchor)),
    );
    let expected_offset = params.header_size + CHAIN_ANCHOR_BYTES;
    assert_eq!(
        header.len(),
        expected_offset,
        "anchored header = legacy + 36"
    );

    // Marker at the first byte of group 0's real table. The anchor bytes
    // are never 0x5A, so reading it back proves we skipped the anchor.
    let mut tables = vec![0u8; params.k * table_byte_size];
    tables[0] = 0x5A;
    let mut bytes = header;
    bytes.extend_from_slice(&tables);

    let path = temp_path("snap");
    std::fs::File::create(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    let st = MappedSubTable::load(&path, params);

    assert_eq!(
        st.data_offset, expected_offset,
        "data_offset must skip the v2 anchor"
    );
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
    let params = INDEX_PARAMS;
    let k = params.k;
    let bins_per_table = 1usize;
    let table_byte_size = params.table_byte_size(bins_per_table);

    let mut bytes = write_header_with_anchor(&params, bins_per_table, 0, None);
    bytes.extend_from_slice(&vec![0u8; k * table_byte_size]);

    let path = temp_path("tgb_range");
    std::fs::File::create(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    let st = MappedSubTable::load(&path, params);

    assert_eq!(st.try_group_bytes(0).unwrap(), st.group_bytes(0));
    assert!(st.try_group_bytes(k - 1).is_some());
    assert!(st.try_group_bytes(k).is_none());
    assert!(st.try_group_bytes(250).is_none());
    assert!(st.try_group_bytes(usize::MAX).is_none());

    std::fs::remove_file(&path).ok();
}

/// A legacy (anchor-less) file's size is not asserted at load, so a
/// group id that is < k but maps past the end of the mmap must also
/// be refused.
#[test]
fn try_group_bytes_rejects_mmap_overrun_on_undersized_legacy_file() {
    let params = INDEX_PARAMS;
    let bins_per_table = 1usize;
    let table_byte_size = params.table_byte_size(bins_per_table);

    // Only ONE group's worth of table data despite params.k = 75.
    let mut bytes = write_header_with_anchor(&params, bins_per_table, 0, None);
    bytes.extend_from_slice(&vec![0u8; table_byte_size]);

    let path = temp_path("tgb_short");
    std::fs::File::create(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    let st = MappedSubTable::load(&path, params);

    assert!(st.try_group_bytes(0).is_some());
    assert!(st.try_group_bytes(1).is_none(), "id < k but past mmap end");

    std::fs::remove_file(&path).ok();
}

/// A legacy (anchor-less) file is unchanged: data_offset == header_size,
/// so the fix is a no-op for pre-Phase-C databases.
#[test]
fn group_bytes_legacy_no_anchor_unchanged() {
    let params = INDEX_PARAMS;
    let bins_per_table = 1usize;
    let table_byte_size = params.table_byte_size(bins_per_table);

    let header_size = params.header_size; // capture before `params` is moved into load()
    let header = write_header_with_anchor(&params, bins_per_table, 0, None);
    assert_eq!(header.len(), header_size, "legacy header carries no anchor");

    let mut tables = vec![0u8; table_byte_size];
    tables[0] = 0x5A;
    let mut bytes = header;
    bytes.extend_from_slice(&tables);

    let path = temp_path("legacy");
    std::fs::File::create(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    let st = MappedSubTable::load(&path, params);

    assert_eq!(st.data_offset, header_size);
    assert_eq!(st.group_bytes(0)[0], 0x5A);

    std::fs::remove_file(&path).ok();
}

/// Write a chain-anchored one-bin cuckoo table of the given schema.
/// `body` gives the bin geometry the tables are sized for.
fn write_anchored_table(
    dir: &Path,
    name: &str,
    header: &TableParams,
    body: &TableParams,
    v3: bool,
) {
    let anchor = HeaderAnchor::Snapshot(ChainAnchor {
        block_hash: [0xAB; 32],
        block_height: 948_454,
    });
    let mut bytes = if v3 {
        write_header_with_anchor_v3(header, 1, 7, &anchor)
    } else {
        write_header_with_anchor(header, 1, 7, Some(&anchor))
    };
    bytes.resize(bytes.len() + body.k * body.table_byte_size(1), 0);
    std::fs::write(dir.join(name), bytes).unwrap();
}

fn descriptor() -> DatabaseDescriptor {
    DatabaseDescriptor {
        name: "synthetic".into(),
        db_type: DatabaseType::Full,
        base_height: 0,
        height: 948_454,
        index_params: INDEX_PARAMS,
        chunk_params: CHUNK_PARAMS,
    }
}

#[test]
fn a_database_loads_its_tables_at_the_schema_bin_width() {
    for (v3, index_body, slot_size) in [(false, INDEX_PARAMS, 13), (true, INDEX_PARAMS_V3, 21)] {
        let dir = tempfile::tempdir().unwrap();
        write_anchored_table(
            dir.path(),
            "batch_pir_cuckoo.bin",
            &INDEX_PARAMS,
            &index_body,
            v3,
        );
        write_anchored_table(
            dir.path(),
            "chunk_pir_cuckoo.bin",
            &CHUNK_PARAMS,
            &CHUNK_PARAMS,
            v3,
        );
        let db = MappedDatabase::load(dir.path(), descriptor());
        let schema_version = if v3 { 3 } else { 2 };
        assert_eq!(db.index.schema_version, schema_version);
        assert_eq!(db.chunk.schema_version, schema_version);
        assert_eq!(db.index.params.slot_size, slot_size);
    }
}

/// One database is one schema: a V3 INDEX table next to a V2 CHUNK table is
/// refused at load instead of being left for clients to find.
#[test]
#[should_panic(expected = "different DB schemas")]
fn a_database_refuses_index_and_chunk_tables_of_different_schemas() {
    let dir = tempfile::tempdir().unwrap();
    write_anchored_table(
        dir.path(),
        "batch_pir_cuckoo.bin",
        &INDEX_PARAMS,
        &INDEX_PARAMS_V3,
        true,
    );
    write_anchored_table(
        dir.path(),
        "chunk_pir_cuckoo.bin",
        &CHUNK_PARAMS,
        &CHUNK_PARAMS,
        false,
    );
    MappedDatabase::load(dir.path(), descriptor());
}
