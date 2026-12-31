use super::*;
use crate::manifest::DbManifest;

fn snapshot_anchor() -> HeaderAnchor {
    HeaderAnchor::Snapshot(ChainAnchor {
        block_hash: [0xAB; 32],
        block_height: 976_083,
    })
}

fn delta_anchor() -> HeaderAnchor {
    HeaderAnchor::Delta(DeltaAnchor {
        from: ChainAnchor {
            block_hash: [0x11; 32],
            block_height: 976_083,
        },
        to: ChainAnchor {
            block_hash: [0x22; 32],
            block_height: 977_000,
        },
    })
}

fn descriptor(db_type: DatabaseType, base_height: u32, height: u32) -> DatabaseDescriptor {
    DatabaseDescriptor {
        name: "synthetic".into(),
        db_type,
        base_height,
        height,
    }
}

#[allow(clippy::too_many_arguments)]
fn write_onion_headers(
    dir: &Path,
    anchor: &HeaderAnchor,
    index_bins: u32,
    chunk_bins: u32,
    packed: u32,
    xor: u64,
    idx_master: u64,
    tag_seed: u64,
    chunk_master: u64,
) {
    let mut meta = Vec::new();
    meta.extend((ONION_INDEX_META_MAGIC ^ xor).to_le_bytes());
    meta.extend((K as u32).to_le_bytes());
    meta.extend(2u32.to_le_bytes());
    meta.extend(494u32.to_le_bytes());
    meta.extend(index_bins.to_le_bytes());
    meta.extend(idx_master.to_le_bytes());
    meta.extend(tag_seed.to_le_bytes());
    meta.extend(15u32.to_le_bytes());
    match anchor {
        HeaderAnchor::Snapshot(a) => meta.extend(a.to_bytes()),
        HeaderAnchor::Delta(a) => meta.extend(a.to_bytes()),
    }
    fs::write(dir.join(ONION_INDEX_META_FILE), meta).unwrap();

    let mut chunk = Vec::new();
    chunk.extend((ONION_CHUNK_MAGIC ^ xor).to_le_bytes());
    chunk.extend((K_CHUNK as u32).to_le_bytes());
    chunk.extend(6u32.to_le_bytes());
    chunk.extend(chunk_bins.to_le_bytes());
    chunk.extend(chunk_master.to_le_bytes());
    chunk.extend(packed.to_le_bytes());
    chunk.extend(0u32.to_le_bytes());
    match anchor {
        HeaderAnchor::Snapshot(a) => chunk.extend(a.to_bytes()),
        HeaderAnchor::Delta(a) => chunk.extend(a.to_bytes()),
    }
    fs::write(dir.join(ONION_CHUNK_CUCKOO_FILE), chunk).unwrap();
}

#[test]
fn loads_db_v4_snapshot_and_delta_from_onion_headers() {
    for (anchor, xor, desc) in [
        (
            snapshot_anchor(),
            ANCHOR_MAGIC_V4_SNAPSHOT_XOR,
            descriptor(DatabaseType::Full, 0, 976_083),
        ),
        (
            delta_anchor(),
            ANCHOR_MAGIC_V4_DELTA_XOR,
            descriptor(DatabaseType::Delta, 976_083, 977_000),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (idx_m, tag, chk_m) = derive_seeds(&anchor);
        write_onion_headers(
            dir.path(),
            &anchor,
            4_676,
            16_909,
            421_405,
            xor,
            idx_m,
            tag,
            chk_m,
        );
        DbManifest::write_for_dir(dir.path(), "2027-01-01T00:00:00Z").unwrap();

        let db = MappedDatabase::try_load(dir.path(), desc).unwrap();
        assert_eq!(db.index_bins_per_table, 4_676);
        assert_eq!(db.chunk_bins_per_table, 16_909);
        assert_eq!(db.total_packed_entries, 421_405);
        assert_eq!(db.index_k, K);
        assert_eq!(db.chunk_k, K_CHUNK);
        assert_eq!(db.index_master_seed, idx_m);
        assert_eq!(db.tag_seed, tag);
        assert_eq!(db.chunk_master_seed, chk_m);
        assert_eq!(db.anchor, Some(anchor));
    }
}

#[test]
fn refuses_non_v4_magic_and_mismatched_seeds_or_anchors() {
    let dir = tempfile::tempdir().unwrap();
    let anchor = snapshot_anchor();
    let (idx_m, tag, chk_m) = derive_seeds(&anchor);

    // DB V3 magic (0x03 marker) must be refused.
    write_onion_headers(
        dir.path(),
        &anchor,
        16,
        32,
        10,
        0x0000_0003_0000_0000,
        idx_m,
        tag,
        chk_m,
    );
    DbManifest::write_for_dir(dir.path(), "2027-01-01T00:00:00Z").unwrap();
    let err = MappedDatabase::try_load(dir.path(), descriptor(DatabaseType::Full, 0, 976_083))
        .err()
        .unwrap();
    assert!(err.contains("not a DB V4 table"), "{err}");

    // Bad seed must be refused.
    write_onion_headers(
        dir.path(),
        &anchor,
        16,
        32,
        10,
        ANCHOR_MAGIC_V4_SNAPSHOT_XOR,
        idx_m ^ 1,
        tag,
        chk_m,
    );
    DbManifest::write_for_dir(dir.path(), "2027-01-01T00:00:00Z").unwrap();
    let err = MappedDatabase::try_load(dir.path(), descriptor(DatabaseType::Full, 0, 976_083))
        .err()
        .unwrap();
    assert!(err.contains("seeds do not match"), "{err}");

    // Missing MANIFEST.toml must be refused.
    fs::remove_file(dir.path().join("MANIFEST.toml")).unwrap();
    let err = MappedDatabase::try_load(dir.path(), descriptor(DatabaseType::Full, 0, 976_083))
        .err()
        .unwrap();
    assert!(err.contains("no MANIFEST.toml"), "{err}");
}
