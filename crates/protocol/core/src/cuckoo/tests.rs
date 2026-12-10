use super::*;
use crate::hash::read_cuckoo_header;
use crate::params::{CHUNK_PARAMS, INDEX_PARAMS};

#[test]
fn test_compute_bins_per_table() {
    let bins = compute_bins_per_table(100, 4);
    // 100 / (4 * 0.95) = 26.3 → 27
    assert_eq!(bins, 27);
}

#[test]
fn test_header_roundtrip_index() {
    let header = write_header(&INDEX_PARAMS, 753707, 0xd4e5f6a7b8c91023);
    let (bins, tag_seed) = read_cuckoo_header(
        &header,
        INDEX_PARAMS.magic,
        INDEX_PARAMS.header_size,
        INDEX_PARAMS.has_tag_seed,
    );
    assert_eq!(bins, 753707);
    assert_eq!(tag_seed, 0xd4e5f6a7b8c91023);
}

#[test]
fn test_header_with_anchor_snapshot_roundtrip() {
    use crate::seeds::{domain, ChainAnchor, SnapshotSeeds};

    let anchor = ChainAnchor {
        block_hash: [0x42; 32],
        block_height: 850_123,
    };
    let seeds = SnapshotSeeds::derive(&anchor);

    // Build an INDEX-PARAMS-like TableParams with the derived master seed.
    let params = INDEX_PARAMS.with_master_seed(seeds.index_master);
    let bytes = write_header_with_anchor(
        &params,
        12345,
        seeds.index_tag,
        Some(&HeaderAnchor::Snapshot(anchor)),
    );

    // v2 magic = legacy XOR snapshot marker; total size = legacy + 36.
    let expected_magic = INDEX_PARAMS.magic ^ ANCHOR_MAGIC_SNAPSHOT_XOR;
    assert_eq!(
        u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        expected_magic
    );
    assert_eq!(bytes.len(), INDEX_PARAMS.header_size + 36);

    let parsed = read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS).unwrap();
    assert_eq!(parsed.bins_per_table, 12345);
    assert_eq!(parsed.master_seed, seeds.index_master);
    assert_eq!(parsed.tag_seed, seeds.index_tag);
    assert_eq!(parsed.anchor, Some(HeaderAnchor::Snapshot(anchor)));

    // End-to-end seed verification passes for an honest header.
    verify_anchor_seeds(
        &parsed,
        domain::INDEX_CUCKOO_MASTER,
        Some(domain::INDEX_TAG_FINGERPRINT),
    )
    .expect("honest anchor should verify");
}

#[test]
fn test_header_with_anchor_delta_roundtrip() {
    use crate::seeds::{domain, ChainAnchor, DeltaAnchor, DeltaSeeds};

    let from = ChainAnchor {
        block_hash: [0xaa; 32],
        block_height: 900_000,
    };
    let to = ChainAnchor {
        block_hash: [0xbb; 32],
        block_height: 902_016,
    };
    let delta = DeltaAnchor { from, to };
    let seeds = DeltaSeeds::derive(&delta);

    let params = CHUNK_PARAMS.with_master_seed(seeds.chunk_master);
    let bytes = write_header_with_anchor(
        &params,
        54321,
        0, // CHUNK has no tag seed
        Some(&HeaderAnchor::Delta(delta)),
    );

    let expected_magic = CHUNK_PARAMS.magic ^ ANCHOR_MAGIC_DELTA_XOR;
    assert_eq!(
        u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        expected_magic
    );
    assert_eq!(bytes.len(), CHUNK_PARAMS.header_size + 72);

    let parsed = read_cuckoo_header_with_anchor(&bytes, &CHUNK_PARAMS).unwrap();
    assert_eq!(parsed.bins_per_table, 54321);
    assert_eq!(parsed.master_seed, seeds.chunk_master);
    assert_eq!(parsed.anchor, Some(HeaderAnchor::Delta(delta)));

    verify_anchor_seeds(&parsed, domain::CHUNK_CUCKOO_MASTER, None)
        .expect("honest delta anchor should verify");
}

#[test]
fn test_header_with_anchor_legacy_passthrough() {
    // anchor=None must produce byte-identical output to the legacy
    // write_header, so pre-Phase-C readers keep working.
    let legacy = write_header(&INDEX_PARAMS, 999, 0xdeadbeefcafebabe);
    let v2 = write_header_with_anchor(&INDEX_PARAMS, 999, 0xdeadbeefcafebabe, None);
    assert_eq!(legacy, v2);

    let parsed = read_cuckoo_header_with_anchor(&v2, &INDEX_PARAMS).unwrap();
    assert!(parsed.anchor.is_none());
    assert_eq!(parsed.bins_per_table, 999);
    assert_eq!(parsed.tag_seed, 0xdeadbeefcafebabe);
    assert_eq!(parsed.header_size, INDEX_PARAMS.header_size);
}

#[test]
fn test_verify_anchor_rejects_mismatched_seed() {
    use crate::seeds::{domain, ChainAnchor};

    let anchor = ChainAnchor {
        block_hash: [0; 32],
        block_height: 1,
    };
    // Use a deliberately WRONG master seed — not what the anchor would derive.
    let params = INDEX_PARAMS.with_master_seed(0xdeadbeef);
    let bytes = write_header_with_anchor(
        &params,
        100,
        0xcafef00d,
        Some(&HeaderAnchor::Snapshot(anchor)),
    );
    let parsed = read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS).unwrap();

    // The anchor is present but seeds don't match → reject.
    let err = verify_anchor_seeds(&parsed, domain::INDEX_CUCKOO_MASTER, None)
        .expect_err("mismatched seed must fail");
    assert!(err.contains("master_seed mismatch"), "got: {}", err);
}

#[test]
fn test_read_rejects_unknown_magic() {
    let mut bytes = vec![0u8; INDEX_PARAMS.header_size];
    bytes[0..8].copy_from_slice(&0xffff_ffff_ffff_ffff_u64.to_le_bytes());
    let err = read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS).unwrap_err();
    assert!(err.to_string().contains("bad magic"));
}

#[test]
fn test_read_rejects_truncated_anchor() {
    use crate::seeds::ChainAnchor;
    let anchor = ChainAnchor {
        block_hash: [0; 32],
        block_height: 0,
    };
    let bytes =
        write_header_with_anchor(&INDEX_PARAMS, 1, 0, Some(&HeaderAnchor::Snapshot(anchor)));
    // Lop off the last 10 bytes of the anchor — truncated.
    let truncated = &bytes[..bytes.len() - 10];
    let err = read_cuckoo_header_with_anchor(truncated, &INDEX_PARAMS).unwrap_err();
    assert!(err.to_string().contains("truncated"));
}

#[test]
fn test_header_roundtrip_chunk() {
    let header = write_header(&CHUNK_PARAMS, 1286191, 0);
    let (bins, tag_seed) = read_cuckoo_header(
        &header,
        CHUNK_PARAMS.magic,
        CHUNK_PARAMS.header_size,
        CHUNK_PARAMS.has_tag_seed,
    );
    assert_eq!(bins, 1286191);
    assert_eq!(tag_seed, 0); // CHUNK has no tag_seed
}

#[test]
fn test_build_byte_keyed_table() {
    // Small test: 10 items, 4 bins
    let items: Vec<[u8; 20]> = (0..10u8)
        .map(|i| {
            let mut sh = [0u8; 20];
            sh[0] = i;
            sh
        })
        .collect();
    let refs: Vec<&[u8]> = items.iter().map(|s| s.as_slice()).collect();

    let table = build_byte_keyed_table(&refs, 0, &INDEX_PARAMS, 10);
    // All items should be placed (no EMPTY for them)
    let placed: Vec<u32> = table.iter().filter(|&&v| v != EMPTY).copied().collect();
    assert_eq!(placed.len(), 10);
}

#[test]
fn test_db_v3_header_and_table() {
    use crate::params::INDEX_PARAMS_V3;
    use crate::seeds::{domain, ChainAnchor, SnapshotSeeds};

    let anchor = ChainAnchor {
        block_hash: [0x42; 32],
        block_height: 850_123,
    };
    let seeds = SnapshotSeeds::derive_v3(&anchor);
    let params = INDEX_PARAMS_V3.with_master_seed(seeds.index_master);
    let bytes = write_header_with_anchor_v3(
        &params,
        12345,
        seeds.index_tag,
        &HeaderAnchor::Snapshot(anchor),
    );
    assert_eq!(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        INDEX_PARAMS.magic ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR
    );
    let parsed = read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS).unwrap();
    assert_eq!(parsed.schema_version, 3);
    verify_anchor_seeds(
        &parsed,
        domain::INDEX_CUCKOO_MASTER,
        Some(domain::INDEX_TAG_FINGERPRINT),
    )
    .unwrap();

    let items: Vec<[u8; 32]> = (0..10u8)
        .map(|i| {
            let mut sh = [0u8; 32];
            sh[0] = i;
            sh
        })
        .collect();
    let refs: Vec<&[u8]> = items.iter().map(|s| s.as_slice()).collect();
    let table = build_byte_keyed_table_v3(&refs, 0, &params, 10);
    assert_eq!(table.iter().filter(|&&v| v != EMPTY).count(), 10);

    // The legacy header has no slot-size field: offset 12 is slots_per_bin.
    assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 4);
}

#[test]
fn test_build_int_keyed_table() {
    let ids: Vec<u32> = (0..10).collect();
    let table = build_int_keyed_table(&ids, 0, &CHUNK_PARAMS, 10);
    let placed: Vec<u32> = table.iter().filter(|&&v| v != EMPTY).copied().collect();
    assert_eq!(placed.len(), 10);
}
