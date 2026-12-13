use super::*;
use crate::params::{CHUNK_PARAMS, INDEX_PARAMS};

#[test]
fn test_compute_bins_per_table() {
    let bins = compute_bins_per_table(100, 4);
    // 100 / (4 * 0.95) = 26.3 → 27
    assert_eq!(bins, 27);
}

#[test]
fn test_header_with_anchor_snapshot_roundtrip() {
    use crate::seeds::{domain, ChainAnchor, SnapshotSeeds};

    let anchor = ChainAnchor {
        block_hash: [0x42; 32],
        block_height: 850_123,
    };
    let seeds = SnapshotSeeds::derive_v3(&anchor);

    // INDEX layout with the derived master seed.
    let params = INDEX_PARAMS.with_master_seed(seeds.index_master);
    let bytes = write_header_with_anchor_v3(
        &params,
        12345,
        seeds.index_tag,
        &HeaderAnchor::Snapshot(anchor),
    );

    // Magic = base XOR snapshot marker; total size = fixed section + 36.
    let expected_magic = INDEX_PARAMS.magic ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR;
    assert_eq!(expected_magic, 0xBA7C_C003_C000_0004);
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
    assert_eq!(parsed.header_size, INDEX_PARAMS.header_size + 36);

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
    let seeds = DeltaSeeds::derive_v3(&delta);

    let params = CHUNK_PARAMS.with_master_seed(seeds.chunk_master);
    let bytes = write_header_with_anchor_v3(
        &params,
        54321,
        0, // CHUNK has no tag seed
        &HeaderAnchor::Delta(delta),
    );

    let expected_magic = CHUNK_PARAMS.magic ^ ANCHOR_MAGIC_V3_DELTA_XOR;
    assert_eq!(expected_magic, 0xBA7C_C004_C000_0002);
    assert_eq!(
        u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        expected_magic
    );
    assert_eq!(bytes.len(), CHUNK_PARAMS.header_size + 72);

    let parsed = read_cuckoo_header_with_anchor(&bytes, &CHUNK_PARAMS).unwrap();
    assert_eq!(parsed.bins_per_table, 54321);
    assert_eq!(parsed.master_seed, seeds.chunk_master);
    assert_eq!(parsed.tag_seed, 0);
    assert_eq!(parsed.anchor, Some(HeaderAnchor::Delta(delta)));
    assert_eq!(parsed.header_size, CHUNK_PARAMS.header_size + 72);

    verify_anchor_seeds(&parsed, domain::CHUNK_CUCKOO_MASTER, None)
        .expect("honest delta anchor should verify");
}

/// The exact bytes of a DB V3 INDEX snapshot header.
#[test]
fn test_header_bytes() {
    use crate::seeds::ChainAnchor;
    let anchor = ChainAnchor {
        block_hash: [0x42; 32],
        block_height: 0x0102_0304,
    };
    let params = INDEX_PARAMS.with_master_seed(0x1122_3344_5566_7788);
    let bytes = write_header_with_anchor_v3(
        &params,
        753_707,
        0xd4e5_f6a7_b8c9_1023,
        &HeaderAnchor::Snapshot(anchor),
    );
    let mut expected = Vec::new();
    expected.extend(0xBA7C_C003_C000_0004u64.to_le_bytes());
    for word in [75u32, 4, 753_707, 3] {
        expected.extend(word.to_le_bytes()); // k, slots_per_bin, bins, num_hashes
    }
    expected.extend(0x1122_3344_5566_7788u64.to_le_bytes());
    expected.extend(0xd4e5_f6a7_b8c9_1023u64.to_le_bytes());
    expected.extend([0x42; 32]);
    expected.extend(0x0102_0304u32.to_le_bytes());
    assert_eq!(bytes, expected);

    // CHUNK: 32-byte fixed section, no tag seed.
    let bytes =
        write_header_with_anchor_v3(&CHUNK_PARAMS, 1_286_191, 9, &HeaderAnchor::Snapshot(anchor));
    assert_eq!(bytes.len(), 32 + 36);
    assert_eq!(
        u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
        1_286_191
    );
    let parsed = read_cuckoo_header_with_anchor(&bytes, &CHUNK_PARAMS).unwrap();
    assert_eq!(parsed.tag_seed, 0);
}

/// A header's magic with its marker byte replaced.
fn with_marker(mut header: Vec<u8>, marker: u8) -> Vec<u8> {
    assert_eq!(header[4], 3);
    header[4] = marker;
    header
}

fn snapshot_header() -> Vec<u8> {
    use crate::seeds::{ChainAnchor, SnapshotSeeds};
    let anchor = ChainAnchor {
        block_hash: [0x42; 32],
        block_height: 850_123,
    };
    let seeds = SnapshotSeeds::derive_v3(&anchor);
    write_header_with_anchor_v3(
        &INDEX_PARAMS.with_master_seed(seeds.index_master),
        12345,
        seeds.index_tag,
        &HeaderAnchor::Snapshot(anchor),
    )
}

/// The error for a header that is not a DB V3 header names the magic it
/// read and the two it accepts.
fn assert_not_db_v3(result: std::io::Result<CuckooHeader>, magic: u64) {
    let err = result.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        err.to_string(),
        format!(
            "cuckoo header: not a DB V3 table: magic 0x{magic:016x}, expected \
             0xba7cc003c0000004 (snapshot) or 0xba7cc004c0000004 (delta)"
        )
    );
}

/// A header without a chain-anchor marker is not read.
#[test]
fn test_read_rejects_unanchored_magic() {
    let bytes = with_marker(snapshot_header(), 0);
    assert_eq!(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        INDEX_PARAMS.magic
    );
    assert_not_db_v3(
        read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS),
        INDEX_PARAMS.magic,
    );
    // Nor is the fixed section alone.
    assert_not_db_v3(
        read_cuckoo_header_with_anchor(&bytes[..INDEX_PARAMS.header_size], &INDEX_PARAMS),
        INDEX_PARAMS.magic,
    );
}

/// A header with the snapshot or delta marker of the 20-byte-key schema
/// (1 and 2) is not read, whatever follows it.
#[test]
fn test_read_rejects_a_20_byte_key_schema_header() {
    for (marker, anchor_len) in [(1u8, 36), (2, 72)] {
        let mut bytes = with_marker(snapshot_header(), marker);
        bytes.resize(INDEX_PARAMS.header_size + anchor_len, 0x42);
        assert_not_db_v3(
            read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS),
            INDEX_PARAMS.magic ^ (u64::from(marker) << 32),
        );
    }
}

#[test]
fn test_verify_anchor_rejects_mismatched_seed() {
    use crate::seeds::{domain, ChainAnchor, SnapshotSeeds};

    let anchor = ChainAnchor {
        block_hash: [0; 32],
        block_height: 1,
    };
    // Use a deliberately WRONG master seed — not what the anchor would derive.
    let params = INDEX_PARAMS.with_master_seed(0xdeadbeef);
    let bytes =
        write_header_with_anchor_v3(&params, 100, 0xcafef00d, &HeaderAnchor::Snapshot(anchor));
    let parsed = read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS).unwrap();

    // The anchor is present but seeds don't match → reject.
    let err = verify_anchor_seeds(&parsed, domain::INDEX_CUCKOO_MASTER, None)
        .expect_err("mismatched seed must fail");
    assert!(err.contains("master_seed mismatch"), "got: {}", err);

    // The right master seed with a wrong tag seed.
    let seeds = SnapshotSeeds::derive_v3(&anchor);
    let params = INDEX_PARAMS.with_master_seed(seeds.index_master);
    let bytes =
        write_header_with_anchor_v3(&params, 100, 0xcafef00d, &HeaderAnchor::Snapshot(anchor));
    let parsed = read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS).unwrap();
    verify_anchor_seeds(&parsed, domain::INDEX_CUCKOO_MASTER, None).unwrap();
    let err = verify_anchor_seeds(
        &parsed,
        domain::INDEX_CUCKOO_MASTER,
        Some(domain::INDEX_TAG_FINGERPRINT),
    )
    .unwrap_err();
    assert!(err.contains("tag_seed mismatch"), "got: {}", err);
}

#[test]
fn test_read_rejects_unknown_magic() {
    let mut bytes = vec![0u8; INDEX_PARAMS.header_size];
    bytes[0..8].copy_from_slice(&0xffff_ffff_ffff_ffff_u64.to_le_bytes());
    let err = read_cuckoo_header_with_anchor(&bytes, &INDEX_PARAMS).unwrap_err();
    assert!(err.to_string().contains("not a DB V3 table"), "{err}");
    // The INDEX magic is not a CHUNK magic.
    let err = read_cuckoo_header_with_anchor(&snapshot_header(), &CHUNK_PARAMS).unwrap_err();
    assert!(err.to_string().contains("not a DB V3 table"), "{err}");
    // A marker above the delta marker.
    let err = read_cuckoo_header_with_anchor(&with_marker(snapshot_header(), 5), &INDEX_PARAMS)
        .unwrap_err();
    assert!(err.to_string().contains("not a DB V3 table"), "{err}");
    assert!(read_cuckoo_header_with_anchor(&[0u8; 7], &INDEX_PARAMS).is_err());
}

#[test]
fn test_read_rejects_truncated_anchor() {
    let bytes = snapshot_header();
    // Lop off the last 10 bytes of the anchor — truncated.
    let truncated = &bytes[..bytes.len() - 10];
    let err = read_cuckoo_header_with_anchor(truncated, &INDEX_PARAMS).unwrap_err();
    assert!(err.to_string().contains("truncated"));
}

#[test]
fn test_db_v3_header_and_table() {
    use crate::seeds::{ChainAnchor, SnapshotSeeds};

    let anchor = ChainAnchor {
        block_hash: [0x42; 32],
        block_height: 850_123,
    };
    let seeds = SnapshotSeeds::derive_v3(&anchor);
    let params = INDEX_PARAMS.with_master_seed(seeds.index_master);
    let bytes = snapshot_header();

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
    // Every item sits in one of its two candidate bins.
    for (bin, slots) in table.chunks(params.slots_per_bin).enumerate() {
        for &item in slots.iter().filter(|&&item| item != EMPTY) {
            let candidates: Vec<usize> = (0..params.cuckoo_num_hashes)
                .map(|hf| {
                    let key = hash::derive_cuckoo_key(params.master_seed, 0, hf);
                    hash::cuckoo_hash_v3(refs[item as usize], key, 10)
                })
                .collect();
            assert!(candidates.contains(&bin));
        }
    }

    // The header has no slot-size field: offset 12 is slots_per_bin.
    assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 4);
}

#[test]
fn test_build_int_keyed_table() {
    let ids: Vec<u32> = (0..10).collect();
    let table = build_int_keyed_table(&ids, 0, &CHUNK_PARAMS, 10);
    let placed: Vec<u32> = table.iter().filter(|&&v| v != EMPTY).copied().collect();
    assert_eq!(placed.len(), 10);
}
