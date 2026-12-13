use super::*;

fn anchor1() -> ChainAnchor {
    ChainAnchor {
        block_hash: [0xab; 32],
        block_height: 850_000,
    }
}

fn anchor2() -> ChainAnchor {
    ChainAnchor {
        block_hash: [0xcd; 32],
        block_height: 850_000,
    }
}

#[test]
fn db_v3_seed_domain_is_separated_and_stable() {
    let a = anchor1();
    let seed = derive_seed_32_v3(domain::INDEX_CUCKOO_MASTER, &a);
    assert_eq!(
        seed,
        [
            0xaa, 0xb3, 0xa5, 0x99, 0xad, 0xf3, 0x57, 0xe7, 0xb3, 0xe0, 0x5d, 0x3f, 0x0e, 0x58,
            0x9f, 0x4b, 0x13, 0x6d, 0x2c, 0xb9, 0x02, 0x51, 0x82, 0xe6, 0xae, 0xa6, 0x26, 0x57,
            0xa0, 0x14, 0x28, 0x34,
        ]
    );
    // The prefix is `BitcoinPIR/seed/v2/`: the same construction under
    // `seed/v1/` gives another seed.
    assert_ne!(
        seed,
        tagged_hash(domain::INDEX_CUCKOO_MASTER, &a, b"BitcoinPIR/seed/v1/")
    );
    assert_eq!(
        derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &a),
        0xe757f3ad99a5b3aa
    );
    assert_eq!(
        SnapshotSeeds::derive_v3(&a).index_master,
        0xe757f3ad99a5b3aa
    );
}

#[test]
fn derive_is_deterministic() {
    let a = anchor1();
    assert_eq!(
        derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &a),
        derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &a),
    );
    assert_eq!(
        derive_seed_32_v3(domain::INDEX_CUCKOO_MASTER, &a),
        derive_seed_32_v3(domain::INDEX_CUCKOO_MASTER, &a),
    );
}

#[test]
fn domain_separation() {
    let a = anchor1();
    let s1 = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &a);
    let s2 = derive_seed_u64_v3(domain::CHUNK_CUCKOO_MASTER, &a);
    let s3 = derive_seed_u64_v3(domain::INDEX_TAG_FINGERPRINT, &a);
    let s4 = derive_seed_u64_v3(domain::MERKLE_DATA_CUCKOO_MASTER, &a);
    assert_ne!(s1, s2);
    assert_ne!(s1, s3);
    assert_ne!(s1, s4);
    assert_ne!(s2, s3);
    assert_ne!(s2, s4);
    assert_ne!(s3, s4);
}

#[test]
fn block_hash_matters() {
    let s1 = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &anchor1());
    let s2 = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &anchor2());
    assert_ne!(s1, s2, "different block_hash must yield different seed");
}

#[test]
fn block_height_matters() {
    let mut a = anchor1();
    let s1 = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &a);
    a.block_height += 1;
    let s2 = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &a);
    assert_ne!(s1, s2, "different block_height must yield different seed");
}

#[test]
fn snapshot_vs_delta_separated() {
    let a = anchor1();
    // A degenerate delta with from == to has the same hashes and heights
    // as the snapshot anchor, but the per-context tag (`snapshot/` vs
    // `delta/`) must still produce different seeds.
    let delta = DeltaAnchor { from: a, to: a };
    let s_snap = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &a);
    let s_delta = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &delta);
    assert_ne!(s_snap, s_delta);
}

#[test]
fn delta_endpoints_matter() {
    let a = anchor1();
    let b = anchor2();
    let d_ab = DeltaAnchor { from: a, to: b };
    let d_ba = DeltaAnchor { from: b, to: a };
    let s_ab = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &d_ab);
    let s_ba = derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &d_ba);
    assert_ne!(s_ab, s_ba, "delta endpoint order is part of the binding");
}

#[test]
fn chain_anchor_bytes_roundtrip() {
    let a = anchor1();
    let b = ChainAnchor::from_bytes(&a.to_bytes()).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.to_bytes().len(), CHAIN_ANCHOR_BYTES);
}

#[test]
fn chain_anchor_from_bytes_rejects_wrong_length() {
    assert!(ChainAnchor::from_bytes(&[0u8; 35]).is_err());
    assert!(ChainAnchor::from_bytes(&[0u8; 37]).is_err());
    assert!(ChainAnchor::from_bytes(&[0u8; 0]).is_err());
}

#[test]
fn delta_anchor_bytes_roundtrip() {
    let d = DeltaAnchor {
        from: anchor1(),
        to: anchor2(),
    };
    let d2 = DeltaAnchor::from_bytes(&d.to_bytes()).unwrap();
    assert_eq!(d, d2);
    assert_eq!(d.to_bytes().len(), DELTA_ANCHOR_BYTES);
}

#[test]
fn chain_anchor_file_roundtrip() {
    let dir = std::env::temp_dir().join(format!("pir-core-seeds-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = anchor1();
    a.save(&dir.join(CHAIN_ANCHOR_FILENAME)).unwrap();
    let b = ChainAnchor::load_from_data_dir(&dir).unwrap();
    assert_eq!(a, b);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn snapshot_seeds_fields_distinct() {
    // Tabular sanity: SnapshotSeeds returns four distinct values for
    // a generic anchor. (A SHA-256 collision across 4 outputs at the
    // u64 prefix is negligible — if this trips, something is wrong
    // with the domain wiring.)
    let s = SnapshotSeeds::derive_v3(&anchor1());
    let xs = [
        s.index_master,
        s.chunk_master,
        s.index_tag,
        s.merkle_data_master,
    ];
    for i in 0..xs.len() {
        for j in (i + 1)..xs.len() {
            assert_ne!(
                xs[i], xs[j],
                "SnapshotSeeds fields {} and {} collided",
                i, j
            );
        }
    }
}

#[test]
fn delta_seeds_are_the_delta_context_of_each_domain() {
    let anchor = DeltaAnchor {
        from: anchor1(),
        to: anchor2(),
    };
    let seeds = DeltaSeeds::derive_v3(&anchor);
    assert_eq!(
        seeds.index_master,
        derive_seed_u64_v3(domain::INDEX_CUCKOO_MASTER, &anchor)
    );
    assert_eq!(
        seeds.chunk_master,
        derive_seed_u64_v3(domain::CHUNK_CUCKOO_MASTER, &anchor)
    );
    assert_eq!(
        seeds.index_tag,
        derive_seed_u64_v3(domain::INDEX_TAG_FINGERPRINT, &anchor)
    );
}

/// The length of an anchor file selects the seed set.
#[test]
fn anchor_seeds_load_by_file_length() {
    let dir = std::env::temp_dir().join(format!("pir-core-anchor-seeds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let snapshot = dir.join(CHAIN_ANCHOR_FILENAME);
    anchor1().save(&snapshot).unwrap();
    assert_eq!(
        AnchorSeeds::load_v3(&snapshot).unwrap(),
        AnchorSeeds::Snapshot(SnapshotSeeds::derive_v3(&anchor1()))
    );
    let delta_anchor = DeltaAnchor {
        from: anchor1(),
        to: anchor2(),
    };
    let delta = dir.join(DELTA_ANCHOR_FILENAME);
    delta_anchor.save(&delta).unwrap();
    let seeds = AnchorSeeds::load_v3(&delta).unwrap();
    assert_eq!(
        seeds,
        AnchorSeeds::Delta(DeltaSeeds::derive_v3(&delta_anchor))
    );
    assert!(!seeds.is_snapshot());
    assert_eq!(seeds.merkle_data_master(), None);
    std::fs::write(&delta, [0u8; 40]).unwrap();
    assert!(AnchorSeeds::load_v3(&delta).is_err());
    std::fs::remove_dir_all(&dir).ok();
}
