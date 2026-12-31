use super::*;
use crate::seeds::{domain, ChainAnchor, DeltaAnchor, DeltaSeeds, SnapshotSeeds};

#[test]
fn test_compute_bins_per_table() {
    let bins = compute_bins_per_table(100, 4);
    assert_eq!(bins, 27);
}

#[test]
fn test_v4_magic_markers_are_distinct_from_prior_schemas() {
    assert_eq!(ANCHOR_MAGIC_V4_SNAPSHOT_XOR, 0x0000_0005_0000_0000);
    assert_eq!(ANCHOR_MAGIC_V4_DELTA_XOR, 0x0000_0006_0000_0000);
    assert_ne!(ANCHOR_MAGIC_V4_SNAPSHOT_XOR, ANCHOR_MAGIC_V4_DELTA_XOR);
}

#[test]
fn test_verify_anchor_seeds_snapshot_and_delta() {
    let anchor = ChainAnchor {
        block_hash: [0x42; 32],
        block_height: 850_123,
    };
    let seeds = SnapshotSeeds::derive_v3(&anchor);
    let hdr = CuckooHeader {
        bins_per_table: 12345,
        master_seed: seeds.index_master,
        tag_seed: seeds.index_tag,
        anchor: Some(HeaderAnchor::Snapshot(anchor)),
        header_size: 80,
    };
    verify_anchor_seeds(
        &hdr,
        domain::INDEX_CUCKOO_MASTER,
        Some(domain::INDEX_TAG_FINGERPRINT),
    )
    .expect("honest snapshot anchor should verify");

    let mut wrong_master = hdr.clone();
    wrong_master.master_seed ^= 1;
    assert!(
        verify_anchor_seeds(&wrong_master, domain::INDEX_CUCKOO_MASTER, None)
            .unwrap_err()
            .contains("master_seed mismatch")
    );

    let mut wrong_tag = hdr;
    wrong_tag.tag_seed ^= 1;
    assert!(verify_anchor_seeds(
        &wrong_tag,
        domain::INDEX_CUCKOO_MASTER,
        Some(domain::INDEX_TAG_FINGERPRINT)
    )
    .unwrap_err()
    .contains("tag_seed mismatch"));

    let delta = DeltaAnchor {
        from: anchor,
        to: ChainAnchor {
            block_hash: [0xbb; 32],
            block_height: 902_016,
        },
    };
    let dseeds = DeltaSeeds::derive_v3(&delta);
    let dhdr = CuckooHeader {
        bins_per_table: 54321,
        master_seed: dseeds.chunk_master,
        tag_seed: 0,
        anchor: Some(HeaderAnchor::Delta(delta)),
        header_size: 108,
    };
    verify_anchor_seeds(&dhdr, domain::CHUNK_CUCKOO_MASTER, None)
        .expect("honest delta anchor should verify");
}

#[test]
fn test_verify_anchor_seeds_rejects_missing_anchor() {
    let hdr = CuckooHeader {
        bins_per_table: 100,
        master_seed: 0,
        tag_seed: 0,
        anchor: None,
        header_size: 0,
    };
    assert_eq!(
        verify_anchor_seeds(&hdr, domain::INDEX_CUCKOO_MASTER, None).unwrap_err(),
        "no anchor in header"
    );
}
