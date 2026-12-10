//! The OnionPIR CHUNK table of a DB V3 build must use the V3 seed domain and
//! header magic, like every other table of that build.

use build::onion_schema::{anchored_magic, chunk_master_seed};
use pir_core::cuckoo::{
    HeaderAnchor, ANCHOR_MAGIC_DELTA_XOR, ANCHOR_MAGIC_SNAPSHOT_XOR, ANCHOR_MAGIC_V3_DELTA_XOR,
    ANCHOR_MAGIC_V3_SNAPSHOT_XOR,
};
use pir_core::seeds::{ChainAnchor, DeltaAnchor, DeltaSeeds, SnapshotSeeds};

const ONION_CHUNK_MAGIC: u64 = 0xBA7C_0010_0000_0001;

fn anchors() -> (ChainAnchor, DeltaAnchor) {
    let to = ChainAnchor {
        block_hash: [0xcd; 32],
        block_height: 850_100,
    };
    let from = ChainAnchor {
        block_hash: [0xab; 32],
        block_height: 850_000,
    };
    (to, DeltaAnchor { from, to })
}

#[test]
fn chunk_seed_follows_the_schema_seed_domain() {
    let (snapshot, delta) = anchors();
    let v2 = SnapshotSeeds::derive(&snapshot).chunk_master;
    let v3 = SnapshotSeeds::derive_v3(&snapshot).chunk_master;
    assert_ne!(v2, v3);
    assert_eq!(
        chunk_master_seed(&HeaderAnchor::Snapshot(snapshot), false),
        v2
    );
    assert_eq!(
        chunk_master_seed(&HeaderAnchor::Snapshot(snapshot), true),
        v3
    );

    let v2 = DeltaSeeds::derive(&delta).chunk_master;
    let v3 = DeltaSeeds::derive_v3(&delta).chunk_master;
    assert_ne!(v2, v3);
    assert_eq!(chunk_master_seed(&HeaderAnchor::Delta(delta), false), v2);
    assert_eq!(chunk_master_seed(&HeaderAnchor::Delta(delta), true), v3);
}

#[test]
fn header_magic_records_schema_and_anchor_kind() {
    let (snapshot, delta) = anchors();
    let snapshot = HeaderAnchor::Snapshot(snapshot);
    let delta = HeaderAnchor::Delta(delta);
    let magic = |anchor, v3| anchored_magic(ONION_CHUNK_MAGIC, anchor, v3);

    assert_eq!(magic(None, false), ONION_CHUNK_MAGIC);
    assert_eq!(
        magic(Some(&snapshot), false),
        ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_SNAPSHOT_XOR
    );
    assert_eq!(
        magic(Some(&delta), false),
        ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_DELTA_XOR
    );
    assert_eq!(
        magic(Some(&snapshot), true),
        ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR
    );
    assert_eq!(
        magic(Some(&delta), true),
        ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_V3_DELTA_XOR
    );
}
