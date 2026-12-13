//! The OnionPIR CHUNK table must use the DB V3 seed domain and header magic,
//! like every other table of a build.

use build::onion_schema::{anchored_magic, chunk_master_seed};
use pir_core::cuckoo::{HeaderAnchor, ANCHOR_MAGIC_V3_DELTA_XOR, ANCHOR_MAGIC_V3_SNAPSHOT_XOR};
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
    let v3 = SnapshotSeeds::derive_v3(&snapshot).chunk_master;
    assert_eq!(chunk_master_seed(&HeaderAnchor::Snapshot(snapshot)), v3);

    let v3 = DeltaSeeds::derive_v3(&delta).chunk_master;
    assert_eq!(chunk_master_seed(&HeaderAnchor::Delta(delta)), v3);
}

#[test]
fn header_magic_records_schema_and_anchor_kind() {
    let (snapshot, delta) = anchors();
    let snapshot = HeaderAnchor::Snapshot(snapshot);
    let delta = HeaderAnchor::Delta(delta);
    let magic = |anchor| anchored_magic(ONION_CHUNK_MAGIC, anchor);

    assert_eq!(
        magic(&snapshot),
        ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_V3_SNAPSHOT_XOR
    );
    assert_eq!(magic(&delta), ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_V3_DELTA_XOR);
    // The markers a DB V3 header is told apart by.
    assert_eq!(magic(&snapshot), 0xBA7C_0013_0000_0001);
    assert_eq!(magic(&delta), 0xBA7C_0014_0000_0001);
}
