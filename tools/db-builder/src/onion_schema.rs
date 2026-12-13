//! Seed domain and header magic of the OnionPIR tables.
//!
//! The tables are seeded from the DB V3 seed domain, and the header magic
//! records that together with the kind of chain anchor that follows the
//! header.

use pir_core::cuckoo::{HeaderAnchor, ANCHOR_MAGIC_V3_DELTA_XOR, ANCHOR_MAGIC_V3_SNAPSHOT_XOR};
use pir_core::seeds::{DeltaSeeds, SnapshotSeeds};

/// CHUNK cuckoo master seed for `anchor`.
pub fn chunk_master_seed(anchor: &HeaderAnchor) -> u64 {
    match anchor {
        HeaderAnchor::Snapshot(a) => SnapshotSeeds::derive_v3(a).chunk_master,
        HeaderAnchor::Delta(a) => DeltaSeeds::derive_v3(a).chunk_master,
    }
}

/// On-disk magic of an Onion file: `base_magic` XOR'd with the snapshot or
/// delta marker of `anchor`.
pub fn anchored_magic(base_magic: u64, anchor: &HeaderAnchor) -> u64 {
    base_magic
        ^ match anchor {
            HeaderAnchor::Snapshot(_) => ANCHOR_MAGIC_V3_SNAPSHOT_XOR,
            HeaderAnchor::Delta(_) => ANCHOR_MAGIC_V3_DELTA_XOR,
        }
}
