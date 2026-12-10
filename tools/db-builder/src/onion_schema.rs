//! Schema-dependent seed domain and header magic for the OnionPIR tables.
//!
//! DB V2 tables are seeded from the `seed/v1` domain and DB V3 tables from
//! `seed/v2`; the two are never interchangeable. The header magic records
//! which one a file was built for.

use pir_core::cuckoo::{
    HeaderAnchor, ANCHOR_MAGIC_DELTA_XOR, ANCHOR_MAGIC_SNAPSHOT_XOR, ANCHOR_MAGIC_V3_DELTA_XOR,
    ANCHOR_MAGIC_V3_SNAPSHOT_XOR,
};
use pir_core::seeds::{DeltaSeeds, SnapshotSeeds};

/// CHUNK cuckoo master seed for `anchor` in the seed domain of the schema.
pub fn chunk_master_seed(anchor: &HeaderAnchor, schema_v3: bool) -> u64 {
    match (anchor, schema_v3) {
        (HeaderAnchor::Snapshot(a), false) => SnapshotSeeds::derive(a).chunk_master,
        (HeaderAnchor::Snapshot(a), true) => SnapshotSeeds::derive_v3(a).chunk_master,
        (HeaderAnchor::Delta(a), false) => DeltaSeeds::derive(a).chunk_master,
        (HeaderAnchor::Delta(a), true) => DeltaSeeds::derive_v3(a).chunk_master,
    }
}

/// On-disk magic of an Onion file: `legacy_magic` without a chain anchor,
/// otherwise XOR'd with the schema's snapshot/delta marker.
pub fn anchored_magic(legacy_magic: u64, anchor: Option<&HeaderAnchor>, schema_v3: bool) -> u64 {
    legacy_magic
        ^ match (anchor, schema_v3) {
            (None, _) => 0,
            (Some(HeaderAnchor::Snapshot(_)), false) => ANCHOR_MAGIC_SNAPSHOT_XOR,
            (Some(HeaderAnchor::Delta(_)), false) => ANCHOR_MAGIC_DELTA_XOR,
            (Some(HeaderAnchor::Snapshot(_)), true) => ANCHOR_MAGIC_V3_SNAPSHOT_XOR,
            (Some(HeaderAnchor::Delta(_)), true) => ANCHOR_MAGIC_V3_DELTA_XOR,
        }
}
