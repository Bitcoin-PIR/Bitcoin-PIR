//! BitcoinPIR-shaped Circuit ORAM prototype.
//!
//! This crate intentionally implements an oblivious *array*, not a generic
//! oblivious map. BitcoinPIR already owns the public mapping from scripthash to
//! PBC/cuckoo positions; this layer hides which logical block the SEV guest
//! reads from disk-backed storage.

pub mod aead;
pub mod block;
pub mod circuit;
pub mod ct;
pub mod ctl;
pub mod direct;
pub mod embedded_tree;
pub mod error;
pub mod merkle;
pub mod params;
pub mod ring_stress;
pub mod state;
pub mod store;
pub mod stress;

pub use aead::{AeadPageStore, AEAD_OVERHEAD};
pub use block::OramBlock;
pub use circuit::{
    circuit_meta_page_bytes, circuit_payload_page_bytes, CircuitEvictionSchedule, CircuitMetaSlot,
    CircuitOram, TrustedBlockSource,
};
pub use direct::{
    direct_index_candidate_bins, direct_index_candidate_bins_v3, locate_packed_direct_item,
    read_verified_source, CircuitDirectChunkReader, CircuitDirectIndexReader, DirectChunkBatchRead,
    DirectChunkPackedBlockReader, DirectChunkRead, DirectIndexBatchLookup, DirectIndexLookup,
    DirectIndexPackedBlockReader, DirectLevel, DirectOramDatasetBindingV1,
    DirectOramDatasetBindingV2, DirectOramEstimate, DirectOramSizing, DirectTableInfo,
    DirectTableMetadata, PackedDirectItemLocation, DIRECT_CHUNKS_INPUT_FILE,
    DIRECT_CHUNK_RECORD_SIZE, DIRECT_INDEX_DEFAULT_HASH_FNS, DIRECT_INDEX_DEFAULT_LOAD_FACTOR,
    DIRECT_INDEX_DEFAULT_SEED, DIRECT_INDEX_DEFAULT_SLOTS_PER_BIN, DIRECT_INDEX_INPUT_FILE,
    DIRECT_INDEX_INPUT_RECORD_SIZE, DIRECT_INDEX_INPUT_RECORD_V3_SIZE, DIRECT_INDEX_SLOT_SIZE,
    DIRECT_INDEX_SLOT_V3_SIZE, DIRECT_ORAM_DATASET_BINDING_V1_DOMAIN,
    DIRECT_ORAM_DATASET_BINDING_V2_DOMAIN, DIRECT_SCRIPT_HASH_SIZE, DIRECT_SCRIPT_HASH_V3_SIZE,
};
pub use embedded_tree::{
    EmbeddedTreePageStore, EmbeddedTreeState, EMBEDDED_TREE_AUTH_BYTES_PER_PAGE,
};
pub use error::{Error, Result};
pub use merkle::{
    MerklePageStore, TieredMerklePageStore, TieredMerkleRootBuilder, TieredMerkleState,
};
pub use params::OramParams;
pub use ring_stress::{
    stress_ring, RingCrashStateEstimate, RingIoEstimate, RingStressConfig, RingStressReport,
};
pub use state::{CircuitOramState, CircuitStoreAuthLayout, CircuitStoreAuthState};
pub use store::{
    FilePageStore, FrontCachedPageStore, MemPageStore, PageStore, PathPageStore, TracingStore,
};
pub use stress::{stress_circuit, CircuitStressConfig, CircuitStressPattern, CircuitStressReport};
