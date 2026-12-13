//! Table parameters for Batch PIR cuckoo tables.
//!
//! Each sub-table in the system (INDEX, CHUNK, MERKLE_DATA, MERKLE_SIBLING_*)
//! is parameterized by a `TableParams` struct. This allows the same build/serve
//! code to work across different database types and sizes.

/// Runtime-configurable parameters for a single Batch PIR cuckoo sub-table.
#[derive(Clone, Debug)]
pub struct TableParams {
    /// Number of PBC groups (e.g. 75 for INDEX, 80 for CHUNK).
    pub k: usize,
    /// Number of PBC group assignments per item (always 3).
    pub num_hashes: usize,
    /// Master PRG seed for deriving per-group cuckoo hash function keys.
    pub master_seed: u64,
    /// Slots per cuckoo bin (e.g. 4 for INDEX, 3 for CHUNK).
    pub slots_per_bin: usize,
    /// Number of cuckoo hash functions (always 2).
    pub cuckoo_num_hashes: usize,
    /// Bytes per slot in the final cuckoo table.
    pub slot_size: usize,
    /// DPF domain exponent (2^dpf_n >= bins_per_table).
    pub dpf_n: u8,
    /// File header magic number.
    pub magic: u64,
    /// File header byte count.
    pub header_size: usize,
    /// Whether the header contains a tag_seed field.
    pub has_tag_seed: bool,
}

impl TableParams {
    /// Byte size of one cuckoo bin (all slots).
    pub fn bin_size(&self) -> usize {
        self.slots_per_bin * self.slot_size
    }

    /// Byte size of one sub-table given the number of bins.
    pub fn table_byte_size(&self, bins_per_table: usize) -> usize {
        bins_per_table * self.bin_size()
    }

    /// Result size returned per group in a PIR query.
    pub fn result_size(&self) -> usize {
        self.bin_size()
    }

    /// Return a copy of these params with `master_seed` replaced.
    ///
    /// Used at build time to overlay a chain-derived seed
    /// (`pir_core::seeds::SnapshotSeeds::derive_v3(&anchor).index_master`,
    /// etc.) onto the layout-only constants `INDEX_PARAMS` /
    /// `CHUNK_PARAMS`.
    pub const fn with_master_seed(mut self, master_seed: u64) -> Self {
        self.master_seed = master_seed;
        self
    }
}

/// Compute the minimum DPF domain exponent such that 2^n >= bins_per_table.
///
/// This should be used instead of hardcoding DPF_N, since different databases
/// (main UTXO, delta, Merkle siblings) have very different sizes.
pub fn compute_dpf_n(bins_per_table: usize) -> u8 {
    if bins_per_table <= 1 {
        return 1;
    }
    let mut n = 0u8;
    let mut v = 1usize;
    while v < bins_per_table {
        v <<= 1;
        n += 1;
    }
    n
}

// ─── Known configurations ───────────────────────────────────────────────────

/// Size of a script hash: the SHA-256 of the scriptPubKey.
pub const SCRIPT_HASH_V3_SIZE: usize = 32;

/// Size of the fingerprint tag in INDEX slots: the first 8 bytes of a
/// keyed SHA-256 of the script hash. The seed is hashed with the script
/// key, so a tag cannot be matched before the seed's anchor block exists
/// (docs/DB_V3_DESIGN.md, "Tag width").
pub const TAG_V3_SIZE: usize = 8;

/// Size of one chunk of UTXO data.
pub const CHUNK_SIZE: usize = 40;

/// INDEX slot: 8B tag + 4B start_chunk_id + 1B num_chunks.
pub const INDEX_SLOT_V3_SIZE: usize = TAG_V3_SIZE + 4 + 1; // 13

/// CHUNK-level slot size: 4B chunk_id + 40B data.
pub const CHUNK_SLOT_SIZE: usize = 4 + CHUNK_SIZE; // 44

/// Intermediate INDEX record: script hash + start chunk + chunk count.
pub const INDEX_RECORD_V3_SIZE: usize = SCRIPT_HASH_V3_SIZE + 4 + 1; // 37
/// OnionPIR INDEX record and slot: the above with a 2-byte entry offset.
pub const ONION_INDEX_RECORD_V3_SIZE: usize = INDEX_RECORD_V3_SIZE + 2; // 39
pub const ONION_INDEX_SLOT_V3_SIZE: usize = INDEX_SLOT_V3_SIZE + 2; // 15

/// Standard INDEX-level parameters for the main UTXO database.
///
/// `master_seed: 0` is a sentinel: a builder overlays the chain-derived
/// value via [`TableParams::with_master_seed`] with
/// `SnapshotSeeds::derive_v3(&anchor).index_master`, and a reader takes
/// the seed from the cuckoo file header.
pub const INDEX_PARAMS: TableParams = TableParams {
    k: 75,
    num_hashes: 3,
    master_seed: 0,
    slots_per_bin: 4,
    cuckoo_num_hashes: 2,
    slot_size: INDEX_SLOT_V3_SIZE,
    dpf_n: 20,
    magic: 0xBA7C_C000_C000_0004,
    header_size: 40,
    has_tag_seed: true,
};

/// Standard CHUNK-level parameters for the main UTXO database.
///
/// `master_seed: 0` is a sentinel — see [`INDEX_PARAMS`].
pub const CHUNK_PARAMS: TableParams = TableParams {
    k: 80,
    num_hashes: 3,
    master_seed: 0,
    slots_per_bin: 3,
    cuckoo_num_hashes: 2,
    slot_size: CHUNK_SLOT_SIZE,
    dpf_n: 21,
    magic: 0xBA7C_C000_C000_0002,
    header_size: 32,
    has_tag_seed: false,
};

/// Number of consecutive 40-byte chunks grouped into one PIR query unit.
pub const CHUNKS_PER_UNIT: usize = 1;

/// Byte size of one unit's payload.
pub const UNIT_DATA_SIZE: usize = CHUNKS_PER_UNIT * CHUNK_SIZE;

// ─── Constant aliases ───────────────────────────────────────────────────────
// The layout fields of `INDEX_PARAMS` / `CHUNK_PARAMS` under short names.

pub const K: usize = INDEX_PARAMS.k;
pub const NUM_HASHES: usize = INDEX_PARAMS.num_hashes;
pub const INDEX_SLOTS_PER_BIN: usize = INDEX_PARAMS.slots_per_bin;
pub const INDEX_CUCKOO_NUM_HASHES: usize = INDEX_PARAMS.cuckoo_num_hashes;
pub const MAGIC: u64 = INDEX_PARAMS.magic;
pub const HEADER_SIZE: usize = INDEX_PARAMS.header_size;

pub const K_CHUNK: usize = CHUNK_PARAMS.k;
pub const CHUNK_SLOTS_PER_BIN: usize = CHUNK_PARAMS.slots_per_bin;
pub const CHUNK_CUCKOO_NUM_HASHES: usize = CHUNK_PARAMS.cuckoo_num_hashes;
pub const CHUNK_MAGIC: u64 = CHUNK_PARAMS.magic;

// NOTE: `CHUNK_MERKLE_ITEMS_PER_QUERY` (the M=16 chunk-Merkle item-count
// pad) was removed in retired PLAN_MERKLE_CODING.md Phase 4 / WS-A. A query now
// contributes its *real* chunk count of chunk-Merkle items; the
// `chunk_max_items_per_group_per_level` axis in
// Bitcoin-PIR/protocol-proofs/Leakage.ec is a documented, admitted leak again.
// Found-vs-not-found stays closed via CHUNK Round-Presence Symmetry,
// which is a separate mechanism and does not depend on M-padding.

#[cfg(test)]
mod tests;
