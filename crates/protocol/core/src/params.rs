//! Table parameters for Batch PIR tables.

/// Compute the minimum power-of-two exponent such that 2^n >= bins_per_table.
pub const fn compute_log2_ceil(bins_per_table: usize) -> u8 {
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

/// Intermediate INDEX record: script hash + start chunk + chunk count.
pub const INDEX_RECORD_V3_SIZE: usize = SCRIPT_HASH_V3_SIZE + 4 + 1; // 37
/// OnionPIR INDEX record and slot: the above with a 2-byte entry offset.
pub const ONION_INDEX_RECORD_V3_SIZE: usize = INDEX_RECORD_V3_SIZE + 2; // 39
pub const ONION_INDEX_SLOT_V3_SIZE: usize = TAG_V3_SIZE + 4 + 1 + 2; // 15

/// Number of consecutive 40-byte chunks grouped into one PIR query unit.
pub const CHUNKS_PER_UNIT: usize = 1;

/// Byte size of one unit's payload.
pub const UNIT_DATA_SIZE: usize = CHUNKS_PER_UNIT * CHUNK_SIZE;

// ─── PBC / cuckoo constants ─────────────────────────────────────────────────

pub const K: usize = 75;
pub const NUM_HASHES: usize = 3;
pub const INDEX_CUCKOO_NUM_HASHES: usize = 2;
pub const K_CHUNK: usize = 80;

#[cfg(test)]
mod tests;
