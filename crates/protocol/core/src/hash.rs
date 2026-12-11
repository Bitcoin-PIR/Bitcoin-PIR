//! Hash functions for PBC group assignment, cuckoo hashing, and fingerprint tags.
//!
//! All functions are parameterized — they accept explicit seeds, group counts,
//! etc. rather than reading global constants. This allows the same code to work
//! for INDEX, CHUNK, MERKLE, and DELTA sub-tables with different parameters.

use sha2::{Digest, Sha256};

// ─── Primitive mixers ───────────────────────────────────────────────────────

/// Splitmix64 finalizer — bijective 64-bit mixer.
#[inline]
pub fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^= x >> 31;
    x
}

/// Golden ratio constant used in nonce-based hashing.
pub const GOLDEN_RATIO: u64 = 0x9e3779b97f4a7c15;

/// Secondary mixing constant for cuckoo key derivation.
pub const CUCKOO_KEY_MIX: u64 = 0x517cc1b727220a95;

// ─── Script hash field extraction ───────────────────────────────────────────

/// Read first 8 bytes of a script_hash as u64 (LE).
#[inline]
pub fn sh_a(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes([
        script_hash[0],
        script_hash[1],
        script_hash[2],
        script_hash[3],
        script_hash[4],
        script_hash[5],
        script_hash[6],
        script_hash[7],
    ])
}

/// Read bytes 8..16 of a script_hash as u64 (LE).
#[inline]
pub fn sh_b(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes([
        script_hash[8],
        script_hash[9],
        script_hash[10],
        script_hash[11],
        script_hash[12],
        script_hash[13],
        script_hash[14],
        script_hash[15],
    ])
}

/// Read bytes 16..20 of a script_hash as u32 (LE), zero-extended to u64.
#[inline]
pub fn sh_c(script_hash: &[u8]) -> u64 {
    u32::from_le_bytes([
        script_hash[16],
        script_hash[17],
        script_hash[18],
        script_hash[19],
    ]) as u64
}

/// Read bytes 16..24 of a DB V3 script hash as u64 (LE).
#[inline]
pub fn sh_c64(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[16..24].try_into().unwrap())
}

/// Read bytes 24..32 of a DB V3 script hash as u64 (LE).
#[inline]
pub fn sh_d(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[24..32].try_into().unwrap())
}

// ─── PBC group assignment (byte-keyed, for script hashes) ──────────────────

/// Hash a script_hash with a nonce for PBC group assignment.
#[inline]
pub fn hash_for_group(script_hash: &[u8], nonce: u64) -> u64 {
    let mut h = sh_a(script_hash).wrapping_add(nonce.wrapping_mul(GOLDEN_RATIO));
    h ^= sh_b(script_hash);
    splitmix64(h ^ sh_c(script_hash))
}

/// Hash a 32-byte DB V3 script hash for PBC group assignment.
#[inline]
pub fn hash_for_group_v3(script_hash: &[u8], nonce: u64) -> u64 {
    let h = sh_a(script_hash).wrapping_add(nonce.wrapping_mul(GOLDEN_RATIO));
    let h = splitmix64(h ^ sh_b(script_hash));
    splitmix64((h ^ sh_c64(script_hash)) ^ sh_d(script_hash))
}

/// Derive `num_hashes` distinct PBC group indices for a script_hash.
pub fn derive_groups(script_hash: &[u8], k: usize, num_hashes: usize) -> Vec<usize> {
    let mut groups = Vec::with_capacity(num_hashes);
    let mut nonce: u64 = 0;

    while groups.len() < num_hashes {
        let h = hash_for_group(script_hash, nonce);
        let group = (h % k as u64) as usize;
        nonce += 1;

        if !groups.contains(&group) {
            groups.push(group);
        }
    }

    groups
}

/// Derive distinct DB V3 PBC group indices.
pub fn derive_groups_v3(script_hash: &[u8], k: usize, num_hashes: usize) -> Vec<usize> {
    let mut groups = Vec::with_capacity(num_hashes);
    let mut nonce = 0u64;
    while groups.len() < num_hashes {
        let group = (hash_for_group_v3(script_hash, nonce) % k as u64) as usize;
        nonce += 1;
        if !groups.contains(&group) {
            groups.push(group);
        }
    }
    groups
}

/// Derive exactly 3 group indices into a fixed-size array (common case).
///
/// This is equivalent to `derive_groups(script_hash, k, 3)` but avoids
/// allocation and returns a `[usize; 3]` for backward compatibility.
pub fn derive_groups_3(script_hash: &[u8], k: usize) -> [usize; 3] {
    let mut groups = [0usize; 3];
    let mut nonce: u64 = 0;
    let mut count = 0;

    while count < 3 {
        let h = hash_for_group(script_hash, nonce);
        let group = (h % k as u64) as usize;
        nonce += 1;

        // Reject duplicates of groups already chosen in this derivation.
        // Iterating the first `count` slots via `.iter().take(count)` is
        // semantically equivalent to the old `for i in 0..count` index
        // loop and avoids the clippy::needless_range_loop warning.
        if groups.iter().take(count).any(|&g| g == group) {
            continue;
        }

        groups[count] = group;
        count += 1;
    }

    groups
}

/// Derive exactly 3 DB V3 group indices.
pub fn derive_groups_3_v3(script_hash: &[u8], k: usize) -> [usize; 3] {
    derive_groups_v3(script_hash, k, 3).try_into().unwrap()
}

// ─── PBC group assignment (integer-keyed, for chunk IDs) ───────────────────

/// Hash a u32 item ID with a nonce for PBC group assignment.
#[inline]
pub fn hash_int_for_group(id: u32, nonce: u64) -> u64 {
    splitmix64((id as u64).wrapping_add(nonce.wrapping_mul(GOLDEN_RATIO)))
}

/// Derive exactly 3 PBC group indices for an integer ID (common case).
pub fn derive_int_groups_3(id: u32, k: usize) -> [usize; 3] {
    let mut groups = [0usize; 3];
    let mut nonce: u64 = 0;
    let mut count = 0;

    while count < 3 {
        let h = hash_int_for_group(id, nonce);
        let group = (h % k as u64) as usize;
        nonce += 1;

        // Mirror of `derive_groups_3` above — reject duplicates via
        // a take-count iterator to satisfy clippy::needless_range_loop.
        if groups.iter().take(count).any(|&g| g == group) {
            continue;
        }

        groups[count] = group;
        count += 1;
    }

    groups
}

// ─── Cuckoo hashing ────────────────────────────────────────────────────────

/// Derive a cuckoo hash function key for a given (group_id, hash_fn) pair.
#[inline]
pub fn derive_cuckoo_key(master_seed: u64, group_id: usize, hash_fn: usize) -> u64 {
    splitmix64(
        master_seed
            .wrapping_add((group_id as u64).wrapping_mul(GOLDEN_RATIO))
            .wrapping_add((hash_fn as u64).wrapping_mul(CUCKOO_KEY_MIX)),
    )
}

/// Cuckoo hash for byte-keyed items (script hashes): map to a bin index.
#[inline]
pub fn cuckoo_hash(script_hash: &[u8], key: u64, num_bins: usize) -> usize {
    let mut h = sh_a(script_hash) ^ key;
    h ^= sh_b(script_hash);
    h = splitmix64(h ^ sh_c(script_hash));
    (h % num_bins as u64) as usize
}

/// Cuckoo hash for a 32-byte DB V3 script hash.
#[inline]
pub fn cuckoo_hash_v3(script_hash: &[u8], key: u64, num_bins: usize) -> usize {
    let h = sh_a(script_hash) ^ key;
    let h = splitmix64(h ^ sh_b(script_hash));
    (splitmix64((h ^ sh_c64(script_hash)) ^ sh_d(script_hash)) % num_bins as u64) as usize
}

/// Cuckoo hash for integer-keyed items (chunk IDs): map to a bin index.
#[inline]
pub fn cuckoo_hash_int(id: u32, key: u64, num_bins: usize) -> usize {
    (splitmix64((id as u64) ^ key) % num_bins as u64) as usize
}

// ─── Fingerprint tags ──────────────────────────────────────────────────────

/// Compute an 8-byte fingerprint tag for a script_hash using a keyed hash.
#[inline]
pub fn compute_tag(tag_seed: u64, script_hash: &[u8]) -> u64 {
    let mut h = sh_a(script_hash) ^ tag_seed;
    h ^= sh_b(script_hash);
    splitmix64(h ^ sh_c(script_hash))
}

/// Compute an 8-byte DB V3 fingerprint tag with domain-separated keyed
/// SHA-256. The seed is inside the hash: whether two script keys share a tag
/// depends on the seed, which is fixed by the database's anchor block.
pub fn compute_tag_v3(tag_seed: u64, script_hash: &[u8]) -> [u8; 8] {
    assert_eq!(script_hash.len(), 32, "DB V3 script hash must be 32 bytes");
    let mut h = Sha256::new();
    h.update(b"BitcoinPIR/tag/v3\0");
    h.update(tag_seed.to_le_bytes());
    h.update(script_hash);
    let digest = h.finalize();
    digest[..8].try_into().unwrap()
}

// ─── File header reading ───────────────────────────────────────────────────

/// Read bins_per_table (and optionally tag_seed) from a cuckoo file header.
///
/// The header layout at offset 16 always contains bins_per_table as u32 LE.
/// If `has_tag_seed` is true, tag_seed is at offset 32 as u64 LE.
pub fn read_cuckoo_header(
    data: &[u8],
    expected_magic: u64,
    header_size: usize,
    has_tag_seed: bool,
) -> (usize, u64) {
    assert!(data.len() >= header_size, "File too small for header");
    let magic = u64::from_le_bytes(data[0..8].try_into().unwrap());
    assert_eq!(
        magic, expected_magic,
        "Bad magic number: expected 0x{:016x}, got 0x{:016x}",
        expected_magic, magic
    );
    let bins_per_table = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    let tag_seed = if has_tag_seed {
        u64::from_le_bytes(data[32..40].try_into().unwrap())
    } else {
        0
    };
    (bins_per_table, tag_seed)
}

/// Read bins_per_table from a CHUNK-level cuckoo header.
///
/// Convenience wrapper using CHUNK_PARAMS defaults. Returns (bins_per_table, 0).
pub fn read_chunk_cuckoo_header(data: &[u8]) -> usize {
    use crate::params::CHUNK_PARAMS;
    let (bins, _) = read_cuckoo_header(
        data,
        CHUNK_PARAMS.magic,
        CHUNK_PARAMS.header_size,
        CHUNK_PARAMS.has_tag_seed,
    );
    bins
}

#[cfg(test)]
mod tests;
