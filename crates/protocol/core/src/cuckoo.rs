//! Generic cuckoo table building utilities.
//!
//! Provides the core cuckoo insertion algorithm and chain-anchor header
//! metadata shared across OnionPIR tables and seed verification.

use crate::seeds::{derive_seed_u64_v3, ChainAnchor, DeltaAnchor};

/// Maximum number of eviction kicks before declaring insertion failure.
pub const CUCKOO_MAX_KICKS: usize = 10000;

/// Default load factor for sizing cuckoo tables.
pub const CUCKOO_LOAD_FACTOR: f64 = 0.95;

/// An empty slot sentinel value.
pub const EMPTY: u32 = u32::MAX;

/// Compute the required number of bins per table given the max load across groups.
pub fn compute_bins_per_table(max_load: usize, slots_per_bin: usize) -> usize {
    let capacity_per_bin = slots_per_bin as f64 * CUCKOO_LOAD_FACTOR;
    (max_load as f64 / capacity_per_bin).ceil() as usize
}

/// Insert an entry into a cuckoo table with eviction.
///
/// `table[bin * slots_per_bin + slot]` holds item indices (u32).
/// Returns true if insertion succeeded.
pub fn cuckoo_insert<F>(
    table: &mut [u32],
    _num_bins: usize,
    slots_per_bin: usize,
    entry_idx: u32,
    hash_fns: &F,
    num_hash_fns: usize,
    max_kicks: usize,
) -> bool
where
    F: Fn(u32, usize) -> usize,
{
    for hf in 0..num_hash_fns {
        let bin = hash_fns(entry_idx, hf);
        let base = bin * slots_per_bin;
        for s in 0..slots_per_bin {
            if table[base + s] == EMPTY {
                table[base + s] = entry_idx;
                return true;
            }
        }
    }

    let mut current = entry_idx;
    let mut current_bin = hash_fns(current, 0);

    for kick in 0..max_kicks {
        let base = current_bin * slots_per_bin;
        let evict_slot = kick % slots_per_bin;
        let evicted = table[base + evict_slot];
        table[base + evict_slot] = current;

        let mut alt_bin = current_bin;
        for hf in 0..num_hash_fns {
            let bin = hash_fns(evicted, hf);
            if bin != current_bin {
                alt_bin = bin;
                break;
            }
        }

        let alt_base = alt_bin * slots_per_bin;
        let mut placed = false;
        for s in 0..slots_per_bin {
            if table[alt_base + s] == EMPTY {
                table[alt_base + s] = evicted;
                placed = true;
                break;
            }
        }

        if placed {
            return true;
        }

        current = evicted;
        current_bin = alt_bin;
    }

    false
}

// ─── Chain-anchored header ──────────────────────────────────────────────────

/// XOR'd into a table's base magic in the header of a DB V4 snapshot table.
pub const ANCHOR_MAGIC_V4_SNAPSHOT_XOR: u64 = 0x0000_0005_0000_0000;
/// XOR'd into a table's base magic in the header of a DB V4 delta table.
pub const ANCHOR_MAGIC_V4_DELTA_XOR: u64 = 0x0000_0006_0000_0000;

/// The chain anchor in an OnionPIR file header: it selects the magic marker
/// and how many bytes follow the fixed header section.
/// - `Snapshot` → magic ^ `ANCHOR_MAGIC_V4_SNAPSHOT_XOR`, +36 bytes
/// - `Delta`    → magic ^ `ANCHOR_MAGIC_V4_DELTA_XOR`,    +72 bytes
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAnchor {
    Snapshot(ChainAnchor),
    Delta(DeltaAnchor),
}

/// Parsed cuckoo file header metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CuckooHeader {
    pub bins_per_table: usize,
    pub master_seed: u64,
    pub tag_seed: u64,
    /// The chain anchor after the fixed header section. Use
    /// [`verify_anchor_seeds`] to check that the seeds are the ones this
    /// anchor derives.
    pub anchor: Option<HeaderAnchor>,
    /// Total bytes consumed by the header (including anchor bytes).
    pub header_size: usize,
}

/// End-to-end seed verification: the header's `master_seed` (and optionally
/// `tag_seed`) must equal what the embedded chain anchor derives.
pub fn verify_anchor_seeds(
    header: &CuckooHeader,
    master_domain: &str,
    tag_domain: Option<&str>,
) -> Result<(), String> {
    let Some(anchor) = &header.anchor else {
        return Err("no anchor in header".to_string());
    };
    let (derived_master, derived_tag): (u64, Option<u64>) = match anchor {
        HeaderAnchor::Snapshot(a) => (
            derive_seed_u64_v3(master_domain, a),
            tag_domain.map(|d| derive_seed_u64_v3(d, a)),
        ),
        HeaderAnchor::Delta(a) => (
            derive_seed_u64_v3(master_domain, a),
            tag_domain.map(|d| derive_seed_u64_v3(d, a)),
        ),
    };
    if derived_master != header.master_seed {
        return Err(format!(
            "master_seed mismatch under domain {:?}: derived 0x{:016x}, header has 0x{:016x}",
            master_domain, derived_master, header.master_seed
        ));
    }
    if let Some(dt) = derived_tag {
        if dt != header.tag_seed {
            return Err(format!(
                "tag_seed mismatch under domain {:?}: derived 0x{:016x}, header has 0x{:016x}",
                tag_domain.unwrap(),
                dt,
                header.tag_seed
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
