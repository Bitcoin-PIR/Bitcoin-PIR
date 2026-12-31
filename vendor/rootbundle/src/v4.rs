use sha2::{Digest, Sha256};

pub const PARAMS_HASH_V4_DOMAIN: &[u8] = b"BPIR_BUILD_PARAMS_V4\0";

/// Rootbundle-local encoding of the DB V4 build parameters (OnionPIR-only,
/// 32-byte SHA-256 script keys, 8-byte keyed tags, 8-level in-bin binary
/// Merkle paths). Kept separate from V1/V2 so historical golden encodings
/// remain unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildParamsV4 {
    pub onion_entry_size: u32,
    pub onion_total_packed_entries: u32,
    pub onion_index_bins_per_table: u32,
    pub onion_chunk_bins_per_table: u32,
}

impl BuildParamsV4 {
    pub fn current(
        onion_entry_size: u32,
        onion_total_packed_entries: u32,
        onion_index_bins_per_table: u32,
        onion_chunk_bins_per_table: u32,
    ) -> Self {
        Self {
            onion_entry_size,
            onion_total_packed_entries,
            onion_index_bins_per_table,
            onion_chunk_bins_per_table,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        put_u16(&mut out, 4);
        // Flat UTXO record, script key, txid, INDEX record, chunk, chunks
        // per unit, tag, Onion INDEX record.
        for n in [80u16, 32, 32, 37, 40, 1, 8, 39] {
            put_u16(&mut out, n);
        }
        put_u32(&mut out, self.onion_entry_size);
        // An Onion bin ends in 8 levels of binary Merkle siblings; the slots
        // fill what is left.
        let slots = (self.onion_entry_size.saturating_sub(8 * 32) / 15) as u16;
        // INDEX groups, CHUNK groups, index slot size, index slots per bin,
        // Merkle hash bytes, in-bin Merkle levels, Merkle arity.
        for n in [75u16, 80, 15, slots, 32, 8, 2] {
            put_u16(&mut out, n);
        }
        put_u32(&mut out, self.onion_total_packed_entries);
        put_u32(&mut out, self.onion_index_bins_per_table);
        put_u32(&mut out, self.onion_chunk_bins_per_table);
        debug_assert_eq!(out.len(), 48);
        out
    }

    pub fn params_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(PARAMS_HASH_V4_DOMAIN);
        h.update(self.encode());
        h.finalize().into()
    }
}

fn put_u16(out: &mut Vec<u8>, n: u16) {
    out.extend_from_slice(&n.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_le_bytes());
}
