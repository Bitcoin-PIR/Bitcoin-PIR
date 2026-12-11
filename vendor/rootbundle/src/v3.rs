use sha2::{Digest, Sha256};

pub const PARAMS_HASH_V3_DOMAIN: &[u8] = b"BPIR_BUILD_PARAMS_V3\0";

/// Rootbundle-local encoding of the DB V3 build parameters. Kept separate
/// from V1/V2 so all historical golden encodings remain unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildParamsV3 {
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub onion_entry_size: u32,
    pub onion_total_packed_entries: u32,
    pub onion_index_bins_per_table: u32,
    pub onion_chunk_bins_per_table: u32,
}

impl BuildParamsV3 {
    /// Same argument order as [`crate::BuildParamsV2::current_snapshot`].
    pub fn current(
        index_bins_per_table: u32,
        chunk_bins_per_table: u32,
        onion_entry_size: u32,
        onion_total_packed_entries: u32,
        onion_index_bins_per_table: u32,
        onion_chunk_bins_per_table: u32,
    ) -> Self {
        Self {
            index_bins_per_table,
            chunk_bins_per_table,
            onion_entry_size,
            onion_total_packed_entries,
            onion_index_bins_per_table,
            onion_chunk_bins_per_table,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(102);
        put_u16(&mut out, 3);
        // Flat UTXO record, script key, txid, INDEX record, chunk, chunks
        // per unit, tag, Onion INDEX record.
        for n in [80u16, 32, 32, 37, 40, 1, 8, 39] {
            put_u16(&mut out, n);
        }
        encode_table(&mut out, 75, self.index_bins_per_table, 4, 13, true);
        encode_table(&mut out, 80, self.chunk_bins_per_table, 3, 44, false);
        put_u32(&mut out, self.onion_entry_size);
        // An Onion bin ends in 8 levels of binary Merkle siblings; the slots
        // fill what is left.
        let slots = (self.onion_entry_size.saturating_sub(8 * 32) / 15) as u16;
        // The V2 trailer order: record size, slot size, slots per bin, CHUNK
        // groups, bucket Merkle arity, Merkle hash size; then the Onion
        // Merkle sibling levels stored in each bin, and the Onion Merkle arity.
        for n in [39u16, 15, slots, 80, 8, 32, 8, 2] {
            put_u16(&mut out, n);
        }
        put_u32(&mut out, self.onion_total_packed_entries);
        put_u32(&mut out, self.onion_index_bins_per_table);
        put_u32(&mut out, self.onion_chunk_bins_per_table);
        out
    }

    pub fn params_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(PARAMS_HASH_V3_DOMAIN);
        h.update(self.encode());
        h.finalize().into()
    }
}

fn encode_table(out: &mut Vec<u8>, k: u16, bins: u32, slots: u16, slot_size: u16, tag: bool) {
    put_u16(out, k);
    put_u16(out, 3);
    put_u32(out, bins);
    put_u16(out, slots);
    put_u16(out, 2);
    put_u16(out, slot_size);
    out.push(super::compute_dpf_n(bins));
    let magic = if k == 75 {
        0xBA7C_C000_C000_0004u64
    } else {
        0xBA7C_C000_C000_0002u64
    };
    out.extend_from_slice(&magic.to_le_bytes());
    put_u16(out, if k == 75 { 40 } else { 32 });
    out.push(u8::from(tag));
}

fn put_u16(out: &mut Vec<u8>, n: u16) {
    out.extend_from_slice(&n.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_le_bytes());
}
