use super::*;

pub const EVIDENCE_V3_DOMAIN: &[u8] = b"BitcoinPIR/attested-builder/build-evidence/v3\0";
pub const REPORT_DATA_V3_DOMAIN: &[u8] =
    b"BitcoinPIR/attested-builder/build-evidence/report-data/v3\0";
pub const PARAMS_HASH_V3_DOMAIN: &[u8] = b"BPIR_BUILD_PARAMS_V3\0";

/// Canonical DB V3 build geometry (32-byte script key, 8-byte keyed tag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildParamsV3 {
    pub utxo_entry_bytes: u16,
    pub script_hash_bytes: u16,
    pub index_record_bytes: u16,
    pub tag_bytes: u16,
    pub index_slot_bytes: u16,
    pub onion_index_record_bytes: u16,
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub onion: OnionQueryLayoutV2,
}

impl BuildParamsV3 {
    /// Current DB V3 constants around the DPF/Harmony bin counts and the
    /// typed Onion layout. The Onion tables have their own bin counts.
    pub fn current(
        index_bins_per_table: u32,
        chunk_bins_per_table: u32,
        onion: OnionQueryLayoutV2,
    ) -> Self {
        Self {
            utxo_entry_bytes: 80,
            script_hash_bytes: 32,
            index_record_bytes: 37,
            tag_bytes: 8,
            index_slot_bytes: 13,
            onion_index_record_bytes: 39,
            index_bins_per_table,
            chunk_bins_per_table,
            onion,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.utxo_entry_bytes != 80
            || self.script_hash_bytes != 32
            || self.index_record_bytes != 37
            || self.tag_bytes != 8
            || self.index_slot_bytes != 13
            || self.onion_index_record_bytes != 39
            || self.onion.in_bin_merkle_levels != ONION_V3_IN_BIN_MERKLE_LEVELS
        {
            return Err(DbAttestError::Malformed("invalid DB V3 layout constants"));
        }
        self.onion.validate()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(102);
        put_u16(&mut out, 3);
        for n in [
            self.utxo_entry_bytes,
            self.script_hash_bytes,
            32,
            self.index_record_bytes,
            40,
            1,
            self.tag_bytes,
            self.onion_index_record_bytes,
        ] {
            put_u16(&mut out, n);
        }
        encode_table_params(
            &mut out,
            75,
            3,
            self.index_bins_per_table,
            4,
            2,
            self.index_slot_bytes,
            true,
        );
        encode_table_params(&mut out, 80, 3, self.chunk_bins_per_table, 3, 2, 44, false);
        put_u32(&mut out, self.onion.entry_size);
        for n in [
            self.onion_index_record_bytes,
            self.onion.index_slot_size,
            self.onion.index_slots_per_bin,
            self.onion.chunk_k,
            // Bucket Merkle arity, in the slot it has in V2.
            8,
            self.onion.merkle_hash_bytes,
            // The Onion Merkle trees: sibling levels stored in each bin, and
            // the arity.
            self.onion.in_bin_merkle_levels,
            self.onion.merkle_arity,
        ] {
            put_u16(&mut out, n);
        }
        put_u32(&mut out, self.onion.total_packed_entries);
        put_u32(&mut out, self.onion.index_bins_per_table);
        put_u32(&mut out, self.onion.chunk_bins_per_table);
        out
    }

    pub fn params_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(PARAMS_HASH_V3_DOMAIN);
        h.update(self.encode());
        h.finalize().into()
    }
}
