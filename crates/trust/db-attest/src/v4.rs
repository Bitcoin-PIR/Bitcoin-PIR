use super::*;

pub const EVIDENCE_V4_DOMAIN: &[u8] = b"BitcoinPIR/attested-builder/build-evidence/v4\0";
pub const REPORT_DATA_V4_DOMAIN: &[u8] =
    b"BitcoinPIR/attested-builder/build-evidence/report-data/v4\0";
pub const PARAMS_HASH_V4_DOMAIN: &[u8] = b"BPIR_BUILD_PARAMS_V4\0";

/// Canonical DB V4 build geometry (OnionPIR-only, 32-byte script key,
/// 8-byte keyed tag, 8-level in-bin binary Merkle paths).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildParamsV4 {
    pub utxo_entry_bytes: u16,
    pub script_hash_bytes: u16,
    pub index_record_bytes: u16,
    pub tag_bytes: u16,
    pub onion_index_record_bytes: u16,
    pub onion: OnionQueryLayoutV2,
}

impl BuildParamsV4 {
    pub fn current(onion: OnionQueryLayoutV2) -> Self {
        Self {
            utxo_entry_bytes: 80,
            script_hash_bytes: 32,
            index_record_bytes: 37,
            tag_bytes: 8,
            onion_index_record_bytes: 39,
            onion,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.utxo_entry_bytes != 80
            || self.script_hash_bytes != 32
            || self.index_record_bytes != 37
            || self.tag_bytes != 8
            || self.onion_index_record_bytes != 39
            || self.onion.in_bin_merkle_levels != ONION_V3_IN_BIN_MERKLE_LEVELS
        {
            return Err(DbAttestError::Malformed("invalid DB V4 layout constants"));
        }
        self.onion.validate()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        put_u16(&mut out, 4);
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
        put_u32(&mut out, self.onion.entry_size);
        for n in [
            self.onion.index_k,
            self.onion.chunk_k,
            self.onion.index_slot_size,
            self.onion.index_slots_per_bin,
            self.onion.merkle_hash_bytes,
            self.onion.in_bin_merkle_levels,
            self.onion.merkle_arity,
        ] {
            put_u16(&mut out, n);
        }
        put_u32(&mut out, self.onion.total_packed_entries);
        put_u32(&mut out, self.onion.index_bins_per_table);
        put_u32(&mut out, self.onion.chunk_bins_per_table);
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
