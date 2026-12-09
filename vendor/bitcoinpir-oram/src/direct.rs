//! Direct-entry BitcoinPIR ORAM layouts.
//!
//! The existing [`crate::cuckoo`] module wraps the DPF/Harmony PBC-expanded
//! cuckoo files. This module is the smaller ORAM-native layout: one global
//! INDEX dictionary over script hashes, and one packed CHUNK array addressed
//! directly by chunk id.

use crate::{
    ct, CircuitOram, Error, OramBlock, OramParams, PathPageStore, Result, TrustedBlockSource,
    AEAD_OVERHEAD,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt, fs,
    path::{Path, PathBuf},
};

/// Direct input INDEX file produced by the BitcoinPIR chunk builder.
pub const DIRECT_INDEX_INPUT_FILE: &str = "utxo_chunks_index_nodust.bin";
/// Direct input CHUNK file produced by the BitcoinPIR chunk builder.
pub const DIRECT_CHUNKS_INPUT_FILE: &str = "utxo_chunks_nodust.bin";

/// HASH160 script hash bytes.
pub const DIRECT_SCRIPT_HASH_SIZE: usize = 20;
pub const DIRECT_SCRIPT_HASH_V3_SIZE: usize = 32;
pub const DIRECT_INDEX_INPUT_RECORD_V3_SIZE: usize = DIRECT_SCRIPT_HASH_V3_SIZE + 4 + 1;
pub const DIRECT_INDEX_SLOT_V3_SIZE: usize = 1 + DIRECT_INDEX_INPUT_RECORD_V3_SIZE;
/// Intermediate INDEX record: `[20B script_hash][4B start_chunk_id][1B num_chunks]`.
pub const DIRECT_INDEX_INPUT_RECORD_SIZE: usize = DIRECT_SCRIPT_HASH_SIZE + 4 + 1;
/// Direct INDEX ORAM slot: `[1B occupied][20B script_hash][4B start_chunk_id][1B num_chunks]`.
pub const DIRECT_INDEX_SLOT_SIZE: usize = 1 + DIRECT_INDEX_INPUT_RECORD_SIZE;
/// Direct CHUNK record bytes.
pub const DIRECT_CHUNK_RECORD_SIZE: usize = 40;

/// Default slots per direct INDEX cuckoo bin.
pub const DIRECT_INDEX_DEFAULT_SLOTS_PER_BIN: usize = 4;
/// Default number of direct INDEX cuckoo hash functions.
pub const DIRECT_INDEX_DEFAULT_HASH_FNS: usize = 2;
/// Default direct INDEX load factor.
pub const DIRECT_INDEX_DEFAULT_LOAD_FACTOR: f64 = 0.95;
/// Deterministic seed used when the caller does not supply a direct INDEX seed.
pub const DIRECT_INDEX_DEFAULT_SEED: u64 = 0x6f72_616d_6469_7231;

const DIRECT_METADATA_VERSION_V1: u32 = 1;
const DIRECT_METADATA_VERSION_V2: u32 = 2;
const DIRECT_METADATA_VERSION_V3: u32 = 3;
/// Canonical digest domain for the exact attested DB/direct-source binding.
pub const DIRECT_ORAM_DATASET_BINDING_V1_DOMAIN: &[u8] =
    b"BitcoinPIR/direct-oram/dataset-binding/v1\0";
pub const DIRECT_ORAM_DATASET_BINDING_V2_DOMAIN: &[u8] =
    b"BitcoinPIR/direct-oram/dataset-binding/v2\0";
const EMPTY_SLOT: u32 = u32::MAX;
const CUCKOO_KEY_MIX: u64 = 0x517c_c1b7_2722_0a95;
const GOLDEN_RATIO: u64 = 0x9e37_79b9_7f4a_7c15;
const DIRECT_CUCKOO_MAX_KICKS: usize = 10_000;

/// Direct ORAM table level.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DirectLevel {
    /// Global script-hash dictionary.
    Index,
    /// Direct chunk-id array.
    Chunk,
}

impl DirectLevel {
    /// Human-readable lowercase label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Chunk => "chunk",
        }
    }
}

impl fmt::Display for DirectLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Parsed source-table metadata for a direct ORAM build.
#[derive(Clone, Debug)]
pub struct DirectTableInfo {
    /// INDEX or CHUNK.
    pub level: DirectLevel,
    /// Script-key width (20 for DB V2, 32 for DB V3 INDEX and its CHUNK pair).
    pub script_hash_len: usize,
    /// Source file path.
    pub path: PathBuf,
    /// Source file bytes.
    pub file_bytes: u64,
    /// Input records: INDEX records or CHUNK records.
    pub records: usize,
    /// Direct INDEX slots per bin. Always 1 for CHUNK.
    pub slots_per_bin: usize,
    /// Direct INDEX cuckoo hash functions. Always 0 for CHUNK.
    pub hash_fns: usize,
    /// Direct INDEX load factor. Always 1.0 for CHUNK.
    pub load_factor: f64,
    /// Direct INDEX hash seed. Always 0 for CHUNK.
    pub seed: u64,
    /// Addressable direct items before ORAM packing: INDEX bins or CHUNK records.
    pub total_items: usize,
    /// Bytes per addressable direct item: INDEX bin bytes or CHUNK bytes.
    pub item_size: usize,
}

/// Exact, fixed-width binding between an attested server DB manifest and the
/// two source tables used to build a Direct ORAM image pair.
///
/// This deliberately excludes filesystem paths and ORAM tuning parameters.
/// Paths are not stable identities, while pack/bucket/cache parameters may
/// vary without changing the logical dataset. The INDEX layout is included
/// because it determines the dictionary coordinates used at query time.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DirectOramDatasetBindingV1 {
    pub server_db_manifest_sha256: [u8; 32],
    pub index_sha256: [u8; 32],
    pub index_bytes: u64,
    pub index_records: u64,
    pub chunk_sha256: [u8; 32],
    pub chunk_bytes: u64,
    pub chunk_records: u64,
    pub index_slots_per_bin: u32,
    pub index_hash_fns: u32,
    pub index_load_factor_ppb: u32,
    pub index_seed: u64,
}

/// DB V3 dataset binding: the same source identity plus an explicit 32-byte key.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DirectOramDatasetBindingV2 {
    pub server_db_manifest_sha256: [u8; 32],
    pub index_sha256: [u8; 32],
    pub index_bytes: u64,
    pub index_records: u64,
    pub chunk_sha256: [u8; 32],
    pub chunk_bytes: u64,
    pub chunk_records: u64,
    pub index_slots_per_bin: u32,
    pub index_hash_fns: u32,
    pub index_load_factor_ppb: u32,
    pub index_seed: u64,
    pub script_hash_len: u32,
}

impl DirectOramDatasetBindingV1 {
    /// Canonical fixed-width encoding. All integers are little-endian and no
    /// platform-sized integer or string is admitted.
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DIRECT_ORAM_DATASET_BINDING_V1_DOMAIN.len() + 148);
        out.extend_from_slice(DIRECT_ORAM_DATASET_BINDING_V1_DOMAIN);
        out.extend_from_slice(&self.server_db_manifest_sha256);
        out.extend_from_slice(&self.index_sha256);
        out.extend_from_slice(&self.index_bytes.to_le_bytes());
        out.extend_from_slice(&self.index_records.to_le_bytes());
        out.extend_from_slice(&self.chunk_sha256);
        out.extend_from_slice(&self.chunk_bytes.to_le_bytes());
        out.extend_from_slice(&self.chunk_records.to_le_bytes());
        out.extend_from_slice(&self.index_slots_per_bin.to_le_bytes());
        out.extend_from_slice(&self.index_hash_fns.to_le_bytes());
        out.extend_from_slice(&self.index_load_factor_ppb.to_le_bytes());
        out.extend_from_slice(&self.index_seed.to_le_bytes());
        out
    }

    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode_canonical()).into()
    }

    pub fn validate(&self) -> Result<()> {
        if self.server_db_manifest_sha256 == [0; 32]
            || self.index_sha256 == [0; 32]
            || self.chunk_sha256 == [0; 32]
        {
            return Err(Error::InvalidInput(
                "direct dataset binding contains an all-zero digest".into(),
            ));
        }
        if self.index_bytes
            != self
                .index_records
                .checked_mul(DIRECT_INDEX_INPUT_RECORD_SIZE as u64)
                .ok_or_else(|| Error::InvalidInput("direct index byte count overflow".into()))?
        {
            return Err(Error::InvalidInput(
                "direct dataset binding index bytes/records mismatch".into(),
            ));
        }
        if self.chunk_bytes
            != self
                .chunk_records
                .checked_mul(DIRECT_CHUNK_RECORD_SIZE as u64)
                .ok_or_else(|| Error::InvalidInput("direct chunk byte count overflow".into()))?
        {
            return Err(Error::InvalidInput(
                "direct dataset binding chunk bytes/records mismatch".into(),
            ));
        }
        if self.index_slots_per_bin == 0
            || self.index_hash_fns == 0
            || self.index_load_factor_ppb == 0
            || self.index_load_factor_ppb >= 1_000_000_000
        {
            return Err(Error::InvalidInput(
                "direct dataset binding has invalid INDEX layout".into(),
            ));
        }
        Ok(())
    }
}

impl DirectOramDatasetBindingV2 {
    pub fn encode_canonical(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DIRECT_ORAM_DATASET_BINDING_V2_DOMAIN.len() + 152);
        out.extend_from_slice(DIRECT_ORAM_DATASET_BINDING_V2_DOMAIN);
        out.extend_from_slice(&self.server_db_manifest_sha256);
        out.extend_from_slice(&self.index_sha256);
        out.extend_from_slice(&self.index_bytes.to_le_bytes());
        out.extend_from_slice(&self.index_records.to_le_bytes());
        out.extend_from_slice(&self.chunk_sha256);
        out.extend_from_slice(&self.chunk_bytes.to_le_bytes());
        out.extend_from_slice(&self.chunk_records.to_le_bytes());
        out.extend_from_slice(&self.index_slots_per_bin.to_le_bytes());
        out.extend_from_slice(&self.index_hash_fns.to_le_bytes());
        out.extend_from_slice(&self.index_load_factor_ppb.to_le_bytes());
        out.extend_from_slice(&self.index_seed.to_le_bytes());
        out.extend_from_slice(&self.script_hash_len.to_le_bytes());
        out
    }

    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode_canonical()).into()
    }

    pub fn validate(&self) -> Result<()> {
        if self.script_hash_len != DIRECT_SCRIPT_HASH_V3_SIZE as u32 {
            return Err(Error::InvalidInput(
                "direct V2 dataset binding requires 32-byte script keys".into(),
            ));
        }
        if self.server_db_manifest_sha256 == [0; 32]
            || self.index_sha256 == [0; 32]
            || self.chunk_sha256 == [0; 32]
        {
            return Err(Error::InvalidInput(
                "direct dataset binding contains an all-zero digest".into(),
            ));
        }
        if self.index_bytes
            != self
                .index_records
                .checked_mul(DIRECT_INDEX_INPUT_RECORD_V3_SIZE as u64)
                .ok_or_else(|| Error::InvalidInput("direct index byte count overflow".into()))?
        {
            return Err(Error::InvalidInput(
                "direct V2 dataset binding index bytes/records mismatch".into(),
            ));
        }
        if self.chunk_bytes
            != self
                .chunk_records
                .checked_mul(DIRECT_CHUNK_RECORD_SIZE as u64)
                .ok_or_else(|| Error::InvalidInput("direct chunk byte count overflow".into()))?
        {
            return Err(Error::InvalidInput(
                "direct dataset binding chunk bytes/records mismatch".into(),
            ));
        }
        if self.index_slots_per_bin == 0
            || self.index_hash_fns == 0
            || self.index_load_factor_ppb == 0
            || self.index_load_factor_ppb >= 1_000_000_000
        {
            return Err(Error::InvalidInput(
                "direct dataset binding has invalid INDEX layout".into(),
            ));
        }
        Ok(())
    }
}

impl DirectTableInfo {
    /// Parse direct INDEX source metadata.
    pub fn from_index_file(
        path: impl AsRef<Path>,
        slots_per_bin: usize,
        hash_fns: usize,
        load_factor: f64,
        seed: u64,
    ) -> Result<Self> {
        Self::from_index_file_with_key_len(
            path,
            slots_per_bin,
            hash_fns,
            load_factor,
            seed,
            DIRECT_SCRIPT_HASH_SIZE,
        )
    }

    /// Parse a DB V3 direct INDEX source with 32-byte keys and 37-byte records.
    pub fn from_index_file_v3(
        path: impl AsRef<Path>,
        slots_per_bin: usize,
        hash_fns: usize,
        load_factor: f64,
        seed: u64,
    ) -> Result<Self> {
        Self::from_index_file_with_key_len(
            path,
            slots_per_bin,
            hash_fns,
            load_factor,
            seed,
            DIRECT_SCRIPT_HASH_V3_SIZE,
        )
    }

    fn from_index_file_with_key_len(
        path: impl AsRef<Path>,
        slots_per_bin: usize,
        hash_fns: usize,
        load_factor: f64,
        seed: u64,
        script_hash_len: usize,
    ) -> Result<Self> {
        if slots_per_bin == 0 {
            return Err(Error::InvalidInput("slots_per_bin must be > 0".into()));
        }
        if hash_fns == 0 {
            return Err(Error::InvalidInput("hash_fns must be > 0".into()));
        }
        if !(load_factor > 0.0 && load_factor < 1.0) {
            return Err(Error::InvalidInput(
                "load_factor must be greater than 0 and less than 1".into(),
            ));
        }

        let path = path.as_ref();
        let file_bytes = fs::metadata(path)?.len();
        let record_size = script_hash_len + 5;
        if !(file_bytes as usize).is_multiple_of(record_size) {
            return Err(Error::InvalidInput(format!(
                "direct index file {} has {} bytes, not a multiple of {}",
                path.display(),
                file_bytes,
                record_size
            )));
        }
        let records = file_bytes as usize / record_size;
        let total_items = compute_direct_index_bins(records, slots_per_bin, load_factor)?;

        Ok(Self {
            level: DirectLevel::Index,
            script_hash_len,
            path: path.to_path_buf(),
            file_bytes,
            records,
            slots_per_bin,
            hash_fns,
            load_factor,
            seed,
            total_items,
            item_size: slots_per_bin * (record_size + 1),
        })
    }

    /// Parse direct CHUNK source metadata.
    pub fn from_chunks_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_chunks_file_with_key_len(path, DIRECT_SCRIPT_HASH_SIZE)
    }

    pub fn from_chunks_file_v3(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_chunks_file_with_key_len(path, DIRECT_SCRIPT_HASH_V3_SIZE)
    }

    fn from_chunks_file_with_key_len(
        path: impl AsRef<Path>,
        script_hash_len: usize,
    ) -> Result<Self> {
        let path = path.as_ref();
        let file_bytes = fs::metadata(path)?.len();
        if !(file_bytes as usize).is_multiple_of(DIRECT_CHUNK_RECORD_SIZE) {
            return Err(Error::InvalidInput(format!(
                "direct chunks file {} has {} bytes, not a multiple of {}",
                path.display(),
                file_bytes,
                DIRECT_CHUNK_RECORD_SIZE
            )));
        }
        let records = file_bytes as usize / DIRECT_CHUNK_RECORD_SIZE;
        Ok(Self {
            level: DirectLevel::Chunk,
            script_hash_len,
            path: path.to_path_buf(),
            file_bytes,
            records,
            slots_per_bin: 1,
            hash_fns: 0,
            load_factor: 1.0,
            seed: 0,
            total_items: records,
            item_size: DIRECT_CHUNK_RECORD_SIZE,
        })
    }

    /// Fixed direct item bytes.
    pub const fn item_size(&self) -> usize {
        self.item_size
    }

    /// Number of direct items packed by the ORAM source.
    pub const fn total_items(&self) -> usize {
        self.total_items
    }
}

fn default_direct_script_hash_len() -> usize {
    DIRECT_SCRIPT_HASH_SIZE
}

fn direct_script_hash_is_v2(script_hash_len: &usize) -> bool {
    *script_hash_len == DIRECT_SCRIPT_HASH_SIZE
}

/// Metadata persisted next to a direct ORAM image.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DirectTableMetadata {
    /// Format version.
    pub version: u32,
    /// INDEX or CHUNK.
    pub level: DirectLevel,
    #[serde(
        default = "default_direct_script_hash_len",
        skip_serializing_if = "direct_script_hash_is_v2"
    )]
    pub script_hash_len: usize,
    /// Source path used at build time.
    pub source_path: PathBuf,
    /// Source file bytes used at build time.
    pub source_file_bytes: u64,
    /// Input records: INDEX records or CHUNK records.
    pub source_records: usize,
    /// Addressable direct items before ORAM packing.
    pub total_items: usize,
    /// Bytes per addressable direct item.
    pub item_size: usize,
    /// Direct items packed into one ORAM logical block.
    pub items_per_block: usize,
    /// Direct INDEX slots per bin. Always 1 for CHUNK.
    pub slots_per_bin: usize,
    /// Direct INDEX cuckoo hash functions. Always 0 for CHUNK.
    pub hash_fns: usize,
    /// Direct INDEX load factor, in parts per billion. Always 1e9 for CHUNK.
    pub load_factor_ppb: u32,
    /// Direct INDEX hash seed. Always 0 for CHUNK.
    pub seed: u64,
    /// ORAM logical block count.
    pub logical_blocks: usize,
    /// ORAM payload bytes per logical block.
    pub block_payload_bytes: usize,
    /// Present only in source-bound metadata v2. INDEX and CHUNK metadata for
    /// one database must contain byte-identical bindings.
    pub dataset_binding: Option<DirectOramDatasetBindingV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset_binding_v2: Option<DirectOramDatasetBindingV2>,
}

/// Exact legacy bincode shape. `DirectTableMetadata::load` decodes it only so
/// runtime code can reject old unbound images with a precise fail-closed error.
#[derive(Deserialize, Serialize)]
struct DirectTableMetadataV1 {
    version: u32,
    level: DirectLevel,
    source_path: PathBuf,
    source_file_bytes: u64,
    source_records: usize,
    total_items: usize,
    item_size: usize,
    items_per_block: usize,
    slots_per_bin: usize,
    hash_fns: usize,
    load_factor_ppb: u32,
    seed: u64,
    logical_blocks: usize,
    block_payload_bytes: usize,
}

/// Exact pre-schema-field V2 bincode shape, accepted for historical images.
#[derive(Deserialize, Serialize)]
struct DirectTableMetadataV2Legacy {
    version: u32,
    level: DirectLevel,
    source_path: PathBuf,
    source_file_bytes: u64,
    source_records: usize,
    total_items: usize,
    item_size: usize,
    items_per_block: usize,
    slots_per_bin: usize,
    hash_fns: usize,
    load_factor_ppb: u32,
    seed: u64,
    logical_blocks: usize,
    block_payload_bytes: usize,
    dataset_binding: Option<DirectOramDatasetBindingV1>,
}

impl From<DirectTableMetadataV2Legacy> for DirectTableMetadata {
    fn from(old: DirectTableMetadataV2Legacy) -> Self {
        Self {
            version: old.version,
            level: old.level,
            script_hash_len: DIRECT_SCRIPT_HASH_SIZE,
            source_path: old.source_path,
            source_file_bytes: old.source_file_bytes,
            source_records: old.source_records,
            total_items: old.total_items,
            item_size: old.item_size,
            items_per_block: old.items_per_block,
            slots_per_bin: old.slots_per_bin,
            hash_fns: old.hash_fns,
            load_factor_ppb: old.load_factor_ppb,
            seed: old.seed,
            logical_blocks: old.logical_blocks,
            block_payload_bytes: old.block_payload_bytes,
            dataset_binding: old.dataset_binding,
            dataset_binding_v2: None,
        }
    }
}

/// Exact DB V3 bincode shape. Every field is always written: bincode is not
/// self-describing, so a field skipped on write (an absent dataset binding)
/// cannot be read back. V1 and V2 keep their historical shapes above.
#[derive(Deserialize, Serialize)]
struct DirectTableMetadataV3Wire {
    version: u32,
    level: DirectLevel,
    script_hash_len: usize,
    source_path: PathBuf,
    source_file_bytes: u64,
    source_records: usize,
    total_items: usize,
    item_size: usize,
    items_per_block: usize,
    slots_per_bin: usize,
    hash_fns: usize,
    load_factor_ppb: u32,
    seed: u64,
    logical_blocks: usize,
    block_payload_bytes: usize,
    dataset_binding: Option<DirectOramDatasetBindingV1>,
    dataset_binding_v2: Option<DirectOramDatasetBindingV2>,
}

impl From<DirectTableMetadata> for DirectTableMetadataV3Wire {
    fn from(m: DirectTableMetadata) -> Self {
        Self {
            version: m.version,
            level: m.level,
            script_hash_len: m.script_hash_len,
            source_path: m.source_path,
            source_file_bytes: m.source_file_bytes,
            source_records: m.source_records,
            total_items: m.total_items,
            item_size: m.item_size,
            items_per_block: m.items_per_block,
            slots_per_bin: m.slots_per_bin,
            hash_fns: m.hash_fns,
            load_factor_ppb: m.load_factor_ppb,
            seed: m.seed,
            logical_blocks: m.logical_blocks,
            block_payload_bytes: m.block_payload_bytes,
            dataset_binding: m.dataset_binding,
            dataset_binding_v2: m.dataset_binding_v2,
        }
    }
}

impl From<DirectTableMetadataV3Wire> for DirectTableMetadata {
    fn from(w: DirectTableMetadataV3Wire) -> Self {
        Self {
            version: w.version,
            level: w.level,
            script_hash_len: w.script_hash_len,
            source_path: w.source_path,
            source_file_bytes: w.source_file_bytes,
            source_records: w.source_records,
            total_items: w.total_items,
            item_size: w.item_size,
            items_per_block: w.items_per_block,
            slots_per_bin: w.slots_per_bin,
            hash_fns: w.hash_fns,
            load_factor_ppb: w.load_factor_ppb,
            seed: w.seed,
            logical_blocks: w.logical_blocks,
            block_payload_bytes: w.block_payload_bytes,
            dataset_binding: w.dataset_binding,
            dataset_binding_v2: w.dataset_binding_v2,
        }
    }
}

impl DirectTableMetadata {
    /// Build persisted metadata from source metadata and an ORAM pack factor.
    pub fn from_info(info: &DirectTableInfo, items_per_block: usize) -> Result<Self> {
        if items_per_block == 0 {
            return Err(Error::InvalidInput("items_per_block must be > 0".into()));
        }
        let logical_blocks = info.total_items.div_ceil(items_per_block);
        let block_payload_bytes = info.item_size * items_per_block;
        Ok(Self {
            version: if info.script_hash_len == DIRECT_SCRIPT_HASH_V3_SIZE {
                DIRECT_METADATA_VERSION_V3
            } else {
                DIRECT_METADATA_VERSION_V1
            },
            level: info.level,
            script_hash_len: info.script_hash_len,
            source_path: info.path.clone(),
            source_file_bytes: info.file_bytes,
            source_records: info.records,
            total_items: info.total_items,
            item_size: info.item_size,
            items_per_block,
            slots_per_bin: info.slots_per_bin,
            hash_fns: info.hash_fns,
            load_factor_ppb: (info.load_factor * 1_000_000_000.0).round() as u32,
            seed: info.seed,
            logical_blocks,
            block_payload_bytes,
            dataset_binding: None,
            dataset_binding_v2: None,
        })
    }

    /// Upgrade metadata to the source-bound v2 format.
    pub fn bind_dataset(mut self, binding: DirectOramDatasetBindingV1) -> Result<Self> {
        binding.validate()?;
        if self.script_hash_len != DIRECT_SCRIPT_HASH_SIZE {
            return Err(Error::InvalidInput(
                "V1 dataset binding requires a 20-byte-key Direct ORAM image".into(),
            ));
        }
        self.version = DIRECT_METADATA_VERSION_V2;
        self.dataset_binding = Some(binding);
        self.validate()?;
        Ok(self)
    }

    pub fn bind_dataset_v2(mut self, binding: DirectOramDatasetBindingV2) -> Result<Self> {
        binding.validate()?;
        if self.script_hash_len != DIRECT_SCRIPT_HASH_V3_SIZE {
            return Err(Error::InvalidInput(
                "V2 dataset binding requires a 32-byte-key Direct ORAM image".into(),
            ));
        }
        self.version = DIRECT_METADATA_VERSION_V3;
        self.dataset_binding = None;
        self.dataset_binding_v2 = Some(binding);
        self.validate()?;
        Ok(self)
    }

    pub fn require_dataset_binding_v2(&self) -> Result<&DirectOramDatasetBindingV2> {
        if self.version != DIRECT_METADATA_VERSION_V3 {
            return Err(Error::InvalidInput(format!(
                "direct metadata version {} is not V3 dataset-bound",
                self.version
            )));
        }
        self.dataset_binding_v2.as_ref().ok_or_else(|| {
            Error::InvalidInput("direct metadata v3 is missing its dataset binding".into())
        })
    }

    pub fn require_dataset_binding(&self) -> Result<&DirectOramDatasetBindingV1> {
        if self.version != DIRECT_METADATA_VERSION_V2 {
            return Err(Error::InvalidInput(format!(
                "direct metadata version {} is legacy and not dataset-bound",
                self.version
            )));
        }
        self.dataset_binding.as_ref().ok_or_else(|| {
            Error::InvalidInput("direct metadata v2 is missing its dataset binding".into())
        })
    }

    /// Save direct metadata.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
        let bytes = if self.version == DIRECT_METADATA_VERSION_V3 {
            bincode::serialize(&DirectTableMetadataV3Wire::from(self.clone()))?
        } else {
            bincode::serialize(self)?
        };
        fs::write(path, bytes)?;
        Ok(())
    }

    /// Load direct metadata.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = fs::read(path)?;
        if bytes.len() < 4 {
            return Err(Error::InvalidInput("truncated direct metadata".into()));
        }
        let version = u32::from_le_bytes(bytes[..4].try_into().expect("four-byte prefix"));
        let metadata: Self = match version {
            DIRECT_METADATA_VERSION_V1 => {
                let old: DirectTableMetadataV1 = bincode::deserialize(&bytes)?;
                Self {
                    version: old.version,
                    level: old.level,
                    script_hash_len: DIRECT_SCRIPT_HASH_SIZE,
                    source_path: old.source_path,
                    source_file_bytes: old.source_file_bytes,
                    source_records: old.source_records,
                    total_items: old.total_items,
                    item_size: old.item_size,
                    items_per_block: old.items_per_block,
                    slots_per_bin: old.slots_per_bin,
                    hash_fns: old.hash_fns,
                    load_factor_ppb: old.load_factor_ppb,
                    seed: old.seed,
                    logical_blocks: old.logical_blocks,
                    block_payload_bytes: old.block_payload_bytes,
                    dataset_binding: None,
                    dataset_binding_v2: None,
                }
            }
            DIRECT_METADATA_VERSION_V2 => {
                match bincode::deserialize::<DirectTableMetadataV2Legacy>(&bytes) {
                    Ok(old) => old.into(),
                    Err(_) => bincode::deserialize(&bytes)?,
                }
            }
            DIRECT_METADATA_VERSION_V3 => {
                bincode::deserialize::<DirectTableMetadataV3Wire>(&bytes)?.into()
            }
            other => {
                return Err(Error::InvalidInput(format!(
                    "unsupported direct metadata version {other}"
                )))
            }
        };
        metadata.validate()?;
        Ok(metadata)
    }

    /// Check metadata invariants.
    pub fn validate(&self) -> Result<()> {
        match self.version {
            DIRECT_METADATA_VERSION_V1
                if self.script_hash_len == DIRECT_SCRIPT_HASH_SIZE
                    && self.dataset_binding.is_none()
                    && self.dataset_binding_v2.is_none() => {}
            DIRECT_METADATA_VERSION_V2
                if self.script_hash_len == DIRECT_SCRIPT_HASH_SIZE
                    && self.dataset_binding_v2.is_none() =>
            {
                self.dataset_binding
                    .as_ref()
                    .ok_or_else(|| {
                        Error::InvalidInput(
                            "direct metadata v2 is missing its dataset binding".into(),
                        )
                    })?
                    .validate()?;
            }
            DIRECT_METADATA_VERSION_V3
                if self.script_hash_len == DIRECT_SCRIPT_HASH_V3_SIZE
                    && self.dataset_binding.is_none() =>
            {
                // Development images may be unbound. Production ORAM-only startup
                // separately requires require_dataset_binding_v2().
                if let Some(binding) = self.dataset_binding_v2.as_ref() {
                    binding.validate()?;
                }
            }
            _ => {
                return Err(Error::InvalidInput(format!(
                    "unsupported direct metadata version/key/binding combination: version={} key_len={}",
                    self.version, self.script_hash_len
                )));
            }
        }
        if self.items_per_block == 0 {
            return Err(Error::InvalidInput(
                "direct metadata has items_per_block=0".into(),
            ));
        }
        if self.item_size == 0 {
            return Err(Error::InvalidInput(
                "direct metadata has item_size=0".into(),
            ));
        }
        if self.logical_blocks != self.total_items.div_ceil(self.items_per_block) {
            return Err(Error::InvalidInput(
                "direct metadata logical_blocks does not match total_items/items_per_block".into(),
            ));
        }
        if self.block_payload_bytes != self.item_size * self.items_per_block {
            return Err(Error::InvalidInput(
                "direct metadata block_payload_bytes does not match item_size/items_per_block"
                    .into(),
            ));
        }
        match self.level {
            DirectLevel::Index => {
                if self.item_size != self.slots_per_bin * (self.script_hash_len + 6) {
                    return Err(Error::InvalidInput(
                        "direct index metadata item_size does not match slots_per_bin".into(),
                    ));
                }
                if self.slots_per_bin == 0 || self.hash_fns == 0 {
                    return Err(Error::InvalidInput(
                        "direct index metadata requires slots_per_bin and hash_fns".into(),
                    ));
                }
                if let Some(binding) = self.dataset_binding.as_ref() {
                    if self.source_file_bytes != binding.index_bytes
                        || u64::try_from(self.source_records).ok() != Some(binding.index_records)
                        || u32::try_from(self.slots_per_bin).ok()
                            != Some(binding.index_slots_per_bin)
                        || u32::try_from(self.hash_fns).ok() != Some(binding.index_hash_fns)
                        || self.load_factor_ppb != binding.index_load_factor_ppb
                        || self.seed != binding.index_seed
                    {
                        return Err(Error::InvalidInput(
                            "direct index metadata does not match its dataset binding".into(),
                        ));
                    }
                }
                if let Some(binding) = self.dataset_binding_v2.as_ref() {
                    if self.source_file_bytes != binding.index_bytes
                        || u64::try_from(self.source_records).ok() != Some(binding.index_records)
                        || u32::try_from(self.slots_per_bin).ok()
                            != Some(binding.index_slots_per_bin)
                        || u32::try_from(self.hash_fns).ok() != Some(binding.index_hash_fns)
                        || self.load_factor_ppb != binding.index_load_factor_ppb
                        || self.seed != binding.index_seed
                        || self.script_hash_len != binding.script_hash_len as usize
                    {
                        return Err(Error::InvalidInput(
                            "direct index metadata does not match its V2 dataset binding".into(),
                        ));
                    }
                }
            }
            DirectLevel::Chunk => {
                if self.item_size != DIRECT_CHUNK_RECORD_SIZE {
                    return Err(Error::InvalidInput(
                        "direct chunk metadata item_size does not match chunk size".into(),
                    ));
                }
                if let Some(binding) = self.dataset_binding.as_ref() {
                    if self.source_file_bytes != binding.chunk_bytes
                        || u64::try_from(self.source_records).ok() != Some(binding.chunk_records)
                    {
                        return Err(Error::InvalidInput(
                            "direct chunk metadata does not match its dataset binding".into(),
                        ));
                    }
                }
                if let Some(binding) = self.dataset_binding_v2.as_ref() {
                    if self.source_file_bytes != binding.chunk_bytes
                        || u64::try_from(self.source_records).ok() != Some(binding.chunk_records)
                        || self.script_hash_len != binding.script_hash_len as usize
                    {
                        return Err(Error::InvalidInput(
                            "direct chunk metadata does not match its V2 dataset binding".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// ORAM sizing options for direct-entry tables.
#[derive(Clone, Copy, Debug)]
pub struct DirectOramSizing {
    /// Consecutive direct items packed into one logical ORAM block.
    pub items_per_block: usize,
    /// Use `next_power_of_two(ceil(logical_blocks / leaf_divisor))` leaves.
    pub leaf_divisor: usize,
    /// Physical Circuit ORAM bucket size.
    pub bucket_size: usize,
    /// Fixed trusted stash slots.
    pub stash_capacity: usize,
    /// Public top ORAM tree levels cached in trusted memory.
    pub cache_levels: usize,
}

impl DirectOramSizing {
    /// Estimate ORAM sizes for one direct table.
    pub fn estimate(&self, table: &DirectTableInfo) -> Result<DirectOramEstimate> {
        if self.items_per_block == 0 {
            return Err(Error::InvalidParams("items_per_block must be > 0".into()));
        }
        if self.leaf_divisor == 0 {
            return Err(Error::InvalidParams("leaf_divisor must be > 0".into()));
        }

        let logical_blocks = table.total_items.div_ceil(self.items_per_block);
        let target_leaves = logical_blocks.div_ceil(self.leaf_divisor).max(2);
        let leaves = checked_next_power_of_two(target_leaves)?;
        let block_payload_bytes = table.item_size * self.items_per_block;
        let params = OramParams::with_leaves(logical_blocks, block_payload_bytes, leaves)?
            .with_bucket_size(self.bucket_size)?
            .with_stash_capacity(self.stash_capacity)?;
        let page_plaintext_bytes = params.bucket_bytes();
        let page_aead_bytes = page_plaintext_bytes + AEAD_OVERHEAD;
        let bucket_pages = params.bucket_count();
        let image_plaintext_bytes = bucket_pages as u64 * page_plaintext_bytes as u64;
        let image_aead_bytes = bucket_pages as u64 * page_aead_bytes as u64;
        let pos_map_bytes = logical_blocks as u64 * 4;
        let stash_slot_bytes = OramBlock::serialized_len(block_payload_bytes) as u64;
        let trusted_stash_bytes = self.stash_capacity as u64 * stash_slot_bytes;
        let trusted_state_floor_bytes = pos_map_bytes + trusted_stash_bytes;
        let effective_cache_levels = self.cache_levels.min(params.height());
        let cached_pages = if effective_cache_levels == 0 {
            0
        } else {
            (1usize << effective_cache_levels) - 1
        };
        let front_cache_plaintext_bytes = cached_pages as u64 * page_plaintext_bytes as u64;
        let front_cache_aead_bytes = cached_pages as u64 * page_aead_bytes as u64;
        let uncached_levels = params.height() - effective_cache_levels;
        let disk_pages_per_access_no_flush = uncached_levels * 2;
        let disk_aead_bytes_per_access_no_flush =
            disk_pages_per_access_no_flush as u64 * page_aead_bytes as u64;

        Ok(DirectOramEstimate {
            level: table.level,
            items_per_block: self.items_per_block,
            leaf_divisor: self.leaf_divisor,
            source_records: table.records,
            total_items: table.total_items,
            item_size: table.item_size,
            logical_blocks,
            block_payload_bytes,
            bucket_size: self.bucket_size,
            leaves,
            height: params.height(),
            bucket_pages,
            page_plaintext_bytes,
            page_aead_bytes,
            image_plaintext_bytes,
            image_aead_bytes,
            pos_map_bytes,
            trusted_stash_bytes,
            trusted_state_floor_bytes,
            cached_pages,
            front_cache_plaintext_bytes,
            front_cache_aead_bytes,
            disk_pages_per_access_no_flush,
            disk_aead_bytes_per_access_no_flush,
            tree_slot_load_percent: logical_blocks as f64 * 100.0
                / (bucket_pages as f64 * self.bucket_size as f64),
        })
    }
}

/// Estimated ORAM sizes for one direct table.
#[derive(Clone, Debug)]
pub struct DirectOramEstimate {
    /// INDEX or CHUNK.
    pub level: DirectLevel,
    /// Direct items per logical ORAM block.
    pub items_per_block: usize,
    /// Leaf divisor.
    pub leaf_divisor: usize,
    /// Input record count.
    pub source_records: usize,
    /// Addressable direct items before ORAM packing.
    pub total_items: usize,
    /// Bytes per direct item.
    pub item_size: usize,
    /// ORAM logical block count.
    pub logical_blocks: usize,
    /// Payload bytes in one logical ORAM block.
    pub block_payload_bytes: usize,
    /// Physical Circuit ORAM bucket size.
    pub bucket_size: usize,
    /// Number of ORAM leaves.
    pub leaves: usize,
    /// Tree height, including root and leaves.
    pub height: usize,
    /// Number of physical bucket pages.
    pub bucket_pages: usize,
    /// Plaintext bytes per bucket page.
    pub page_plaintext_bytes: usize,
    /// AEAD-backed bytes per bucket page.
    pub page_aead_bytes: usize,
    /// Plaintext ORAM image bytes.
    pub image_plaintext_bytes: u64,
    /// AEAD-backed ORAM image bytes.
    pub image_aead_bytes: u64,
    /// Trusted position-map bytes.
    pub pos_map_bytes: u64,
    /// Trusted fixed-stash bytes, excluding serde Vec overhead.
    pub trusted_stash_bytes: u64,
    /// Trusted state lower-bound bytes: position map + fixed stash.
    pub trusted_state_floor_bytes: u64,
    /// Public prefix pages cached in trusted memory.
    pub cached_pages: usize,
    /// Plaintext bytes in the trusted front cache.
    pub front_cache_plaintext_bytes: u64,
    /// AEAD-sized bytes represented by the trusted front cache.
    pub front_cache_aead_bytes: u64,
    /// Disk page reads+writes per access before flushing cached prefix pages.
    pub disk_pages_per_access_no_flush: usize,
    /// AEAD disk bytes per access before flushing cached prefix pages.
    pub disk_aead_bytes_per_access_no_flush: u64,
    /// Occupancy of all physical ORAM slots.
    pub tree_slot_load_percent: f64,
}

/// Location of one direct item inside a packed ORAM logical block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackedDirectItemLocation {
    /// ORAM logical block id.
    pub logical_block: usize,
    /// Byte offset inside the logical block.
    pub byte_offset: usize,
    /// Number of bytes in the direct item.
    pub byte_len: usize,
}

impl PackedDirectItemLocation {
    fn byte_range(self) -> std::ops::Range<usize> {
        self.byte_offset..self.byte_offset + self.byte_len
    }
}

/// Map a direct item id to its packed ORAM block and byte range.
pub fn locate_packed_direct_item(
    total_items: usize,
    items_per_block: usize,
    item_size: usize,
    item_id: usize,
) -> Result<PackedDirectItemLocation> {
    if items_per_block == 0 {
        return Err(Error::InvalidInput("items_per_block must be > 0".into()));
    }
    if item_size == 0 {
        return Err(Error::InvalidInput("item_size must be > 0".into()));
    }
    if item_id >= total_items {
        return Err(Error::InvalidInput(format!(
            "direct item_id {} out of range {}",
            item_id, total_items
        )));
    }

    let slot_in_block = item_id % items_per_block;
    Ok(PackedDirectItemLocation {
        logical_block: item_id / items_per_block,
        byte_offset: slot_in_block * item_size,
        byte_len: item_size,
    })
}

/// Read a direct source file whole and check it against the SHA-256 the
/// build bound for it. Building from these exact bytes instead of a mapping
/// of the file means the host cannot change the input after it was hashed,
/// and the build's reads, which follow the secret initial placement, never
/// reach the disk as page faults.
pub fn read_verified_source(info: &DirectTableInfo, expected_sha256: &[u8; 32]) -> Result<Vec<u8>> {
    let bytes = std::fs::read(&info.path)?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if bytes.len() as u64 != info.file_bytes || &actual != expected_sha256 {
        return Err(Error::InvalidInput(format!(
            "direct {} source {} changed after it was hashed: {} bytes, sha256 {}",
            info.level,
            info.path.display(),
            bytes.len(),
            hex::encode(actual)
        )));
    }
    Ok(bytes)
}

/// Streaming source for direct INDEX logical blocks, read from memory.
pub struct DirectIndexPackedBlockReader {
    info: DirectTableInfo,
    metadata: DirectTableMetadata,
    next_block: usize,
    mmap: Vec<u8>,
    placement: Vec<u32>,
}

impl DirectIndexPackedBlockReader {
    /// Build a direct INDEX placement over the source file read into memory.
    pub fn build(info: DirectTableInfo, items_per_block: usize) -> Result<Self> {
        let bytes = std::fs::read(&info.path)?;
        Self::from_bytes(info, items_per_block, bytes)
    }

    /// Build a direct INDEX placement over the source's exact bytes (see
    /// [`read_verified_source`]).
    pub fn from_bytes(
        info: DirectTableInfo,
        items_per_block: usize,
        bytes: Vec<u8>,
    ) -> Result<Self> {
        if info.level != DirectLevel::Index {
            return Err(Error::InvalidInput(
                "DirectIndexPackedBlockReader requires index table info".into(),
            ));
        }
        let placement = build_direct_index_placement(&info, &bytes)?;
        let metadata = DirectTableMetadata::from_info(&info, items_per_block)?;
        Ok(Self {
            info,
            metadata,
            next_block: 0,
            mmap: bytes,
            placement,
        })
    }

    /// Persisted metadata for this source.
    pub const fn metadata(&self) -> &DirectTableMetadata {
        &self.metadata
    }

    /// Number of logical ORAM blocks produced by this reader.
    pub const fn logical_blocks(&self) -> usize {
        self.metadata.logical_blocks
    }

    /// Fixed payload bytes in each logical ORAM block.
    pub const fn block_payload_bytes(&self) -> usize {
        self.metadata.block_payload_bytes
    }

    /// Read one direct INDEX bin by global bin id.
    pub fn read_bin(&mut self, bin_id: usize) -> Result<Vec<u8>> {
        let location = locate_packed_direct_item(
            self.metadata.total_items,
            self.metadata.items_per_block,
            self.metadata.item_size,
            bin_id,
        )?;
        let block = self.read_block(location.logical_block)?;
        Ok(block[location.byte_range()].to_vec())
    }

    /// Read one packed logical block without changing iterator progress.
    pub fn read_block(&mut self, logical_block: usize) -> Result<Vec<u8>> {
        if logical_block >= self.metadata.logical_blocks {
            return Err(Error::InvalidInput(format!(
                "logical block {} out of range {}",
                logical_block, self.metadata.logical_blocks
            )));
        }
        let start_item = logical_block * self.metadata.items_per_block;
        let remaining = self.metadata.total_items - start_item;
        let items_to_encode = remaining.min(self.metadata.items_per_block);
        let mut payload = vec![0u8; self.metadata.block_payload_bytes];
        for item_offset in 0..items_to_encode {
            let bin_id = start_item + item_offset;
            let byte_start = item_offset * self.metadata.item_size;
            let byte_end = byte_start + self.metadata.item_size;
            self.encode_bin(bin_id, &mut payload[byte_start..byte_end])?;
        }
        Ok(payload)
    }

    fn encode_bin(&self, bin_id: usize, out: &mut [u8]) -> Result<()> {
        if out.len() != self.metadata.item_size {
            return Err(Error::InvalidInput(format!(
                "direct index bin output len {} != expected {}",
                out.len(),
                self.metadata.item_size
            )));
        }
        let base = bin_id
            .checked_mul(self.info.slots_per_bin)
            .ok_or_else(|| Error::InvalidInput("direct index bin offset overflow".into()))?;
        let slot_size = self.info.script_hash_len + 6;
        for slot_idx in 0..self.info.slots_per_bin {
            let entry_idx = self.placement[base + slot_idx];
            let slot_start = slot_idx * slot_size;
            let slot = &mut out[slot_start..slot_start + slot_size];
            if entry_idx == EMPTY_SLOT {
                slot.fill(0);
            } else {
                let record =
                    index_record(&self.mmap, entry_idx as usize, self.info.script_hash_len)?;
                slot[0] = 1;
                slot[1..].copy_from_slice(record);
            }
        }
        Ok(())
    }
}

impl Iterator for DirectIndexPackedBlockReader {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next_block >= self.metadata.logical_blocks {
            return None;
        }
        let block_idx = self.next_block;
        self.next_block += 1;
        Some(self.read_block(block_idx))
    }
}

impl TrustedBlockSource for DirectIndexPackedBlockReader {
    fn logical_blocks(&self) -> usize {
        self.logical_blocks()
    }

    fn block_size(&self) -> usize {
        self.block_payload_bytes()
    }

    fn read_block(&mut self, logical_id: usize) -> Result<Vec<u8>> {
        DirectIndexPackedBlockReader::read_block(self, logical_id)
    }
}

/// Streaming source for direct CHUNK logical blocks.
pub struct DirectChunkPackedBlockReader {
    metadata: DirectTableMetadata,
    next_block: usize,
    mmap: Vec<u8>,
}

impl DirectChunkPackedBlockReader {
    /// Open a direct CHUNK array, read into memory, as a packed ORAM source.
    pub fn open(info: DirectTableInfo, items_per_block: usize) -> Result<Self> {
        let bytes = std::fs::read(&info.path)?;
        Self::from_bytes(info, items_per_block, bytes)
    }

    /// Open a direct CHUNK array from its exact bytes (see
    /// [`read_verified_source`]).
    pub fn from_bytes(
        info: DirectTableInfo,
        items_per_block: usize,
        bytes: Vec<u8>,
    ) -> Result<Self> {
        if info.level != DirectLevel::Chunk {
            return Err(Error::InvalidInput(
                "DirectChunkPackedBlockReader requires chunk table info".into(),
            ));
        }
        Ok(Self {
            metadata: DirectTableMetadata::from_info(&info, items_per_block)?,
            next_block: 0,
            mmap: bytes,
        })
    }

    /// Persisted metadata for this source.
    pub const fn metadata(&self) -> &DirectTableMetadata {
        &self.metadata
    }

    /// Number of logical ORAM blocks produced by this reader.
    pub const fn logical_blocks(&self) -> usize {
        self.metadata.logical_blocks
    }

    /// Fixed payload bytes in each logical ORAM block.
    pub const fn block_payload_bytes(&self) -> usize {
        self.metadata.block_payload_bytes
    }

    /// Read one direct chunk by chunk id.
    pub fn read_chunk(&mut self, chunk_id: usize) -> Result<Vec<u8>> {
        let location = locate_packed_direct_item(
            self.metadata.total_items,
            self.metadata.items_per_block,
            self.metadata.item_size,
            chunk_id,
        )?;
        let block = self.read_block(location.logical_block)?;
        Ok(block[location.byte_range()].to_vec())
    }

    /// Read one packed logical block without changing iterator progress.
    pub fn read_block(&mut self, logical_block: usize) -> Result<Vec<u8>> {
        if logical_block >= self.metadata.logical_blocks {
            return Err(Error::InvalidInput(format!(
                "logical block {} out of range {}",
                logical_block, self.metadata.logical_blocks
            )));
        }
        let start_item = logical_block * self.metadata.items_per_block;
        let remaining = self.metadata.total_items - start_item;
        let items_to_read = remaining.min(self.metadata.items_per_block);
        let bytes_to_read = items_to_read * self.metadata.item_size;
        let offset = start_item * self.metadata.item_size;
        let end = offset + bytes_to_read;
        if end > self.mmap.len() {
            return Err(Error::InvalidInput(format!(
                "direct chunk logical block {} reaches byte {} past mapped file length {}",
                logical_block,
                end,
                self.mmap.len()
            )));
        }
        let mut payload = vec![0u8; self.metadata.block_payload_bytes];
        payload[..bytes_to_read].copy_from_slice(&self.mmap[offset..end]);
        Ok(payload)
    }
}

impl Iterator for DirectChunkPackedBlockReader {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next_block >= self.metadata.logical_blocks {
            return None;
        }
        let block_idx = self.next_block;
        self.next_block += 1;
        Some(self.read_block(block_idx))
    }
}

impl TrustedBlockSource for DirectChunkPackedBlockReader {
    fn logical_blocks(&self) -> usize {
        self.logical_blocks()
    }

    fn block_size(&self) -> usize {
        self.block_payload_bytes()
    }

    fn read_block(&mut self, logical_id: usize) -> Result<Vec<u8>> {
        DirectChunkPackedBlockReader::read_block(self, logical_id)
    }
}

/// Result of a direct INDEX lookup through Circuit ORAM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectIndexLookup<const N: usize = { DIRECT_SCRIPT_HASH_SIZE }> {
    /// Queried script hash.
    pub script_hash: [u8; N],
    /// Whether the script hash was present.
    pub found: bool,
    /// Start chunk id when present.
    pub start_chunk_id: u32,
    /// Number of chunks when present.
    pub num_chunks: u8,
    /// Candidate direct INDEX bins read.
    pub candidate_bins: Vec<usize>,
    /// ORAM logical blocks touched.
    pub logical_blocks: Vec<usize>,
    /// Public eviction paths drained after reads.
    pub drained_evictions: u64,
}

/// Result of resolving several direct INDEX lookups through one online ORAM batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectIndexBatchLookup<const N: usize = { DIRECT_SCRIPT_HASH_SIZE }> {
    /// Individual lookups in caller order.
    pub lookups: Vec<DirectIndexLookup<N>>,
    /// Public eviction paths drained after the online batch.
    pub drained_evictions: u64,
}

/// Reader that resolves script hashes through a direct INDEX Circuit ORAM.
pub struct CircuitDirectIndexReader<M, P> {
    metadata: DirectTableMetadata,
    oram: CircuitOram<M, P>,
}

impl<M: PathPageStore, P: PathPageStore> CircuitDirectIndexReader<M, P> {
    /// Wrap an opened Circuit ORAM controller for a direct INDEX image.
    pub fn new(metadata: DirectTableMetadata, oram: CircuitOram<M, P>) -> Result<Self> {
        metadata.validate()?;
        if metadata.level != DirectLevel::Index {
            return Err(Error::InvalidInput(
                "CircuitDirectIndexReader requires index metadata".into(),
            ));
        }
        validate_oram_dimensions(&metadata, &oram)?;
        Ok(Self { metadata, oram })
    }

    /// Borrow the underlying Circuit ORAM controller.
    pub const fn oram(&self) -> &CircuitOram<M, P> {
        &self.oram
    }

    /// Mutably borrow the underlying Circuit ORAM controller.
    pub fn oram_mut(&mut self) -> &mut CircuitOram<M, P> {
        &mut self.oram
    }

    /// Consume the reader and return the underlying Circuit ORAM controller.
    pub fn into_oram(self) -> CircuitOram<M, P> {
        self.oram
    }

    /// Read all candidate direct INDEX bins and return the matched record, if any.
    pub fn lookup<const N: usize>(
        &mut self,
        script_hash: [u8; N],
        drain_per_read: u64,
    ) -> Result<DirectIndexLookup<N>> {
        let candidate_bins = direct_index_candidate_bins_for_width::<N>(
            &script_hash,
            self.metadata.seed,
            self.metadata.hash_fns,
            self.metadata.total_items,
        )?;
        let mut found = ct::choice_from_bool(false);
        let mut start_chunk_id = 0u32;
        let mut num_chunks = 0u8;
        let mut logical_blocks = Vec::with_capacity(candidate_bins.len());
        let mut drained_evictions = 0u64;

        for &bin_id in &candidate_bins {
            let location = locate_packed_direct_item(
                self.metadata.total_items,
                self.metadata.items_per_block,
                self.metadata.item_size,
                bin_id,
            )?;
            let block = self.oram.read(location.logical_block as u64)?;
            logical_blocks.push(location.logical_block);
            let bin = &block[location.byte_range()];
            select_index_record_from_bin(
                bin,
                self.metadata.slots_per_bin,
                &script_hash,
                &mut found,
                &mut start_chunk_id,
                &mut num_chunks,
            )?;
            drained_evictions += self.oram.drain_evictions(drain_per_read)?;
        }

        Ok(DirectIndexLookup {
            script_hash,
            found: bool::from(found),
            start_chunk_id,
            num_chunks,
            candidate_bins,
            logical_blocks,
            drained_evictions,
        })
    }

    /// Read all candidate INDEX bins as one online ORAM batch, then drain debt.
    pub fn lookup_batched<const N: usize>(
        &mut self,
        script_hash: [u8; N],
        drain_per_read: u64,
    ) -> Result<DirectIndexLookup<N>> {
        let mut batch = self.lookup_many_batched(&[script_hash], drain_per_read)?;
        let mut lookup = batch
            .lookups
            .pop()
            .expect("single requested lookup yields one result");
        lookup.drained_evictions = batch.drained_evictions;
        Ok(lookup)
    }

    /// Read all candidate INDEX bins for several script hashes as one online ORAM batch.
    pub fn lookup_many_batched<const N: usize>(
        &mut self,
        script_hashes: &[[u8; N]],
        drain_per_read: u64,
    ) -> Result<DirectIndexBatchLookup<N>> {
        let mut candidates_by_lookup = Vec::with_capacity(script_hashes.len());
        let mut locations_by_lookup = Vec::with_capacity(script_hashes.len());
        let mut flat_logical_ids = Vec::new();
        for script_hash in script_hashes {
            let candidate_bins = direct_index_candidate_bins_for_width::<N>(
                script_hash,
                self.metadata.seed,
                self.metadata.hash_fns,
                self.metadata.total_items,
            )?;
            let mut locations = Vec::with_capacity(candidate_bins.len());
            for &bin_id in &candidate_bins {
                let location = locate_packed_direct_item(
                    self.metadata.total_items,
                    self.metadata.items_per_block,
                    self.metadata.item_size,
                    bin_id,
                )?;
                flat_logical_ids.push(location.logical_block as u64);
                locations.push(location);
            }
            candidates_by_lookup.push(candidate_bins);
            locations_by_lookup.push(locations);
        }

        let blocks = self.oram.read_batch(&flat_logical_ids)?;
        let mut block_iter = blocks.iter();
        let mut lookups = Vec::with_capacity(script_hashes.len());
        for ((script_hash, candidate_bins), locations) in script_hashes
            .iter()
            .zip(candidates_by_lookup)
            .zip(locations_by_lookup)
        {
            let mut found = ct::choice_from_bool(false);
            let mut start_chunk_id = 0u32;
            let mut num_chunks = 0u8;
            let mut logical_blocks = Vec::with_capacity(locations.len());
            for location in &locations {
                let block = block_iter
                    .next()
                    .expect("flat blocks match candidate locations");
                let bin = &block[location.byte_range()];
                select_index_record_from_bin(
                    bin,
                    self.metadata.slots_per_bin,
                    script_hash,
                    &mut found,
                    &mut start_chunk_id,
                    &mut num_chunks,
                )?;
                logical_blocks.push(location.logical_block);
            }
            lookups.push(DirectIndexLookup {
                script_hash: *script_hash,
                found: bool::from(found),
                start_chunk_id,
                num_chunks,
                candidate_bins,
                logical_blocks,
                drained_evictions: 0,
            });
        }
        let drained_evictions = self
            .oram
            .drain_evictions(drain_per_read * flat_logical_ids.len() as u64)?;
        Ok(DirectIndexBatchLookup {
            lookups,
            drained_evictions,
        })
    }

    /// Spend one fixed-shape INDEX candidate read on a random dummy path.
    pub fn read_dummy_candidate(&mut self, drain_per_read: u64) -> Result<u64> {
        self.oram.dummy_access()?;
        self.oram.drain_evictions(drain_per_read)
    }

    /// Spend several fixed-shape INDEX candidate reads as one online batch.
    pub fn read_dummy_candidates(&mut self, count: usize, drain_per_read: u64) -> Result<u64> {
        self.oram.dummy_access_batch(count)?;
        self.oram.drain_evictions(drain_per_read * count as u64)
    }

    /// Spend the same number of INDEX reads as a real direct lookup.
    pub fn lookup_dummy(&mut self, drain_per_read: u64) -> Result<u64> {
        self.read_dummy_candidates(self.metadata.hash_fns, drain_per_read)
    }

    /// Spend the same number of INDEX reads as several real direct lookups.
    pub fn lookup_dummy_many(&mut self, lookups: usize, drain_per_read: u64) -> Result<u64> {
        self.read_dummy_candidates(self.metadata.hash_fns * lookups, drain_per_read)
    }
}

/// Result of reading one direct chunk through Circuit ORAM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectChunkRead {
    /// Original chunk id.
    pub chunk_id: usize,
    /// ORAM logical block id read to recover this chunk.
    pub logical_block: usize,
    /// Byte offset inside the packed ORAM block.
    pub byte_offset: usize,
    /// Chunk payload bytes.
    pub payload: Vec<u8>,
    /// Public eviction paths drained after the read.
    pub drained_evictions: u64,
}

/// Result of reading several direct chunks through one online ORAM batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectChunkBatchRead {
    /// Individual chunk reads in caller order.
    pub reads: Vec<DirectChunkRead>,
    /// Public eviction paths drained after the online batch.
    pub drained_evictions: u64,
}

/// Reader that exposes direct CHUNK ids through a Circuit ORAM image.
pub struct CircuitDirectChunkReader<M, P> {
    metadata: DirectTableMetadata,
    oram: CircuitOram<M, P>,
}

impl<M: PathPageStore, P: PathPageStore> CircuitDirectChunkReader<M, P> {
    /// Wrap an opened Circuit ORAM controller for a direct CHUNK image.
    pub fn new(metadata: DirectTableMetadata, oram: CircuitOram<M, P>) -> Result<Self> {
        metadata.validate()?;
        if metadata.level != DirectLevel::Chunk {
            return Err(Error::InvalidInput(
                "CircuitDirectChunkReader requires chunk metadata".into(),
            ));
        }
        validate_oram_dimensions(&metadata, &oram)?;
        Ok(Self { metadata, oram })
    }

    /// Borrow the underlying Circuit ORAM controller.
    pub const fn oram(&self) -> &CircuitOram<M, P> {
        &self.oram
    }

    /// Mutably borrow the underlying Circuit ORAM controller.
    pub fn oram_mut(&mut self) -> &mut CircuitOram<M, P> {
        &mut self.oram
    }

    /// Consume the reader and return the underlying Circuit ORAM controller.
    pub fn into_oram(self) -> CircuitOram<M, P> {
        self.oram
    }

    /// Read one direct chunk and drain public eviction debt.
    pub fn read_chunk(
        &mut self,
        chunk_id: usize,
        drain_per_access: u64,
    ) -> Result<DirectChunkRead> {
        let location = locate_packed_direct_item(
            self.metadata.total_items,
            self.metadata.items_per_block,
            self.metadata.item_size,
            chunk_id,
        )?;
        let block = self.oram.read(location.logical_block as u64)?;
        let payload = block[location.byte_range()].to_vec();
        let drained_evictions = self.oram.drain_evictions(drain_per_access)?;

        Ok(DirectChunkRead {
            chunk_id,
            logical_block: location.logical_block,
            byte_offset: location.byte_offset,
            payload,
            drained_evictions,
        })
    }

    /// Read several direct chunks as one online ORAM batch, then drain debt.
    pub fn read_chunks(
        &mut self,
        chunk_ids: &[usize],
        drain_per_access: u64,
    ) -> Result<DirectChunkBatchRead> {
        let mut locations = Vec::with_capacity(chunk_ids.len());
        let mut logical_ids = Vec::with_capacity(chunk_ids.len());
        for &chunk_id in chunk_ids {
            let location = locate_packed_direct_item(
                self.metadata.total_items,
                self.metadata.items_per_block,
                self.metadata.item_size,
                chunk_id,
            )?;
            logical_ids.push(location.logical_block as u64);
            locations.push(location);
        }
        let blocks = self.oram.read_batch(&logical_ids)?;
        let drained = self
            .oram
            .drain_evictions(drain_per_access * chunk_ids.len() as u64)?;

        let mut reads = Vec::with_capacity(chunk_ids.len());
        for ((&chunk_id, location), block) in chunk_ids.iter().zip(&locations).zip(&blocks) {
            reads.push(DirectChunkRead {
                chunk_id,
                logical_block: location.logical_block,
                byte_offset: location.byte_offset,
                payload: block[location.byte_range()].to_vec(),
                drained_evictions: 0,
            });
        }
        Ok(DirectChunkBatchRead {
            reads,
            drained_evictions: drained,
        })
    }

    /// Spend one fixed-shape CHUNK read on a random dummy path.
    pub fn read_dummy(&mut self, drain_per_access: u64) -> Result<u64> {
        self.oram.dummy_access()?;
        self.oram.drain_evictions(drain_per_access)
    }

    /// Spend several fixed-shape CHUNK reads as one online batch.
    pub fn read_dummy_many(&mut self, count: usize, drain_per_access: u64) -> Result<u64> {
        self.oram.dummy_access_batch(count)?;
        self.oram.drain_evictions(drain_per_access * count as u64)
    }
}

fn validate_oram_dimensions<M: PathPageStore, P: PathPageStore>(
    metadata: &DirectTableMetadata,
    oram: &CircuitOram<M, P>,
) -> Result<()> {
    if oram.params().logical_blocks != metadata.logical_blocks {
        return Err(Error::InvalidInput(format!(
            "direct {} ORAM logical_blocks {} != metadata logical_blocks {}",
            metadata.level,
            oram.params().logical_blocks,
            metadata.logical_blocks
        )));
    }
    if oram.params().block_size != metadata.block_payload_bytes {
        return Err(Error::InvalidInput(format!(
            "direct {} ORAM block_size {} != metadata block_payload_bytes {}",
            metadata.level,
            oram.params().block_size,
            metadata.block_payload_bytes
        )));
    }
    Ok(())
}

fn compute_direct_index_bins(
    records: usize,
    slots_per_bin: usize,
    load_factor: f64,
) -> Result<usize> {
    if records == 0 {
        return Ok(0);
    }
    let bins = ((records as f64) / (slots_per_bin as f64 * load_factor)).ceil() as usize;
    Ok(bins.max(1))
}

fn build_direct_index_placement(info: &DirectTableInfo, mmap: &[u8]) -> Result<Vec<u32>> {
    if info.records > u32::MAX as usize {
        return Err(Error::InvalidInput(format!(
            "direct index records {} exceed u32 placement id range",
            info.records
        )));
    }
    let slot_count = info
        .total_items
        .checked_mul(info.slots_per_bin)
        .ok_or_else(|| Error::InvalidInput("direct index slot count overflow".into()))?;
    let mut placement = vec![EMPTY_SLOT; slot_count];

    for record_idx in 0..info.records {
        insert_index_record(info, mmap, &mut placement, record_idx as u32)?;
    }
    Ok(placement)
}

fn insert_index_record(
    info: &DirectTableInfo,
    mmap: &[u8],
    placement: &mut [u32],
    record_idx: u32,
) -> Result<()> {
    let mut current = record_idx;
    let mut current_bin = first_candidate_bin(info, mmap, current as usize)?;

    if try_place_in_any_candidate(info, mmap, placement, current)? {
        return Ok(());
    }

    for kick in 0..DIRECT_CUCKOO_MAX_KICKS {
        let slot = eviction_slot(info.seed, current, kick, info.slots_per_bin);
        let offset = current_bin * info.slots_per_bin + slot;
        let evicted = placement[offset];
        placement[offset] = current;
        if evicted == EMPTY_SLOT {
            return Ok(());
        }

        current = evicted;
        if try_place_in_any_candidate_except(info, mmap, placement, current, current_bin)? {
            return Ok(());
        }
        current_bin = alternate_candidate_bin(info, mmap, current as usize, current_bin, kick + 1)?;
    }

    Err(Error::InvalidInput(format!(
        "direct index cuckoo insertion failed after {} kicks; records={} bins={} slots_per_bin={} hash_fns={} load_factor={:.4}",
        DIRECT_CUCKOO_MAX_KICKS,
        info.records,
        info.total_items,
        info.slots_per_bin,
        info.hash_fns,
        info.load_factor
    )))
}

fn try_place_in_any_candidate(
    info: &DirectTableInfo,
    mmap: &[u8],
    placement: &mut [u32],
    record_idx: u32,
) -> Result<bool> {
    let record = index_record(mmap, record_idx as usize, info.script_hash_len)?;
    let script_hash = script_hash_from_record(record, info.script_hash_len);
    for bin in direct_index_candidate_bins_for_info(info, script_hash)? {
        if place_in_empty_slot(placement, bin, info.slots_per_bin, record_idx) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn try_place_in_any_candidate_except(
    info: &DirectTableInfo,
    mmap: &[u8],
    placement: &mut [u32],
    record_idx: u32,
    except_bin: usize,
) -> Result<bool> {
    let record = index_record(mmap, record_idx as usize, info.script_hash_len)?;
    let script_hash = script_hash_from_record(record, info.script_hash_len);
    for bin in direct_index_candidate_bins_for_info(info, script_hash)? {
        if bin == except_bin {
            continue;
        }
        if place_in_empty_slot(placement, bin, info.slots_per_bin, record_idx) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn place_in_empty_slot(
    placement: &mut [u32],
    bin: usize,
    slots_per_bin: usize,
    record_idx: u32,
) -> bool {
    let base = bin * slots_per_bin;
    for slot in &mut placement[base..base + slots_per_bin] {
        if *slot == EMPTY_SLOT {
            *slot = record_idx;
            return true;
        }
    }
    false
}

fn first_candidate_bin(info: &DirectTableInfo, mmap: &[u8], record_idx: usize) -> Result<usize> {
    let record = index_record(mmap, record_idx, info.script_hash_len)?;
    let script_hash = script_hash_from_record(record, info.script_hash_len);
    let bins = direct_index_candidate_bins_for_info(info, script_hash)?;
    Ok(bins[0])
}

fn alternate_candidate_bin(
    info: &DirectTableInfo,
    mmap: &[u8],
    record_idx: usize,
    current_bin: usize,
    kick: usize,
) -> Result<usize> {
    let record = index_record(mmap, record_idx, info.script_hash_len)?;
    let script_hash = script_hash_from_record(record, info.script_hash_len);
    let bins = direct_index_candidate_bins_for_info(info, script_hash)?;
    if let Some(pos) = bins.iter().position(|&bin| bin == current_bin) {
        Ok(bins[(pos + 1) % bins.len()])
    } else {
        Ok(bins[kick % bins.len()])
    }
}

fn eviction_slot(seed: u64, record_idx: u32, kick: usize, slots_per_bin: usize) -> usize {
    let h = splitmix64(
        seed ^ (record_idx as u64).wrapping_add((kick as u64).wrapping_mul(GOLDEN_RATIO)),
    );
    (h as usize) % slots_per_bin
}

/// Direct INDEX candidate bins for one script hash.
pub fn direct_index_candidate_bins(
    script_hash: &[u8],
    seed: u64,
    hash_fns: usize,
    bins: usize,
) -> Result<Vec<usize>> {
    direct_index_candidate_bins_with_schema(script_hash, seed, hash_fns, bins, false)
}

/// DB V3 candidate bins using the all-word V3 cuckoo fold.
pub fn direct_index_candidate_bins_v3(
    script_hash: &[u8],
    seed: u64,
    hash_fns: usize,
    bins: usize,
) -> Result<Vec<usize>> {
    direct_index_candidate_bins_with_schema(script_hash, seed, hash_fns, bins, true)
}

fn direct_index_candidate_bins_for_info(
    info: &DirectTableInfo,
    script_hash: &[u8],
) -> Result<Vec<usize>> {
    match info.script_hash_len {
        DIRECT_SCRIPT_HASH_SIZE => {
            direct_index_candidate_bins(script_hash, info.seed, info.hash_fns, info.total_items)
        }
        DIRECT_SCRIPT_HASH_V3_SIZE => {
            direct_index_candidate_bins_v3(script_hash, info.seed, info.hash_fns, info.total_items)
        }
        other => Err(Error::InvalidInput(format!(
            "unsupported Direct ORAM script-key width {other}"
        ))),
    }
}

fn direct_index_candidate_bins_with_schema(
    script_hash: &[u8],
    seed: u64,
    hash_fns: usize,
    bins: usize,
    v3: bool,
) -> Result<Vec<usize>> {
    let expected_len = if v3 {
        DIRECT_SCRIPT_HASH_V3_SIZE
    } else {
        DIRECT_SCRIPT_HASH_SIZE
    };
    if script_hash.len() != expected_len {
        return Err(Error::InvalidInput(format!(
            "script_hash len {} != {}",
            script_hash.len(),
            expected_len
        )));
    }
    if hash_fns == 0 {
        return Err(Error::InvalidInput("hash_fns must be > 0".into()));
    }
    if bins == 0 {
        return Err(Error::InvalidInput("bins must be > 0".into()));
    }
    if hash_fns > bins {
        return Err(Error::InvalidInput(format!(
            "hash_fns {hash_fns} exceeds bins {bins}; distinct candidates are impossible"
        )));
    }

    let mut out = Vec::with_capacity(hash_fns);
    let mut nonce = 0usize;
    while out.len() < hash_fns {
        let key = derive_direct_cuckoo_key(seed, nonce);
        let bin = if v3 {
            direct_cuckoo_hash_v3(script_hash, key, bins)
        } else {
            direct_cuckoo_hash(script_hash, key, bins)
        };
        if !out.contains(&bin) {
            out.push(bin);
        }
        nonce += 1;
    }
    Ok(out)
}

fn direct_index_candidate_bins_for_width<const N: usize>(
    script_hash: &[u8],
    seed: u64,
    hash_fns: usize,
    bins: usize,
) -> Result<Vec<usize>> {
    match N {
        DIRECT_SCRIPT_HASH_SIZE => direct_index_candidate_bins(script_hash, seed, hash_fns, bins),
        DIRECT_SCRIPT_HASH_V3_SIZE => {
            direct_index_candidate_bins_v3(script_hash, seed, hash_fns, bins)
        }
        _ => Err(Error::InvalidInput(format!(
            "unsupported Direct ORAM script-key width {N}"
        ))),
    }
}

fn derive_direct_cuckoo_key(seed: u64, hash_fn: usize) -> u64 {
    splitmix64(seed.wrapping_add((hash_fn as u64).wrapping_mul(CUCKOO_KEY_MIX)))
}

fn direct_cuckoo_hash(script_hash: &[u8], key: u64, bins: usize) -> usize {
    let mut h = sh_a(script_hash) ^ key;
    h ^= sh_b(script_hash);
    h = splitmix64(h ^ sh_c(script_hash));
    (h % bins as u64) as usize
}

fn direct_cuckoo_hash_v3(script_hash: &[u8], key: u64, bins: usize) -> usize {
    let h = sh_a(script_hash) ^ key;
    let h = splitmix64(h ^ sh_b(script_hash));
    let h = splitmix64((h ^ sh_c64(script_hash)) ^ sh_d(script_hash));
    (h % bins as u64) as usize
}

fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

fn sh_a(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[0..8].try_into().expect("slice len"))
}

fn sh_b(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[8..16].try_into().expect("slice len"))
}

fn sh_c(script_hash: &[u8]) -> u64 {
    u32::from_le_bytes(script_hash[16..20].try_into().expect("slice len")) as u64
}

fn sh_c64(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[16..24].try_into().expect("slice len"))
}

fn sh_d(script_hash: &[u8]) -> u64 {
    u64::from_le_bytes(script_hash[24..32].try_into().expect("slice len"))
}

fn index_record(mmap: &[u8], record_idx: usize, script_hash_len: usize) -> Result<&[u8]> {
    let record_size = script_hash_len + 5;
    let start = record_idx
        .checked_mul(record_size)
        .ok_or_else(|| Error::InvalidInput("direct index record offset overflow".into()))?;
    let end = start + record_size;
    if end > mmap.len() {
        return Err(Error::InvalidInput(format!(
            "direct index record {} reaches byte {} past mapped file length {}",
            record_idx,
            end,
            mmap.len()
        )));
    }
    Ok(&mmap[start..end])
}

fn script_hash_from_record(record: &[u8], script_hash_len: usize) -> &[u8] {
    &record[..script_hash_len]
}

fn select_index_record_from_bin<const N: usize>(
    bin: &[u8],
    slots_per_bin: usize,
    script_hash: &[u8; N],
    found: &mut ct::Choice,
    start_chunk_id: &mut u32,
    num_chunks: &mut u8,
) -> Result<()> {
    let slot_size = N + 6;
    if bin.len() != slots_per_bin * slot_size {
        return Err(Error::InvalidInput(format!(
            "direct index bin len {} != expected {}",
            bin.len(),
            slots_per_bin * slot_size
        )));
    }
    for slot_idx in 0..slots_per_bin {
        let slot_start = slot_idx * slot_size;
        let slot = &bin[slot_start..slot_start + slot_size];
        let occupied = ct::choice_from_bool(slot[0] == 1);
        let mut diff = 0u8;
        for i in 0..N {
            diff |= slot[1 + i] ^ script_hash[i];
        }
        let is_match = ct::and(occupied, ct::is_zero_u64(diff as u64));
        let select = ct::and(is_match, ct::not(*found));
        let start_at = 1 + N;
        let candidate_start = u32::from_le_bytes(
            slot[start_at..start_at + 4]
                .try_into()
                .expect("direct index slot"),
        );
        let candidate_chunks = slot[start_at + 4];
        *found = ct::or(*found, select);
        ct::cmov_u32(start_chunk_id, candidate_start, select);
        ct::cmov_u8(num_chunks, candidate_chunks, select);
    }
    Ok(())
}

fn checked_next_power_of_two(value: usize) -> Result<usize> {
    value.checked_next_power_of_two().ok_or_else(|| {
        Error::InvalidParams(format!("value {value} exceeds usize next_power_of_two"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{circuit_meta_page_bytes, circuit_payload_page_bytes, MemPageStore};
    use std::fs::File;
    use std::io::Write as _;

    #[test]
    fn db_v3_direct_layout_fold_and_binding() {
        let script_hash: [u8; 32] = std::array::from_fn(|i| i as u8);
        let direct_seed = 0x71a2ef38b4c90d15u64
            .wrapping_add(3u64.wrapping_mul(GOLDEN_RATIO))
            .wrapping_add(CUCKOO_KEY_MIX);
        assert_eq!(
            direct_index_candidate_bins_v3(&script_hash, direct_seed, 1, 1009).unwrap(),
            vec![972]
        );
        assert!(direct_index_candidate_bins_v3(&script_hash[..20], direct_seed, 1, 1009).is_err());
        assert!(direct_index_candidate_bins_v3(&script_hash, direct_seed, 2, 1).is_err());

        let mut bin = vec![0u8; 2 * DIRECT_INDEX_SLOT_V3_SIZE];
        bin[0] = 1;
        bin[1..33].copy_from_slice(&script_hash);
        bin[33..37].copy_from_slice(&42u32.to_le_bytes());
        bin[37] = 2;
        let mut found = ct::choice_from_bool(false);
        let mut start = 0;
        let mut count = 0;
        select_index_record_from_bin(&bin, 2, &script_hash, &mut found, &mut start, &mut count)
            .unwrap();
        assert!(bool::from(found));
        assert_eq!((start, count), (42, 2));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DIRECT_INDEX_INPUT_FILE);
        let mut file = File::create(&path).unwrap();
        for fill in [0x11u8, 0x22] {
            let mut record = [0u8; DIRECT_INDEX_INPUT_RECORD_V3_SIZE];
            record[..32].fill(fill);
            record[32..36].copy_from_slice(&7u32.to_le_bytes());
            record[36] = 1;
            file.write_all(&record).unwrap();
        }
        drop(file);
        let info = DirectTableInfo::from_index_file_v3(&path, 4, 2, 0.40, 7).unwrap();
        assert_eq!(info.item_size, 4 * DIRECT_INDEX_SLOT_V3_SIZE);
        assert!(DirectTableInfo::from_index_file(&path, 4, 2, 0.80, 7).is_err());
        let mut source = DirectIndexPackedBlockReader::build(info.clone(), 1).unwrap();
        let binding = DirectOramDatasetBindingV2 {
            server_db_manifest_sha256: [1; 32],
            index_sha256: [2; 32],
            index_bytes: 2 * DIRECT_INDEX_INPUT_RECORD_V3_SIZE as u64,
            index_records: 2,
            chunk_sha256: [3; 32],
            chunk_bytes: 40,
            chunk_records: 1,
            index_slots_per_bin: 4,
            index_hash_fns: 2,
            index_load_factor_ppb: 400_000_000,
            index_seed: 7,
            script_hash_len: 32,
        };
        let metadata = DirectTableMetadata::from_info(&info, 1)
            .unwrap()
            .bind_dataset_v2(binding)
            .unwrap();
        assert!(metadata.item_size == 4 * DIRECT_INDEX_SLOT_V3_SIZE);
        assert!(binding
            .encode_canonical()
            .starts_with(DIRECT_ORAM_DATASET_BINDING_V2_DOMAIN));
        let mut wrong_width = binding;
        wrong_width.index_bytes = 2 * DIRECT_INDEX_INPUT_RECORD_SIZE as u64;
        assert!(wrong_width.validate().is_err());
        assert_eq!(
            source.read_bin(0).unwrap().len(),
            4 * DIRECT_INDEX_SLOT_V3_SIZE
        );
        assert!(source.metadata().validate().is_ok());
        assert!(source.metadata().require_dataset_binding_v2().is_err());

        // An unbound development image round-trips through its metadata
        // file and still is not a dataset-bound proof.
        let unbound = source.metadata().clone();
        let unbound_path = dir.path().join("unbound.metadata");
        unbound.save(&unbound_path).unwrap();
        let loaded = DirectTableMetadata::load(&unbound_path).unwrap();
        assert_eq!(loaded, unbound);
        assert!(loaded.require_dataset_binding_v2().is_err());

        // A bound image round-trips too, in the bytes bound V3 metadata has
        // always had.
        let bound_path = dir.path().join("bound.metadata");
        metadata.save(&bound_path).unwrap();
        assert_eq!(
            fs::read(&bound_path).unwrap(),
            bincode::serialize(&metadata).unwrap()
        );
        let loaded = DirectTableMetadata::load(&bound_path).unwrap();
        assert_eq!(loaded, metadata);
        assert_eq!(*loaded.require_dataset_binding_v2().unwrap(), binding);
    }

    #[test]
    fn historical_v2_metadata_bincode_still_loads() {
        let binding = DirectOramDatasetBindingV1 {
            server_db_manifest_sha256: [1; 32],
            index_sha256: [2; 32],
            index_bytes: 4 * DIRECT_INDEX_INPUT_RECORD_SIZE as u64,
            index_records: 4,
            chunk_sha256: [3; 32],
            chunk_bytes: 3 * DIRECT_CHUNK_RECORD_SIZE as u64,
            chunk_records: 3,
            index_slots_per_bin: 2,
            index_hash_fns: 2,
            index_load_factor_ppb: 800_000_000,
            index_seed: 7,
        };
        let old = DirectTableMetadataV2Legacy {
            version: DIRECT_METADATA_VERSION_V2,
            level: DirectLevel::Index,
            source_path: PathBuf::from("legacy-index.bin"),
            source_file_bytes: 4 * DIRECT_INDEX_INPUT_RECORD_SIZE as u64,
            source_records: 4,
            total_items: 3,
            item_size: 2 * DIRECT_INDEX_SLOT_SIZE,
            items_per_block: 1,
            slots_per_bin: 2,
            hash_fns: 2,
            load_factor_ppb: 800_000_000,
            seed: 7,
            logical_blocks: 3,
            block_payload_bytes: 2 * DIRECT_INDEX_SLOT_SIZE,
            dataset_binding: Some(binding),
        };
        let expected_bytes = bincode::serialize(&old).unwrap();
        let current = DirectTableMetadata::from(old);
        assert_eq!(bincode::serialize(&current).unwrap(), expected_bytes);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("direct.bin");
        std::fs::write(&path, expected_bytes).unwrap();
        let decoded = DirectTableMetadata::load(path).unwrap();
        assert_eq!(decoded.script_hash_len, DIRECT_SCRIPT_HASH_SIZE);
        assert!(decoded.dataset_binding_v2.is_none());
        assert_eq!(decoded.dataset_binding, Some(binding));
    }

    #[test]
    fn verified_source_reads_only_the_bytes_the_build_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DIRECT_CHUNKS_INPUT_FILE);
        write_chunks(&path, 3);
        let info = DirectTableInfo::from_chunks_file(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(read_verified_source(&info, &sha256).unwrap(), bytes);

        // The host swaps one byte after the build hashed the file.
        let mut swapped = bytes.clone();
        swapped[0] ^= 1;
        std::fs::write(&path, &swapped).unwrap();
        let error = read_verified_source(&info, &sha256)
            .unwrap_err()
            .to_string();
        assert!(error.contains("changed after it was hashed"), "{error}");
    }

    #[test]
    fn direct_index_source_finds_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DIRECT_INDEX_INPUT_FILE);
        write_index_records(&path, 32);
        let info = DirectTableInfo::from_index_file(&path, 4, 2, 0.80, 7).unwrap();
        let mut source = DirectIndexPackedBlockReader::build(info, 3).unwrap();

        for record_idx in [0usize, 7, 31] {
            let record = read_test_record(&path, record_idx);
            let script_hash: [u8; DIRECT_SCRIPT_HASH_SIZE] =
                record[..DIRECT_SCRIPT_HASH_SIZE].try_into().unwrap();
            let bins = direct_index_candidate_bins(
                &script_hash,
                source.metadata.seed,
                source.metadata.hash_fns,
                source.metadata.total_items,
            )
            .unwrap();
            let mut matched = false;
            for bin in bins {
                let payload = source.read_bin(bin).unwrap();
                for slot in payload.chunks_exact(DIRECT_INDEX_SLOT_SIZE) {
                    if slot[0] == 1 && slot[1..21] == script_hash {
                        assert_eq!(&slot[1..], record.as_slice());
                        matched = true;
                    }
                }
            }
            assert!(matched, "record {record_idx} should be in a candidate bin");
        }
    }

    #[test]
    fn direct_chunk_source_reads_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DIRECT_CHUNKS_INPUT_FILE);
        write_chunks(&path, 11);
        let info = DirectTableInfo::from_chunks_file(&path).unwrap();
        let mut source = DirectChunkPackedBlockReader::open(info, 4).unwrap();

        assert_eq!(source.logical_blocks(), 3);
        assert_eq!(
            source.read_chunk(0).unwrap(),
            vec![0u8; DIRECT_CHUNK_RECORD_SIZE]
        );
        assert_eq!(
            source.read_chunk(7).unwrap(),
            vec![7u8; DIRECT_CHUNK_RECORD_SIZE]
        );
        assert_eq!(
            source.read_chunk(10).unwrap(),
            vec![10u8; DIRECT_CHUNK_RECORD_SIZE]
        );
        assert!(source.read_chunk(11).is_err());
    }

    #[test]
    fn circuit_direct_readers_match_sources() {
        let dir = tempfile::tempdir().unwrap();
        let index_path = dir.path().join(DIRECT_INDEX_INPUT_FILE);
        let chunk_path = dir.path().join(DIRECT_CHUNKS_INPUT_FILE);
        write_index_records(&index_path, 40);
        write_chunks(&chunk_path, 17);

        let index_info = DirectTableInfo::from_index_file(&index_path, 4, 2, 0.80, 11).unwrap();
        let index_source = DirectIndexPackedBlockReader::build(index_info, 3).unwrap();
        let index_metadata = index_source.metadata().clone();
        let index_params = OramParams::with_leaves(
            index_source.logical_blocks(),
            index_source.block_payload_bytes(),
            index_source.logical_blocks().max(2).next_power_of_two(),
        )
        .unwrap()
        .with_bucket_size(2)
        .unwrap()
        .with_stash_capacity(128)
        .unwrap();
        let index_meta_store = MemPageStore::new(
            index_params.bucket_count(),
            circuit_meta_page_bytes(index_params.bucket_size),
        )
        .unwrap();
        let index_payload_store = MemPageStore::new(
            index_params.bucket_count(),
            circuit_payload_page_bytes(index_params.bucket_size, index_params.block_size),
        )
        .unwrap();
        let index_oram = CircuitOram::build_trusted_from_source(
            index_params,
            index_meta_store,
            index_payload_store,
            index_source,
            [41; 32],
        )
        .unwrap();
        let mut index_reader = CircuitDirectIndexReader::new(index_metadata, index_oram).unwrap();
        let record = read_test_record(&index_path, 19);
        let script_hash: [u8; DIRECT_SCRIPT_HASH_SIZE] =
            record[..DIRECT_SCRIPT_HASH_SIZE].try_into().unwrap();
        let lookup = index_reader.lookup(script_hash, 2).unwrap();
        assert!(lookup.found);
        assert_eq!(
            lookup.start_chunk_id,
            u32::from_le_bytes(record[20..24].try_into().unwrap())
        );
        assert_eq!(lookup.num_chunks, record[24]);
        let record = read_test_record(&index_path, 27);
        let script_hash: [u8; DIRECT_SCRIPT_HASH_SIZE] =
            record[..DIRECT_SCRIPT_HASH_SIZE].try_into().unwrap();
        let lookup = index_reader.lookup_batched(script_hash, 2).unwrap();
        assert!(lookup.found);
        assert_eq!(
            lookup.start_chunk_id,
            u32::from_le_bytes(record[20..24].try_into().unwrap())
        );
        assert_eq!(lookup.num_chunks, record[24]);
        let batch_records = [5usize, 33usize]
            .into_iter()
            .map(|record_idx| read_test_record(&index_path, record_idx))
            .collect::<Vec<_>>();
        let batch_hashes = batch_records
            .iter()
            .map(|record| record[..DIRECT_SCRIPT_HASH_SIZE].try_into().unwrap())
            .collect::<Vec<[u8; DIRECT_SCRIPT_HASH_SIZE]>>();
        let batch = index_reader.lookup_many_batched(&batch_hashes, 2).unwrap();
        assert_eq!(batch.lookups.len(), batch_hashes.len());
        for (lookup, record) in batch.lookups.iter().zip(&batch_records) {
            assert!(lookup.found);
            assert_eq!(
                lookup.start_chunk_id,
                u32::from_le_bytes(record[20..24].try_into().unwrap())
            );
            assert_eq!(lookup.num_chunks, record[24]);
        }
        assert!(batch.drained_evictions > 0);
        assert_eq!(
            index_reader.lookup_dummy_many(2, 2).unwrap(),
            (index_reader.metadata.hash_fns * 2 * 2) as u64
        );

        let chunk_info = DirectTableInfo::from_chunks_file(&chunk_path).unwrap();
        let chunk_source = DirectChunkPackedBlockReader::open(chunk_info, 5).unwrap();
        let chunk_metadata = chunk_source.metadata().clone();
        let chunk_params = OramParams::with_leaves(
            chunk_source.logical_blocks(),
            chunk_source.block_payload_bytes(),
            chunk_source.logical_blocks().max(2).next_power_of_two(),
        )
        .unwrap()
        .with_bucket_size(2)
        .unwrap()
        .with_stash_capacity(128)
        .unwrap();
        let chunk_meta_store = MemPageStore::new(
            chunk_params.bucket_count(),
            circuit_meta_page_bytes(chunk_params.bucket_size),
        )
        .unwrap();
        let chunk_payload_store = MemPageStore::new(
            chunk_params.bucket_count(),
            circuit_payload_page_bytes(chunk_params.bucket_size, chunk_params.block_size),
        )
        .unwrap();
        let chunk_oram = CircuitOram::build_trusted_from_source(
            chunk_params,
            chunk_meta_store,
            chunk_payload_store,
            chunk_source,
            [42; 32],
        )
        .unwrap();
        let mut chunk_reader = CircuitDirectChunkReader::new(chunk_metadata, chunk_oram).unwrap();
        let got = chunk_reader.read_chunk(16, 2).unwrap();
        assert_eq!(got.payload, vec![16u8; DIRECT_CHUNK_RECORD_SIZE]);
        let got = chunk_reader.read_chunks(&[1, 7, 16], 2).unwrap();
        assert_eq!(got.reads.len(), 3);
        assert_eq!(got.reads[0].payload, vec![1u8; DIRECT_CHUNK_RECORD_SIZE]);
        assert_eq!(got.reads[1].payload, vec![7u8; DIRECT_CHUNK_RECORD_SIZE]);
        assert_eq!(got.reads[2].payload, vec![16u8; DIRECT_CHUNK_RECORD_SIZE]);
        assert!(got.drained_evictions > 0);
        assert_eq!(chunk_reader.read_dummy_many(3, 2).unwrap(), 6);
    }

    #[test]
    fn dataset_binding_canonical_encoding_and_digest_are_stable() {
        let binding = DirectOramDatasetBindingV1 {
            server_db_manifest_sha256: [1; 32],
            index_sha256: [2; 32],
            index_bytes: 50,
            index_records: 2,
            chunk_sha256: [3; 32],
            chunk_bytes: 120,
            chunk_records: 3,
            index_slots_per_bin: 4,
            index_hash_fns: 2,
            index_load_factor_ppb: 200_000_000,
            index_seed: 7,
        };
        binding.validate().unwrap();
        let encoded = binding.encode_canonical();
        assert_eq!(
            encoded.len(),
            DIRECT_ORAM_DATASET_BINDING_V1_DOMAIN.len() + 148
        );
        assert!(encoded.starts_with(DIRECT_ORAM_DATASET_BINDING_V1_DOMAIN));
        assert_eq!(
            hex::encode(binding.digest()),
            "37c671b912d061d465bf39d00f0f90eac867200b38463ba6f6ee102c5f43d234"
        );
        let mut changed = binding;
        changed.index_seed = 8;
        assert_ne!(binding.digest(), changed.digest());
    }

    #[test]
    fn metadata_v2_roundtrips_binding_and_legacy_v1_stays_unbound() {
        let dir = tempfile::tempdir().unwrap();
        let index_path = dir.path().join(DIRECT_INDEX_INPUT_FILE);
        write_index_records(&index_path, 2);
        let info = DirectTableInfo::from_index_file(&index_path, 4, 2, 0.20, 7).unwrap();
        let binding = DirectOramDatasetBindingV1 {
            server_db_manifest_sha256: [1; 32],
            index_sha256: [2; 32],
            index_bytes: 50,
            index_records: 2,
            chunk_sha256: [3; 32],
            chunk_bytes: 120,
            chunk_records: 3,
            index_slots_per_bin: 4,
            index_hash_fns: 2,
            index_load_factor_ppb: 200_000_000,
            index_seed: 7,
        };
        let bound = DirectTableMetadata::from_info(&info, 2)
            .unwrap()
            .bind_dataset(binding)
            .unwrap();
        let v2_path = dir.path().join("bound.metadata");
        bound.save(&v2_path).unwrap();
        let loaded = DirectTableMetadata::load(&v2_path).unwrap();
        assert_eq!(loaded.version, 2);
        assert_eq!(*loaded.require_dataset_binding().unwrap(), binding);

        // The V1 and V2 files keep their historical bytes: the shape before
        // the script-key width and the V3 binding existed.
        let v2_shape = |version, dataset_binding| DirectTableMetadataV2Legacy {
            version,
            level: bound.level,
            source_path: bound.source_path.clone(),
            source_file_bytes: bound.source_file_bytes,
            source_records: bound.source_records,
            total_items: bound.total_items,
            item_size: bound.item_size,
            items_per_block: bound.items_per_block,
            slots_per_bin: bound.slots_per_bin,
            hash_fns: bound.hash_fns,
            load_factor_ppb: bound.load_factor_ppb,
            seed: bound.seed,
            logical_blocks: bound.logical_blocks,
            block_payload_bytes: bound.block_payload_bytes,
            dataset_binding,
        };
        assert_eq!(
            fs::read(&v2_path).unwrap(),
            bincode::serialize(&v2_shape(2, Some(binding))).unwrap()
        );
        let v1_path = dir.path().join("unbound-v1.metadata");
        let unbound_v1 = DirectTableMetadata::from_info(&info, 2).unwrap();
        unbound_v1.save(&v1_path).unwrap();
        assert_eq!(
            fs::read(&v1_path).unwrap(),
            bincode::serialize(&v2_shape(1, None)).unwrap()
        );
        assert_eq!(DirectTableMetadata::load(&v1_path).unwrap(), unbound_v1);

        let legacy = DirectTableMetadataV1 {
            version: 1,
            level: bound.level,
            source_path: bound.source_path.clone(),
            source_file_bytes: bound.source_file_bytes,
            source_records: bound.source_records,
            total_items: bound.total_items,
            item_size: bound.item_size,
            items_per_block: bound.items_per_block,
            slots_per_bin: bound.slots_per_bin,
            hash_fns: bound.hash_fns,
            load_factor_ppb: bound.load_factor_ppb,
            seed: bound.seed,
            logical_blocks: bound.logical_blocks,
            block_payload_bytes: bound.block_payload_bytes,
        };
        let legacy_path = dir.path().join("legacy.metadata");
        fs::write(&legacy_path, bincode::serialize(&legacy).unwrap()).unwrap();
        let loaded_legacy = DirectTableMetadata::load(&legacy_path).unwrap();
        assert_eq!(loaded_legacy.version, 1);
        assert!(loaded_legacy.require_dataset_binding().is_err());
    }

    fn write_index_records(path: &Path, records: usize) {
        let mut file = File::create(path).unwrap();
        for idx in 0..records {
            let mut record = [0u8; DIRECT_INDEX_INPUT_RECORD_SIZE];
            for (byte_idx, byte) in record[..DIRECT_SCRIPT_HASH_SIZE].iter_mut().enumerate() {
                *byte = splitmix64(((idx * 257 + byte_idx) as u64) ^ 0xa5).to_le_bytes()[0];
            }
            let start_chunk = (idx as u32) * 3;
            record[20..24].copy_from_slice(&start_chunk.to_le_bytes());
            record[24] = (idx % 8 + 1) as u8;
            file.write_all(&record).unwrap();
        }
    }

    fn write_chunks(path: &Path, chunks: usize) {
        let mut file = File::create(path).unwrap();
        for idx in 0..chunks {
            file.write_all(&[idx as u8; DIRECT_CHUNK_RECORD_SIZE])
                .unwrap();
        }
    }

    fn read_test_record(path: &Path, record_idx: usize) -> Vec<u8> {
        let bytes = fs::read(path).unwrap();
        let start = record_idx * DIRECT_INDEX_INPUT_RECORD_SIZE;
        bytes[start..start + DIRECT_INDEX_INPUT_RECORD_SIZE].to_vec()
    }
}
