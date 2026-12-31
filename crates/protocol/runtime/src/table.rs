//! Database metadata loading for OnionPIR and Direct ORAM servers.

use crate::manifest::{hex_encode, DbManifest};
use crate::protocol::DatabaseProofBundle;
use pir_core::cuckoo::{HeaderAnchor, ANCHOR_MAGIC_V4_DELTA_XOR, ANCHOR_MAGIC_V4_SNAPSHOT_XOR};
use pir_core::merkle::Hash256;
use pir_core::params::{K, K_CHUNK};
use pir_core::seeds::{
    ChainAnchor, DeltaAnchor, DeltaSeeds, SnapshotSeeds, CHAIN_ANCHOR_BYTES, DELTA_ANCHOR_BYTES,
};
use std::fs;
use std::path::Path;

pub const ONION_CHUNK_CUCKOO_FILE: &str = "onion_chunk_cuckoo.bin";
pub const ONION_INDEX_META_FILE: &str = "onion_index_meta.bin";

pub const ONION_CHUNK_MAGIC: u64 = 0xBA7C_0010_0000_0001;
pub const ONION_INDEX_META_MAGIC: u64 = 0xBA7C_0010_0000_0002;
pub const ONION_CHUNK_HEADER_BYTES: usize = 36;
pub const ONION_INDEX_META_HEADER_BYTES: usize = 44;

/// Bytes of the chain anchor carried by an Onion file with `magic`, for base
/// magic `base`. Rejects any magic that is not DB V4.
pub fn onion_anchor_len(
    magic: u64,
    base: u64,
    db_label: &str,
    file_label: &str,
) -> Result<(bool, usize), String> {
    if magic == base ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR {
        Ok((true, CHAIN_ANCHOR_BYTES))
    } else if magic == base ^ ANCHOR_MAGIC_V4_DELTA_XOR {
        Ok((false, DELTA_ANCHOR_BYTES))
    } else {
        Err(format!(
            "[OnionPIR:{db_label}] Bad {file_label} magic: not a DB V4 table; got 0x{magic:016x} (base 0x{base:016x})"
        ))
    }
}

fn parse_header_anchor(
    bytes: &[u8],
    offset: usize,
    is_snapshot: bool,
    anchor_len: usize,
    label: &str,
) -> Result<HeaderAnchor, String> {
    let end = offset
        .checked_add(anchor_len)
        .ok_or_else(|| format!("{label}: anchor offset overflow"))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| format!("{label}: truncated chain anchor (need {end} bytes)"))?;
    if is_snapshot {
        ChainAnchor::from_bytes(slice)
            .map(HeaderAnchor::Snapshot)
            .map_err(|e| format!("{label}: invalid snapshot anchor: {e}"))
    } else {
        DeltaAnchor::from_bytes(slice)
            .map(HeaderAnchor::Delta)
            .map_err(|e| format!("{label}: invalid delta anchor: {e}"))
    }
}

/// Whether a database is a full UTXO snapshot or a delta between two heights.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DatabaseType {
    /// Full UTXO set at a single height (base_height is always 0).
    Full,
    /// Delta (new + spent UTXOs) between base_height and height.
    Delta,
}

pub struct DatabaseDescriptor {
    /// Human-readable name (e.g. "main", "delta_976083_977000").
    pub name: String,
    /// Full or delta.
    pub db_type: DatabaseType,
    /// Starting height (0 for full snapshots, >0 for deltas).
    pub base_height: u32,
    /// Snapshot height (full) or end height (delta).
    pub height: u32,
}

/// Metadata for a loaded DB V4 database.
pub struct MappedDatabase {
    pub descriptor: DatabaseDescriptor,
    pub index_bins_per_table: usize,
    pub chunk_bins_per_table: usize,
    pub total_packed_entries: usize,
    pub index_k: usize,
    pub chunk_k: usize,
    pub tag_seed: u64,
    pub index_master_seed: u64,
    pub chunk_master_seed: u64,
    pub anchor: Option<HeaderAnchor>,
    /// SHA-256 of the verified `MANIFEST.toml`. `None` only for in-memory tests.
    pub manifest_root: Option<Hash256>,
    pub manifest: Option<DbManifest>,
    /// Optional attested-builder proof sidecar served via `REQ_GET_DB_PROOF_V2`.
    pub db_proof_v2: Option<DatabaseProofBundle>,
}

impl MappedDatabase {
    /// A database served only through Direct ORAM (`oram_server`).
    pub fn direct_oram_only(
        descriptor: DatabaseDescriptor,
        manifest: DbManifest,
        manifest_root: Hash256,
        index_bins_per_table: usize,
        chunk_bins_per_table: usize,
        total_packed_entries: usize,
        anchor: HeaderAnchor,
    ) -> Result<Self, String> {
        if manifest.direct_oram.is_none() {
            return Err(format!(
                "[DB:{}] an ORAM-only database needs a [direct_oram] manifest section",
                descriptor.name
            ));
        }
        let (index_master_seed, tag_seed, chunk_master_seed) = derive_seeds(&anchor);
        println!(
            "[DB:{}] ORAM-only: Onion INDEX bins={}, CHUNK bins={}, packed={}, manifest root=sha256({}...)",
            descriptor.name,
            index_bins_per_table,
            chunk_bins_per_table,
            total_packed_entries,
            &hex_encode(&manifest_root)[..16]
        );
        Ok(MappedDatabase {
            descriptor,
            index_bins_per_table,
            chunk_bins_per_table,
            total_packed_entries,
            index_k: K,
            chunk_k: K_CHUNK,
            tag_seed,
            index_master_seed,
            chunk_master_seed,
            anchor: Some(anchor),
            manifest_root: Some(manifest_root),
            manifest: Some(manifest),
            db_proof_v2: None,
        })
    }

    /// Load a DB V4 database directory: verifies `MANIFEST.toml`, then parses
    /// `onion_index_meta.bin` and `onion_chunk_cuckoo.bin` headers and checks
    /// that their chain anchors agree and match the derived seeds.
    pub fn try_load(base_dir: &Path, descriptor: DatabaseDescriptor) -> Result<Self, String> {
        println!(
            "[DB:{}] Loading from {}",
            descriptor.name,
            base_dir.display()
        );
        let (manifest, manifest_root) = match DbManifest::load_and_verify(base_dir) {
            Ok(Some((m, root))) => {
                println!(
                    "  Manifest verified: {} files, root=sha256({}...)",
                    m.files.len(),
                    &hex_encode(&root)[..16]
                );
                (m, root)
            }
            Ok(None) => {
                return Err(format!(
                    "[DB:{}] no MANIFEST.toml in {}: generate one with \
                     scripts/build_db_manifest.sh. Refusing to load.",
                    descriptor.name,
                    base_dir.display()
                ))
            }
            Err(e) => {
                return Err(format!(
                    "[DB:{}] manifest verification failed: {}. Refusing to load.",
                    descriptor.name, e
                ))
            }
        };

        let refuse =
            |error: String| format!("[DB:{}] {}. Refusing to load.", descriptor.name, error);
        let meta_path = base_dir.join(ONION_INDEX_META_FILE);
        let meta_bytes = fs::read(&meta_path)
            .map_err(|e| refuse(format!("read {}: {e}", meta_path.display())))?;
        if meta_bytes.len() < ONION_INDEX_META_HEADER_BYTES {
            return Err(refuse(format!(
                "onion index meta is {} bytes, too short for its header",
                meta_bytes.len()
            )));
        }
        let im_magic = u64::from_le_bytes(meta_bytes[0..8].try_into().unwrap());
        let (im_snap, im_anchor_len) = onion_anchor_len(
            im_magic,
            ONION_INDEX_META_MAGIC,
            &descriptor.name,
            "onion index meta",
        )
        .map_err(refuse)?;
        let index_k = u32::from_le_bytes(meta_bytes[8..12].try_into().unwrap()) as usize;
        let index_bins_per_table =
            u32::from_le_bytes(meta_bytes[20..24].try_into().unwrap()) as usize;
        let index_master_seed = u64::from_le_bytes(meta_bytes[24..32].try_into().unwrap());
        let tag_seed = u64::from_le_bytes(meta_bytes[32..40].try_into().unwrap());
        let slot_size = u32::from_le_bytes(meta_bytes[40..44].try_into().unwrap()) as usize;
        if slot_size != pir_core::params::ONION_INDEX_SLOT_V3_SIZE {
            return Err(refuse(format!(
                "unexpected Onion INDEX slot size {slot_size}, expected {}",
                pir_core::params::ONION_INDEX_SLOT_V3_SIZE
            )));
        }
        let im_anchor = parse_header_anchor(
            &meta_bytes,
            ONION_INDEX_META_HEADER_BYTES,
            im_snap,
            im_anchor_len,
            "onion index meta",
        )
        .map_err(refuse)?;

        let chunk_path = base_dir.join(ONION_CHUNK_CUCKOO_FILE);
        let chunk_bytes = fs::read(&chunk_path)
            .map_err(|e| refuse(format!("read {}: {e}", chunk_path.display())))?;
        if chunk_bytes.len() < ONION_CHUNK_HEADER_BYTES {
            return Err(refuse(format!(
                "onion chunk cuckoo is {} bytes, too short for its header",
                chunk_bytes.len()
            )));
        }
        let ch_magic = u64::from_le_bytes(chunk_bytes[0..8].try_into().unwrap());
        let (ch_snap, ch_anchor_len) = onion_anchor_len(
            ch_magic,
            ONION_CHUNK_MAGIC,
            &descriptor.name,
            "onion chunk cuckoo",
        )
        .map_err(refuse)?;
        let chunk_k = u32::from_le_bytes(chunk_bytes[8..12].try_into().unwrap()) as usize;
        let chunk_bins_per_table =
            u32::from_le_bytes(chunk_bytes[16..20].try_into().unwrap()) as usize;
        let chunk_master_seed = u64::from_le_bytes(chunk_bytes[20..28].try_into().unwrap());
        let total_packed_entries =
            u32::from_le_bytes(chunk_bytes[28..32].try_into().unwrap()) as usize;
        let ch_anchor = parse_header_anchor(
            &chunk_bytes,
            ONION_CHUNK_HEADER_BYTES,
            ch_snap,
            ch_anchor_len,
            "onion chunk cuckoo",
        )
        .map_err(refuse)?;

        if im_anchor != ch_anchor {
            return Err(refuse(
                "onion index meta and chunk cuckoo chain anchors differ".into(),
            ));
        }
        let (exp_idx, exp_tag, exp_chunk) = derive_seeds(&im_anchor);
        if index_master_seed != exp_idx || tag_seed != exp_tag || chunk_master_seed != exp_chunk {
            return Err(refuse(
                "onion header seeds do not match the chain anchor".into(),
            ));
        }

        println!(
            "  Onion DB V4: INDEX K={} bins={}, CHUNK K={} bins={}, packed={}",
            index_k, index_bins_per_table, chunk_k, chunk_bins_per_table, total_packed_entries
        );

        Ok(MappedDatabase {
            descriptor,
            index_bins_per_table,
            chunk_bins_per_table,
            total_packed_entries,
            index_k,
            chunk_k,
            tag_seed,
            index_master_seed,
            chunk_master_seed,
            anchor: Some(im_anchor),
            manifest: Some(manifest),
            manifest_root: Some(manifest_root),
            db_proof_v2: None,
        })
    }
}

fn derive_seeds(anchor: &HeaderAnchor) -> (u64, u64, u64) {
    match anchor {
        HeaderAnchor::Snapshot(a) => {
            let s = SnapshotSeeds::derive_v3(a);
            (s.index_master, s.index_tag, s.chunk_master)
        }
        HeaderAnchor::Delta(a) => {
            let s = DeltaSeeds::derive_v3(a);
            (s.index_master, s.index_tag, s.chunk_master)
        }
    }
}

/// Server state holding multiple databases plus the long-lived
/// channel-encryption pubkey.
pub struct ServerState {
    pub databases: Vec<MappedDatabase>,
    pub server_static_pub: [u8; 32],
    pub server_static_kem_ek: Vec<u8>,
    pub ark_pem: Vec<u8>,
    pub ask_pem: Vec<u8>,
    pub vcek_pem: Vec<u8>,
    pub announcement_bundle: Option<Vec<u8>>,
}

impl ServerState {
    pub fn get_db(&self, db_id: u8) -> Option<&MappedDatabase> {
        self.databases.get(db_id as usize)
    }
}

#[cfg(test)]
mod tests;
