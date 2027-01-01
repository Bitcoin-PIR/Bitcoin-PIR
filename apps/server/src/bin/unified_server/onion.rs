use crate::cli::ServerRole;
use crate::unsafe_debug_log;
use memmap2::Mmap;
use onionpir::{self, KeyStore, Server as PirServer};
use rayon::prelude::*;
use runtime::table::{
    MappedDatabase, ONION_CHUNK_CUCKOO_FILE, ONION_CHUNK_HEADER_BYTES, ONION_CHUNK_MAGIC,
    ONION_INDEX_META_FILE, ONION_INDEX_META_MAGIC,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};

// ─── OnionPIR worker thread ─────────────────────────────────────────────────

pub(crate) enum PirCommand {
    RegisterKeys {
        client_id: u64,
        galois_keys: Vec<u8>,
        gsw_keys: Vec<u8>,
        /// `false` if a blob was malformed; nothing is registered then.
        reply: oneshot::Sender<bool>,
    },
    RemoveClient {
        client_id: u64,
    },
    ReleaseMemory,
    AnswerBatch {
        client_id: u64,
        level: u8,
        round_id: u16,
        queries: Vec<Vec<u8>>,
        reply: oneshot::Sender<Result<Vec<Vec<u8>>, String>>,
    },
}

pub(crate) fn validate_onion_batch_query_count(
    level: u8,
    actual: usize,
    k_index: usize,
    k_chunk: usize,
) -> Result<&'static str, String> {
    let (name, expected) = match level {
        0 => ("index", 2 * k_index),
        1 => ("chunk", k_chunk),
        _ => return Err(format!("unknown OnionPIR level {level}")),
    };
    if actual != expected {
        return Err(format!(
            "expected {expected} queries for {name}, got {actual}"
        ));
    }
    Ok(name)
}

// ─── OnionPIR file paths + headers ──────────────────────────────────────────
//
// Two directories per database. The database directory holds the raw tables
// and what clients verify against (cuckoo tables, INDEX meta, tree-tops,
// roots); for a production database it is attested. The derived directory
// holds the NTT-form tables `onion_prepare` made from the raw ones for this
// build's FHE parameters, with a DERIVED.toml checked at start-up
// (`pir_runtime_core::onion_derived`).

// Derived: shared CHUNK store, `[level][entry]` u64 over E + 1 entries. Entry
// E is all zero; empty bins and shape padding point to it.
pub(crate) const ONION_NTT_FILE: &str = pir_runtime_core::onion_derived::SHARED_NTT_FILENAME;
// Derived: consolidated INDEX tables. Layout:
//   [master header 32B: magic u64 | K u64 | per_group_bytes u64 | reserved u64]
//   [group_0: per_group_bytes] [group_1: per_group_bytes] ... [group_{K-1}]
// Each per-group slice is exactly what OnionPIR's save_db_to_file produced
// (standard preproc header + NTT-form data) and is passed into
// PirServer::load_db_from_bytes — zero-copy via one outer mmap.
pub(crate) const ONION_INDEX_ALL_FILE: &str = pir_runtime_core::onion_derived::INDEX_ALL_FILENAME;

pub(crate) const ONION_INDEX_ALL_MAGIC: u64 = 0xBA7C_0010_0000_0003;
pub(crate) const ONION_INDEX_ALL_HEADER_BYTES: usize = 32;

/// Bytes of the chain anchor an onion file with this magic carries, for the
/// file's base magic `base`. Rejects any magic that is not DB V4.
pub(crate) fn onion_anchor_len(
    magic: u64,
    base: u64,
    db_label: &str,
    file_label: &str,
) -> Result<usize, String> {
    pir_runtime_core::table::onion_anchor_len(magic, base, db_label, file_label).map(|(_, len)| len)
}

/// Refuse to serve OnionPIR tables whose seeds differ from the loaded DB V4
/// database metadata.
pub(crate) fn check_onion_matches_db(
    db_label: &str,
    db: &MappedDatabase,
    ch: &OnionChunkHeader,
    im: &OnionIndexMeta,
) -> Result<(), String> {
    if im.master_seed != db.index_master_seed || im.tag_seed != db.tag_seed {
        return Err(format!(
            "[OnionPIR:{db_label}] Onion INDEX seeds differ from the database's INDEX seeds"
        ));
    }
    if ch.master_seed != db.chunk_master_seed {
        return Err(format!(
            "[OnionPIR:{db_label}] Onion CHUNK seed differs from the database's CHUNK seed"
        ));
    }
    Ok(())
}

pub(crate) struct OnionChunkHeader {
    pub(crate) k_chunk: usize,
    pub(crate) bins_per_table: usize,
    pub(crate) num_packed_entries: usize,
    /// CHUNK cuckoo master seed, derived from the chain anchor. Layout:
    /// magic(8) k_chunk(4) cuckoo_hashes(4) bins(4) master_seed(8) ...
    pub(crate) master_seed: u64,
    /// Byte offset where the per-group bin→entry-id tables begin. The
    /// chain anchor is written between the 36-byte header and the tables.
    pub(crate) data_offset: usize,
}

pub(crate) fn read_onion_chunk_header(
    data: &[u8],
    db_label: &str,
) -> Result<OnionChunkHeader, String> {
    // The fields read below occupy the first 32 header bytes.
    if data.len() < 32 {
        return Err(format!(
            "[OnionPIR:{db_label}] onion chunk cuckoo is {} bytes, too short for its header",
            data.len()
        ));
    }
    let magic = u64::from_le_bytes(data[0..8].try_into().unwrap());
    // The anchor sits between the header and the per-group tables.
    let anchor_len = onion_anchor_len(magic, ONION_CHUNK_MAGIC, db_label, "onion chunk cuckoo")?;
    Ok(OnionChunkHeader {
        k_chunk: u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize,
        bins_per_table: u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize,
        master_seed: u64::from_le_bytes(data[20..28].try_into().unwrap()),
        num_packed_entries: u32::from_le_bytes(data[28..32].try_into().unwrap()) as usize,
        data_offset: ONION_CHUNK_HEADER_BYTES + anchor_len,
    })
}

pub(crate) struct OnionIndexMeta {
    pub(crate) k: usize,
    pub(crate) bins_per_table: usize,
    pub(crate) slots_per_bin: usize,
    pub(crate) tag_seed: u64,
    pub(crate) slot_size: usize,
    /// INDEX cuckoo master seed, derived from the chain anchor. Layout:
    /// magic(8) k(4) cuckoo_hashes(4) slots_per_bin(4) bins(4) master_seed(8) tag_seed(8) slot_size(4)
    pub(crate) master_seed: u64,
}

pub(crate) fn read_onion_index_meta(data: &[u8], db_label: &str) -> Result<OnionIndexMeta, String> {
    // The fields read below occupy the first 44 header bytes.
    if data.len() < 44 {
        return Err(format!(
            "[OnionPIR:{db_label}] onion index meta is {} bytes, too short for its header",
            data.len()
        ));
    }
    let magic = u64::from_le_bytes(data[0..8].try_into().unwrap());
    onion_anchor_len(magic, ONION_INDEX_META_MAGIC, db_label, "onion index meta")?;
    let slot_size = u32::from_le_bytes(data[40..44].try_into().unwrap()) as usize;
    // 8-byte tag, entry id, byte offset, entry count.
    if slot_size != 15 {
        return Err(format!(
            "[OnionPIR:{db_label}] unexpected Onion INDEX slot size {slot_size}, expected 15"
        ));
    }
    Ok(OnionIndexMeta {
        k: u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize,
        bins_per_table: u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize,
        slots_per_bin: u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize,
        master_seed: u64::from_le_bytes(data[24..32].try_into().unwrap()),
        tag_seed: u64::from_le_bytes(data[32..40].try_into().unwrap()),
        slot_size,
    })
}

/// The OnionPIR Merkle trees of a database: binary trees, 75 for INDEX and
/// one for CHUNK, whose bottom levels of siblings are stored in every bin.
pub(crate) struct OnionPirMerkleInfo {
    pub(crate) arity: usize,
    /// Sibling levels stored in every bin.
    pub(crate) in_bin_levels: usize,
    /// SHA256 of the concatenated per-tree roots — the §2f trust anchor.
    pub(crate) super_root_hex: String,
    /// `merkle_onion_tree_tops.bin` verbatim; served whole on either
    /// INDEX/DATA TREE_TOP request.
    pub(crate) tree_tops: Vec<u8>,
    /// Number of INDEX trees (= INDEX PBC group count).
    pub(crate) index_k: usize,
    /// Number of DATA trees.
    pub(crate) data_k: usize,
}

#[derive(Clone)]
pub(crate) struct OnionPirInfo {
    pub(crate) total_packed_entries: u32,
    pub(crate) index_bins_per_table: u32,
    pub(crate) chunk_bins_per_table: u32,
    pub(crate) index_k: u8,
    pub(crate) chunk_k: u8,
    pub(crate) tag_seed: u64,
    pub(crate) index_slots_per_bin: u16,
    pub(crate) index_slot_size: u8,
    pub(crate) chunk_slot_size: u32,
    /// INDEX/CHUNK cuckoo master seeds, derived from the chain anchor and
    /// delivered to the standalone OnionPIR TS client so it computes
    /// placements with the server's seed.
    pub(crate) index_master_seed: u64,
    pub(crate) chunk_master_seed: u64,
    /// Bytes of NTT-form INDEX data (`onion_index_all.bin`) and of the
    /// shared CHUNK NTT store; what an INDEX / CHUNK query streams through,
    /// hence what its gas is proportional to (docs/CREDITS.md).
    pub(crate) index_ntt_bytes: u64,
    pub(crate) chunk_ntt_bytes: u64,
}

impl OnionPirInfo {
    /// What an INDEX / CHUNK query streams through, for the gas table.
    pub(crate) fn geometry(&self) -> pir_credit::gas::OnionGeometry {
        pir_credit::gas::OnionGeometry {
            index_ntt_bytes: self.index_ntt_bytes,
            chunk_ntt_bytes: self.chunk_ntt_bytes,
        }
    }
}

/// Load the OnionPIR tables of every database that has them and start one
/// worker thread per database. Tables that exist but cannot be served are
/// an error naming the database.
#[allow(clippy::type_complexity)]
pub(crate) fn setup_onionpir_workers(
    args: &crate::cli::CliArgs,
    db_paths: &[(u8, String, std::path::PathBuf, std::path::PathBuf)],
    databases: &[MappedDatabase],
    memory_pressure: Arc<pir_server_common::memory_pressure::MemoryPressureGate>,
) -> Result<
    (
        Vec<Option<Arc<mpsc::Sender<PirCommand>>>>,
        Vec<Option<Arc<AtomicBool>>>,
        Vec<Option<OnionPirInfo>>,
        Vec<Option<OnionPirMerkleInfo>>,
    ),
    String,
> {
    // ── Set up OnionPIR per-DB (primary only, if data available) ──────────
    //
    // Each database can have its own OnionPIR data. Loading is per-DB:
    //   onionpir_txs[db_id]    = Some(channel) if db has OnionPIR data
    //   onionpir_infos[db_id]  = Some(info)    if db has OnionPIR data
    //   onionpir_merkle[db_id] = Some(info)    if db has OnionPIR Merkle data
    //
    // db_paths was already populated alongside `all_databases` above; it's
    // a list of (db_id, label, source_dir) for every loaded database.

    let num_total_dbs = db_paths.len();
    let mut onionpir_txs: Vec<Option<Arc<mpsc::Sender<PirCommand>>>> = vec![None; num_total_dbs];
    let mut onionpir_release_flags: Vec<Option<Arc<AtomicBool>>> = vec![None; num_total_dbs];
    let mut onionpir_infos: Vec<Option<OnionPirInfo>> = (0..num_total_dbs).map(|_| None).collect();
    let mut onionpir_merkle_per_db: Vec<Option<OnionPirMerkleInfo>> =
        (0..num_total_dbs).map(|_| None).collect();

    if args.role == ServerRole::Primary {
        // Every parameter the derived tables depend on. Also the first use of
        // the FHE parameters, before any per-database worker thread starts.
        let params_id = onionpir::params_id();
        for (db_id, db_label, db_dir, derived_dir) in db_paths {
            let chunk_cuckoo_path = db_dir.join(ONION_CHUNK_CUCKOO_FILE);
            let index_meta_path = db_dir.join(ONION_INDEX_META_FILE);
            if !chunk_cuckoo_path.exists() || !index_meta_path.exists() {
                println!(
                    "[OnionPIR:{}] Not available (no OnionPIR tables in {})",
                    db_label,
                    db_dir.display()
                );
                continue;
            }
            if !derived_dir
                .join(pir_runtime_core::onion_derived::DERIVED_FILENAME)
                .exists()
            {
                println!(
                    "[OnionPIR:{}] Not available: no derived tables in {}. Run `unified_server prepare-onion {} {}`.",
                    db_label,
                    derived_dir.display(),
                    db_dir.display(),
                    derived_dir.display()
                );
                continue;
            }
            println!("[OnionPIR:{}] Loading data...", db_label);
            // A derived directory that exists must belong to this database
            // and to this build: serving stale tables would fail every
            // client's Merkle check.
            let t_check = Instant::now();
            if let Err(e) = pir_runtime_core::onion_derived::OnionDerived::load_and_check(
                db_dir,
                derived_dir,
                &params_id,
                !args.onion_skip_table_hashes,
            ) {
                return Err(format!(
                    "[OnionPIR:{db_label}] {e}. Remove {} and run `unified_server prepare-onion {} {}`.",
                    derived_dir.display(),
                    db_dir.display(),
                    derived_dir.display()
                ));
            }
            println!(
                "  Derived tables: {} ({}, {:.1?})",
                derived_dir.display(),
                if args.onion_skip_table_hashes {
                    "table hashes not checked"
                } else {
                    "table hashes checked"
                },
                t_check.elapsed()
            );

            let ntt_path = derived_dir.join(ONION_NTT_FILE);
            let index_all_path = derived_dir.join(ONION_INDEX_ALL_FILE);

            // Read OnionPIR-specific headers
            let read = |path: &std::path::Path| {
                std::fs::read(path)
                    .map_err(|e| format!("[OnionPIR:{db_label}] read {}: {e}", path.display()))
            };
            let cuckoo_data = read(&chunk_cuckoo_path)?;
            let ch = read_onion_chunk_header(&cuckoo_data, db_label)?;
            let meta_data = read(&index_meta_path)?;
            let im = read_onion_index_meta(&meta_data, db_label)?;
            let db = &databases[*db_id as usize];
            check_onion_matches_db(db_label, db, &ch, &im)?;
            // A bin carries its Merkle siblings in its last 256 bytes; the
            // slots fill the rest.
            let payload = pir_core::onion_merkle_v3::payload_bytes(
                onionpir::params_info(0).entry_size as usize,
            )
            .expect("OnionPIR entry too small for the DB V4 Merkle path");
            if im.slots_per_bin != payload / im.slot_size {
                return Err(format!(
                    "[OnionPIR:{db_label}] INDEX slots do not fill the DB V4 bin payload: \
                     {} slots per bin, expected {}",
                    im.slots_per_bin,
                    payload / im.slot_size
                ));
            }

            println!(
                "  Chunk: K={}, bins={}, packed={}",
                ch.k_chunk, ch.bins_per_table, ch.num_packed_entries
            );
            println!(
                "  Index: K={}, bins={}, slots_per_bin={}",
                im.k, im.bins_per_table, im.slots_per_bin
            );

            onionpir_infos[*db_id as usize] = Some(OnionPirInfo {
                total_packed_entries: ch.num_packed_entries as u32,
                index_bins_per_table: im.bins_per_table as u32,
                chunk_bins_per_table: ch.bins_per_table as u32,
                index_k: im.k as u8,
                chunk_k: ch.k_chunk as u8,
                tag_seed: im.tag_seed,
                index_slots_per_bin: im.slots_per_bin as u16,
                index_slot_size: im.slot_size as u8,
                chunk_slot_size: onionpir::params_info(0).entry_size as u32,
                index_master_seed: im.master_seed,
                chunk_master_seed: ch.master_seed,
                index_ntt_bytes: std::fs::metadata(&index_all_path)
                    .map(|m| m.len())
                    .unwrap_or(0),
                chunk_ntt_bytes: std::fs::metadata(&ntt_path).map(|m| m.len()).unwrap_or(0),
            });

            // Parse chunk cuckoo tables. ch.data_offset accounts for the
            // chain anchor that sits between the header and the tables
            // (see OnionChunkHeader).
            let header_size = ch.data_offset;
            let expected_cuckoo_len = ch
                .k_chunk
                .checked_mul(ch.bins_per_table)
                .and_then(|n| n.checked_mul(4))
                .and_then(|n| n.checked_add(header_size));
            if expected_cuckoo_len.is_none_or(|n| cuckoo_data.len() < n) {
                return Err(format!(
                    "[OnionPIR:{db_label}] onion chunk cuckoo {} is {} bytes, too short for \
                     K={} x {} bins after its {}-byte header",
                    chunk_cuckoo_path.display(),
                    cuckoo_data.len(),
                    ch.k_chunk,
                    ch.bins_per_table,
                    header_size
                ));
            }
            let mut chunk_tables: Vec<Vec<u32>> = Vec::with_capacity(ch.k_chunk);
            for g in 0..ch.k_chunk {
                let offset = header_size + g * ch.bins_per_table * 4;
                let mut table = Vec::with_capacity(ch.bins_per_table);
                for b in 0..ch.bins_per_table {
                    let pos = offset + b * 4;
                    let eid = u32::from_le_bytes(cuckoo_data[pos..pos + 4].try_into().unwrap());
                    table.push(eid);
                }
                chunk_tables.push(table);
            }

            // Load NTT store and verify its exact byte length before publishing the worker.
            let map = |path: &std::path::Path| {
                let file = std::fs::File::open(path)
                    .map_err(|e| format!("[OnionPIR:{db_label}] open {}: {e}", path.display()))?;
                unsafe { Mmap::map(&file) }
                    .map_err(|e| format!("[OnionPIR:{db_label}] mmap {}: {e}", path.display()))
            };
            let ntt_mmap = map(&ntt_path)?;
            let expected_ntt_bytes =
                onionpir::params_info(0).coeff_val_cnt * (ch.num_packed_entries as u64 + 1) * 8;
            if ntt_mmap.len() as u64 != expected_ntt_bytes {
                return Err(format!(
                    "[OnionPIR:{}] shared store is {} bytes, expected {}",
                    db_label,
                    ntt_mmap.len(),
                    expected_ntt_bytes,
                ));
            }
            println!("  NTT store: {:.2} GB", ntt_mmap.len() as f64 / 1e9);
            // Load consolidated INDEX file (onion_index_all.bin). Single mmap;
            // we parse the 32-byte master header here and hand per-group slices
            // to the PIR worker thread, which in turn feeds each slice into
            // `PirServer::load_db_from_bytes` (zero-copy aliased pointer).
            let index_all_mmap = map(&index_all_path)?;
            {
                if index_all_mmap.len() < ONION_INDEX_ALL_HEADER_BYTES {
                    return Err(format!(
                        "[OnionPIR:{db_label}] {}: file too small ({} bytes) for index_all master header",
                        index_all_path.display(),
                        index_all_mmap.len(),
                    ));
                }
                let magic = u64::from_le_bytes(index_all_mmap[0..8].try_into().unwrap());
                let file_k = u64::from_le_bytes(index_all_mmap[8..16].try_into().unwrap()) as usize;
                let file_per_group =
                    u64::from_le_bytes(index_all_mmap[16..24].try_into().unwrap()) as usize;
                let anchor_len = onion_anchor_len(
                    magic,
                    ONION_INDEX_ALL_MAGIC,
                    db_label,
                    "onion index-all master",
                )?;
                if file_k != im.k {
                    return Err(format!(
                        "[OnionPIR:{db_label}] {}: K mismatch (file says {}, meta says {})",
                        index_all_path.display(),
                        file_k,
                        im.k,
                    ));
                }
                // The K per-group payloads occupy [HEADER .. HEADER + K*per_group);
                // the chain anchor follows as a trailer.
                let expected_len = file_k
                    .checked_mul(file_per_group)
                    .and_then(|n| n.checked_add(ONION_INDEX_ALL_HEADER_BYTES + anchor_len));
                if expected_len != Some(index_all_mmap.len()) {
                    return Err(format!(
                        "[OnionPIR:{db_label}] {}: total size mismatch (expected {}, got {})",
                        index_all_path.display(),
                        expected_len
                            .map_or_else(|| "more than usize::MAX".into(), |n| n.to_string()),
                        index_all_mmap.len(),
                    ));
                }
                println!(
                    "  Index-all: K={}, per_group={:.2} MB, total={:.2} MB",
                    file_k,
                    file_per_group as f64 / 1e6,
                    index_all_mmap.len() as f64 / 1e6,
                );
            }
            let index_all_per_group =
                u64::from_le_bytes(index_all_mmap[16..24].try_into().unwrap()) as usize;

            let merkle_tree_tops: Option<Vec<u8>> = {
                let p = db_dir.join("merkle_onion_tree_tops.bin");
                if p.exists() {
                    Some(read(&p)?)
                } else {
                    None
                }
            };
            let merkle_super_root: Option<Vec<u8>> = {
                let p = db_dir.join("merkle_onion_root.bin");
                if p.exists() {
                    Some(read(&p)?)
                } else {
                    None
                }
            };

            // A database has OnionPIR Merkle iff its tree-top blob is on disk.
            let super_root_hex = merkle_super_root
                .as_ref()
                .map(|r| r.iter().map(|b| format!("{:02x}", b)).collect::<String>())
                .unwrap_or_default();
            if let Some(tree_tops) = merkle_tree_tops {
                onionpir_merkle_per_db[*db_id as usize] = Some(OnionPirMerkleInfo {
                    arity: 2,
                    in_bin_levels: pir_core::onion_merkle_v3::IN_BIN_LEVELS,
                    super_root_hex,
                    tree_tops,
                    index_k: im.k,
                    data_k: 1,
                });
            }

            let k_index = im.k;
            let k_chunk = ch.k_chunk;
            let num_packed_entries = ch.num_packed_entries;
            let index_bins = im.bins_per_table;
            let chunk_bins = ch.bins_per_table;
            let index_all_per_group_for_worker = index_all_per_group;
            let worker_label = db_label.clone();

            let (tx, mut pir_rx) = mpsc::channel::<PirCommand>(64);
            let release_requested = Arc::new(AtomicBool::new(false));
            let worker_release_flag = Arc::clone(&release_requested);
            let worker_memory_pressure = Arc::clone(&memory_pressure);
            onionpir_txs[*db_id as usize] = Some(Arc::new(tx));
            onionpir_release_flags[*db_id as usize] = Some(release_requested);

            // Spawn PIR worker thread (one per DB)
            std::thread::spawn(move || {
                // OnionPIRv2 port: KeyStore::new() takes no args now.
                let key_store = Box::new(KeyStore::new());

                // Set up chunk servers.
                //
                // OnionPIRv2 port (commit 6 / runtime-num_pt update): post the
                // upstream `target_num_pt` refactor (`fb14f4e447b...`),
                // `params_info(chunk_bins)` returns the LOCAL per-instance
                // shape (small server sized for `chunk_bins` ~37K plaintexts).
                // That's what each chunk worker's PirServer needs.
                let p_chunk = onionpir::params_info(chunk_bins as u64);
                let padded_chunk = p_chunk.num_entries as usize;
                // SAFETY: `ntt_mmap` is page-aligned and a whole number of
                // u64 (asserted below); it is moved into this worker-thread
                // closure and outlives every `PirServer` attached to it.
                let ntt_u64_slice: &[u64] = unsafe {
                    std::slice::from_raw_parts(ntt_mmap.as_ptr() as *const u64, ntt_mmap.len() / 8)
                };

                // The store holds every packed entry once, then one all-zero
                // entry (`onion_prepare`): `[level][entry]` u64.
                let coeff_val_cnt = onionpir::params_info(0).coeff_val_cnt as usize;
                let chunk_shared_num_entries = num_packed_entries as u64 + 1;
                assert_eq!(
                    ntt_mmap.len() as u64,
                    coeff_val_cnt as u64 * chunk_shared_num_entries * 8,
                    "[OnionPIR:{}] shared store is {} bytes, expected {} levels x ({} entries + 1) x 8",
                    worker_label,
                    ntt_mmap.len(),
                    coeff_val_cnt,
                    num_packed_entries,
                );
                let zero_entry = num_packed_entries as u32;

                let mut chunk_index_tables: Vec<Vec<u32>> = Vec::with_capacity(k_chunk);
                let mut chunk_servers: Vec<PirServer> = Vec::with_capacity(k_chunk);
                for (g, chunk_table) in chunk_tables.iter().enumerate().take(k_chunk) {
                    let mut server = PirServer::new(chunk_bins as u64);
                    // Empty bins and shape padding read the zero entry: an
                    // empty bin's Merkle leaf is the hash of a zero bin.
                    let mut index_table = vec![zero_entry; padded_chunk];
                    for bin in 0..chunk_bins {
                        let eid = chunk_table[bin];
                        if eid != u32::MAX {
                            index_table[bin] = eid;
                        }
                    }
                    unsafe {
                        // `set_shared_database` checks every index against
                        // the store size and returns false on a bad table.
                        assert!(
                            server.set_shared_database(
                                ntt_u64_slice,
                                chunk_shared_num_entries,
                                &index_table,
                            ),
                            "set_shared_database failed (chunk worker {} \
                             group {}; chunk_shared_num_entries={}, \
                             index_table.len={}, local_num_pt={})",
                            worker_label,
                            g,
                            chunk_shared_num_entries,
                            index_table.len(),
                            p_chunk.num_plaintexts,
                        );
                        // OnionPIRv2 port: `set_key_store` takes Option now.
                        server.set_key_store(Some(&key_store));
                    }
                    chunk_index_tables.push(index_table);
                    chunk_servers.push(server);
                }
                println!(
                    "  [OnionPIR:{}] {} chunk servers ready",
                    worker_label, k_chunk
                );

                // Set up index servers — each slices into the consolidated
                // onion_index_all.bin mmap via load_db_from_bytes (zero-copy).
                // The mmap handle must outlive every PirServer that aliases
                // it, which is satisfied by moving `index_all_mmap` into this
                // worker thread closure — the mmap drops only when the
                // thread exits, which happens on process shutdown.
                let mut index_servers: Vec<PirServer> = Vec::with_capacity(k_index);
                for b in 0..k_index {
                    let off = ONION_INDEX_ALL_HEADER_BYTES + b * index_all_per_group_for_worker;
                    let end = off + index_all_per_group_for_worker;
                    let slice = &index_all_mmap[off..end];
                    let mut server = PirServer::new(index_bins as u64);
                    // SAFETY: `index_all_mmap` is owned by this worker thread
                    // and lives as long as `server`. The PirServer will NOT
                    // munmap the borrowed buffer on drop (fd = -1 path inside
                    // load_db_from_borrowed).
                    assert!(
                        unsafe { server.load_db_from_borrowed(slice) },
                        "Failed to load index group {} from consolidated index_all (offset {}, len {})",
                        b, off, slice.len(),
                    );
                    // OnionPIRv2 port: `set_key_store` takes Option now.
                    unsafe {
                        server.set_key_store(Some(&key_store));
                    }
                    index_servers.push(server);
                }
                println!(
                    "  [OnionPIR:{}] {} index servers ready (via onion_index_all.bin mmap)",
                    worker_label, k_index
                );

                // Event loop
                let mut registered_clients: HashSet<u64> = HashSet::new();
                let mapped_bytes = ntt_mmap.len().saturating_add(index_all_mmap.len());
                let release_now = |clients: &mut HashSet<u64>| {
                    let cleared = clients.len();
                    for id in clients.drain() {
                        key_store.remove(id);
                    }
                    pir_server_common::memory_pressure::advise_dontneed(
                        ntt_mmap.as_ptr(),
                        ntt_mmap.len(),
                    );
                    pir_server_common::memory_pressure::advise_dontneed(
                        index_all_mmap.as_ptr(),
                        index_all_mmap.len(),
                    );
                    println!(
                        "  [OnionPIR:{worker_label}] released memory (cleared {cleared} client key(s), advised {:.2} GB mapped tables)",
                        mapped_bytes as f64 / 1e9
                    );
                };
                while let Some(cmd) = pir_rx.blocking_recv() {
                    match cmd {
                        PirCommand::RegisterKeys {
                            client_id,
                            galois_keys,
                            gsw_keys,
                            reply,
                        } => {
                            let t = Instant::now();
                            // Both blobs or neither: a client with one key
                            // would fail every query.
                            let accepted = key_store.set_galois_keys(client_id, &galois_keys)
                                && key_store.set_gsw_key(client_id, &gsw_keys);
                            if accepted {
                                registered_clients.insert(client_id);
                            } else {
                                key_store.remove(client_id);
                                registered_clients.remove(&client_id);
                            }
                            unsafe_debug_log!(
                                "  [OnionPIR:{}] client {} keys {} in {:.2?}",
                                worker_label,
                                client_id,
                                if accepted { "registered" } else { "rejected" },
                                t.elapsed()
                            );
                            let _ = reply.send(accepted);
                        }
                        PirCommand::RemoveClient { client_id } => {
                            if registered_clients.remove(&client_id) {
                                key_store.remove(client_id);
                            }
                        }
                        PirCommand::ReleaseMemory => {
                            worker_release_flag.store(false, Ordering::Release);
                            release_now(&mut registered_clients);
                        }
                        PirCommand::AnswerBatch {
                            client_id,
                            level,
                            round_id,
                            queries,
                            reply,
                        } => {
                            if worker_memory_pressure.is_yielding() {
                                if worker_release_flag.swap(false, Ordering::AcqRel) {
                                    release_now(&mut registered_clients);
                                }
                                let _ = reply.send(Err(
                                    pir_server_common::memory_pressure::OVERLOADED_MESSAGE
                                        .to_owned(),
                                ));
                                continue;
                            }
                            let t = Instant::now();
                            // OnionPIRv2 port (2402b16): rayon-parallel `answer_query`
                            // across the per-group PirServer Vec. Safe after upstream
                            // 2402b16 made g_scratch / NTT cache / TimerLogger
                            // thread_local + added a mutex to SharedKeyStore. Each
                            // rayon worker gets one exclusive `&mut PirServer`
                            // (Send-but-not-Sync), so per-server state is single-
                            // threaded; the shared SharedKeyStore is mutex-guarded.
                            //
                            // The bd1a2928 attempt to ship this was reverted after a
                            // pir1 deploy showed 60 s registrations + empty
                            // answer_query. That turned out NOT to be a 2402b16 bug —
                            // it was a contaminated incremental libonionpir.a build
                            // from flipping the onionpir git rev repeatedly without a
                            // clean rebuild (see docs/history/PIR1_REGISTER_KEYS_TRUNCATION.md).
                            // With a clean build, 2402b16 registers keys in ~1 ms and
                            // the parallel path is sound.
                            //
                            // Wall-time projection (i7-8700, 6 cores):
                            //   INDEX 142 s → ~25 s ; CHUNK 157 s → ~25 s. Total batch
                            //   ≈ 60 s — under Cloudflare's ~100 s WS idle timeout.
                            let worker_label = &worker_label;
                            let queries_ref = &queries;
                            let name = match validate_onion_batch_query_count(
                                level,
                                queries_ref.len(),
                                index_servers.len(),
                                chunk_servers.len(),
                            ) {
                                Ok(name) => name,
                                Err(reason) => {
                                    unsafe_debug_log!(
                                        "  [OnionPIR:{}] rejecting batch level={} r{}: {}",
                                        worker_label,
                                        level,
                                        round_id,
                                        reason
                                    );
                                    let _ = reply.send(Err(reason));
                                    continue;
                                }
                            };
                            // `validate_onion_batch_query_count` admits levels
                            // 0 (INDEX) and 1 (CHUNK) only.
                            let results: Vec<Vec<u8>> = if level == 0 {
                                index_servers
                                    .par_iter_mut()
                                    .enumerate()
                                    .flat_map_iter(|(g, server)| {
                                        let q0 = &queries_ref[2 * g];
                                        let q1 = &queries_ref[2 * g + 1];
                                        // Release builds use panic=abort, so an OnionPIR panic
                                        // terminates the process; there is no in-process isolation.
                                        // A process boundary is required if that policy changes.
                                        let r0 = server.answer_query(client_id, q0);
                                        let r1 = server.answer_query(client_id, q1);
                                        std::iter::once(r0).chain(std::iter::once(r1))
                                    })
                                    .collect()
                            } else {
                                // Every CHUNK group gathers from the one shared NTT
                                // store, so a single pass over it answers all groups:
                                // RAM stays at the per-group results and the store is
                                // read sequentially once per batch.
                                let prepared: Option<Vec<onionpir::PreparedQuery>> = chunk_servers
                                    .par_iter_mut()
                                    .enumerate()
                                    .map(|(b, server)| {
                                        server.prepare_query(client_id, &queries_ref[b])
                                    })
                                    .collect();
                                match prepared {
                                    Some(prepared)
                                        if onionpir::shared_first_dim(
                                            &mut chunk_servers,
                                            &prepared,
                                            rayon::current_num_threads(),
                                        ) =>
                                    {
                                        chunk_servers
                                            .par_iter_mut()
                                            .zip(prepared.par_iter())
                                            .map(|(server, p)| server.finish_query(p))
                                            .collect()
                                    }
                                    _ => vec![Vec::new(); chunk_servers.len()],
                                }
                            };
                            // OnionPIRv2 port: report empty/nonempty result split
                            // alongside the existing wall-clock log so a future
                            // "all-empty batch" client-side report (see
                            // `crates/sdk/client/src/onion.rs::batch_looks_evicted`)
                            // can be triaged from server logs alone — either
                            // answer_query returned an all-empty batch quickly
                            // (empty=N/N → keystore drift or query malformed) or the
                            // matmul completed (empty=0/N, full wall time →
                            // client decode / decryption-noise bug).
                            let empty_count = results.iter().filter(|r| r.is_empty()).count();
                            let nonempty_bytes: usize = results
                                .iter()
                                .filter(|r| !r.is_empty())
                                .map(|r| r.len())
                                .sum();
                            let first_resp_len = results
                                .iter()
                                .find(|r| !r.is_empty())
                                .map(|r| r.len())
                                .unwrap_or(0);
                            unsafe_debug_log!(
                                "  [OnionPIR:{}] {} r{} {} queries in {:.2?} (empty={}/{}, nonempty_total={}B, resp_len={}B, client_id={})",
                                worker_label, name, round_id, queries.len(), t.elapsed(),
                                empty_count, results.len(), nonempty_bytes, first_resp_len, client_id,
                            );
                            let _ = reply.send(Ok(results));
                            if worker_release_flag.swap(false, Ordering::AcqRel) {
                                release_now(&mut registered_clients);
                            }
                        }
                    }
                }
            });
        }
    }

    Ok((
        onionpir_txs,
        onionpir_release_flags,
        onionpir_infos,
        onionpir_merkle_per_db,
    ))
}

#[cfg(test)]
mod batch_validation_tests {
    use super::validate_onion_batch_query_count;

    #[test]
    fn batch_query_counts_reject_short_oversized_and_unknown_levels() {
        assert_eq!(
            validate_onion_batch_query_count(0, 150, 75, 80),
            Ok("index")
        );
        assert_eq!(validate_onion_batch_query_count(1, 80, 75, 80), Ok("chunk"));

        for (level, count) in [(0, 0), (0, 75), (0, 149), (0, 151), (1, 0), (1, 79)] {
            assert!(
                validate_onion_batch_query_count(level, count, 75, 80)
                    .unwrap_err()
                    .contains("expected"),
                "level={level} count={count} must be rejected"
            );
        }
        // INDEX and CHUNK are the only levels.
        for level in [2u8, 10, 11, 99] {
            assert!(validate_onion_batch_query_count(level, 75, 75, 80)
                .unwrap_err()
                .contains("unknown"));
        }
    }
}
