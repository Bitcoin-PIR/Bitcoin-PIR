//! Build the OnionPIR CHUNK tables: per-group cuckoo tables.
//!
//! Reads packed entries from gen_1_onion and builds 6-hash cuckoo tables
//! (bs=1) for each of 80 PBC groups. The packed entries themselves are the
//! raw CHUNK table; `onion_prepare` derives the NTT-form store the server
//! reads from them.
//!
//! Output:
//!   - onion_chunk_cuckoo.bin: per-group cuckoo tables (bin → entry_id mapping)
//!
//! Usage:
//!   cargo run --release -p build --bin gen_2_onion [-- --data-dir <dir>]
//!
//! With no flags, reads `/Volumes/Bitcoin/data/intermediate/onion_packed_entries.bin`
//! and writes the cuckoo table to `/Volumes/Bitcoin/data/`.
//!
//! With `--data-dir <D>`, reads `<D>/onion_packed_entries.bin` and writes
//! all outputs under `<D>/`. Use this for delta DB builds.
//!
//! The CHUNK cuckoo seed is derived from the chain anchor (`--anchor <path>`,
//! or `chain_anchor.bin` / `delta_anchor.bin` in the data dir) and the header
//! carries the DB V3 magic and the anchor. No bin hashes are written: the
//! CHUNK Merkle tree is over the packed entries, and
//! `gen_4_build_merkle_onion` hashes them itself.

use build::onion_schema;
use memmap2::Mmap;
use pir_core::cuckoo::HeaderAnchor;
use pir_core::seeds::{CHAIN_ANCHOR_BYTES, DELTA_ANCHOR_BYTES};
use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Instant;

// ─── Default paths (used when --data-dir is not specified) ──────────────────

const DEFAULT_PACKED_FILE: &str = "/Volumes/Bitcoin/data/intermediate/onion_packed_entries.bin";
const DEFAULT_CUCKOO_FILE: &str = "/Volumes/Bitcoin/data/onion_chunk_cuckoo.bin";

struct ResolvedPaths {
    packed_file: String,
    cuckoo_file: String,
    /// Chain/delta anchor file the seeds are derived from.
    /// If `--anchor <path>` is passed, that wins; otherwise we look for
    /// `<data_dir>/chain_anchor.bin` or `<data_dir>/delta_anchor.bin`.
    anchor_file: Option<PathBuf>,
}

/// Resolve input/output paths from `--data-dir <D>` and optional `--anchor <path>`.
fn resolve_paths() -> ResolvedPaths {
    let args: Vec<String> = env::args().collect();
    let mut data_dir: Option<String> = None;
    let mut anchor_file: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--data-dir" {
            if let Some(v) = args.get(i + 1) {
                data_dir = Some(v.clone());
                i += 1;
            }
        } else if args[i] == "--anchor" {
            if let Some(v) = args.get(i + 1) {
                anchor_file = Some(PathBuf::from(v));
                i += 1;
            }
        } else {
            eprintln!("error: unexpected argument: {}", args[i]);
            std::process::exit(2);
        }
        i += 1;
    }
    if anchor_file.is_none() {
        if let Some(d) = data_dir.as_ref() {
            let chain = PathBuf::from(format!("{}/chain_anchor.bin", d));
            let delta = PathBuf::from(format!("{}/delta_anchor.bin", d));
            if chain.exists() {
                anchor_file = Some(chain);
            } else if delta.exists() {
                anchor_file = Some(delta);
            }
        }
    }
    match data_dir {
        Some(d) => ResolvedPaths {
            packed_file: format!("{}/onion_packed_entries.bin", d),
            cuckoo_file: format!("{}/onion_chunk_cuckoo.bin", d),
            anchor_file,
        },
        None => ResolvedPaths {
            packed_file: DEFAULT_PACKED_FILE.to_string(),
            cuckoo_file: DEFAULT_CUCKOO_FILE.to_string(),
            anchor_file,
        },
    }
}

/// Process-wide CHUNK cuckoo master seed cell. Initialised exactly once
/// at the top of `main` via `init_chunk_master_seed`.
static CHUNK_MASTER_SEED_CELL: OnceLock<u64> = OnceLock::new();

/// Process-wide chain anchor cell (parallel to CHUNK_MASTER_SEED_CELL): the
/// anchor the header magic is marked for and whose bytes follow the header.
static CHUNK_ANCHOR_CELL: OnceLock<HeaderAnchor> = OnceLock::new();

/// Read the configured CHUNK master seed. Panics if init wasn't called.
fn chunk_master_seed() -> u64 {
    *CHUNK_MASTER_SEED_CELL
        .get()
        .expect("CHUNK_MASTER_SEED_CELL not initialised — call init_chunk_master_seed first")
}

/// Read the configured chain anchor. Panics if init wasn't called.
fn chunk_anchor() -> &'static HeaderAnchor {
    CHUNK_ANCHOR_CELL
        .get()
        .expect("CHUNK_ANCHOR_CELL not initialised — call init_chunk_master_seed first")
}

/// Initialise CHUNK_MASTER_SEED_CELL + CHUNK_ANCHOR_CELL from the anchor
/// file. Exits if there is none: the seed is derived from the anchor.
fn init_chunk_master_seed(anchor: Option<&PathBuf>) {
    let header_anchor = match anchor {
        Some(path) => {
            let bytes = std::fs::read(path).unwrap_or_else(|e| {
                eprintln!("error: failed to read anchor {}: {}", path.display(), e);
                std::process::exit(1);
            });
            match bytes.len() {
                CHAIN_ANCHOR_BYTES => {
                    let a = pir_core::seeds::ChainAnchor::from_bytes(&bytes).unwrap_or_else(|e| {
                        eprintln!("error: bad ChainAnchor {}: {}", path.display(), e);
                        std::process::exit(1);
                    });
                    println!(
                        "Anchor: {} (snapshot, height={})",
                        path.display(),
                        a.block_height
                    );
                    HeaderAnchor::Snapshot(a)
                }
                DELTA_ANCHOR_BYTES => {
                    let a = pir_core::seeds::DeltaAnchor::from_bytes(&bytes).unwrap_or_else(|e| {
                        eprintln!("error: bad DeltaAnchor {}: {}", path.display(), e);
                        std::process::exit(1);
                    });
                    println!(
                        "Anchor: {} (delta, {}→{})",
                        path.display(),
                        a.from.block_height,
                        a.to.block_height
                    );
                    HeaderAnchor::Delta(a)
                }
                n => {
                    eprintln!(
                        "error: anchor {} has unknown size {} (expected {} or {})",
                        path.display(),
                        n,
                        CHAIN_ANCHOR_BYTES,
                        DELTA_ANCHOR_BYTES
                    );
                    std::process::exit(1);
                }
            }
        }
        None => {
            eprintln!(
                "error: no anchor: pass --anchor <path>, or put chain_anchor.bin or \
                 delta_anchor.bin in the --data-dir"
            );
            std::process::exit(2);
        }
    };
    CHUNK_MASTER_SEED_CELL
        .set(onion_schema::chunk_master_seed(&header_anchor))
        .expect("init_chunk_master_seed called twice");
    CHUNK_ANCHOR_CELL
        .set(header_anchor)
        .expect("init_chunk_master_seed called twice");
}

// The on-disk packed entry size is `onionpir::params_info(0).entry_size`
// (7680 bytes for `CONFIG_N4096_K1_COMP`). Read once in main() and flowed
// through per-call-site.
fn onion_entry_size() -> usize {
    onionpir::params_info(0).entry_size as usize
}

/// PBC parameters (same as production)
const K_CHUNK: usize = 80;
const NUM_HASHES: usize = 3; // each entry assigned to 3 groups

/// Cuckoo parameters for main DB
const CUCKOO_NUM_HASHES: usize = 6;
const CUCKOO_LOAD_FACTOR: f64 = 0.95;
const CUCKOO_MAX_KICKS: usize = 10000;
const EMPTY: u32 = u32::MAX;

// ─── Hash utilities ─────────────────────────────────────────────────────────

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^= x >> 31;
    x
}

#[inline]
fn hash_entry_for_group(entry_id: u32, nonce: u64) -> u64 {
    splitmix64((entry_id as u64).wrapping_add(nonce.wrapping_mul(0x9e3779b97f4a7c15)))
}

/// Derive 3 distinct PBC group indices for an entry_id.
fn derive_chunk_groups(entry_id: u32) -> [usize; NUM_HASHES] {
    let mut groups = [0usize; NUM_HASHES];
    let mut nonce: u64 = 0;
    let mut count = 0;
    while count < NUM_HASHES {
        let h = hash_entry_for_group(entry_id, nonce);
        let group = (h % K_CHUNK as u64) as usize;
        nonce += 1;
        let mut dup = false;
        for &existing in groups.iter().take(count) {
            if existing == group {
                dup = true;
                break;
            }
        }
        if dup {
            continue;
        }
        groups[count] = group;
        count += 1;
    }
    groups
}

#[inline]
fn derive_cuckoo_key(group_id: usize, hash_fn: usize) -> u64 {
    splitmix64(
        chunk_master_seed()
            .wrapping_add((group_id as u64).wrapping_mul(0x9e3779b97f4a7c15))
            .wrapping_add((hash_fn as u64).wrapping_mul(0x517cc1b727220a95)),
    )
}

#[inline]
fn cuckoo_hash_int(entry_id: u32, key: u64, num_bins: usize) -> usize {
    (splitmix64((entry_id as u64) ^ key) % num_bins as u64) as usize
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.2} GB", bytes as f64 / 1e9)
    } else if bytes >= 1_000_000 {
        format!("{:.2} MB", bytes as f64 / 1e6)
    } else {
        format!("{:.1} KB", bytes as f64 / 1e3)
    }
}

// ─── Cuckoo table builder (6-hash, bs=1) ────────────────────────────────────

fn build_cuckoo_bs1(entries: &[u32], keys: &[u64; CUCKOO_NUM_HASHES], num_bins: usize) -> Vec<u32> {
    let mut table = vec![EMPTY; num_bins];

    for &entry_id in entries {
        let mut placed = false;
        for &key in keys.iter().take(CUCKOO_NUM_HASHES) {
            let bin = cuckoo_hash_int(entry_id, key, num_bins);
            if table[bin] == EMPTY {
                table[bin] = entry_id;
                placed = true;
                break;
            }
        }
        if placed {
            continue;
        }

        // Cuckoo eviction
        let mut current_id = entry_id;
        let mut current_hash_fn = 0;
        let mut current_bin = cuckoo_hash_int(entry_id, keys[0], num_bins);
        let mut success = false;

        for kick in 0..CUCKOO_MAX_KICKS {
            let evicted = table[current_bin];
            table[current_bin] = current_id;

            let mut found_empty = false;
            for h in 0..CUCKOO_NUM_HASHES {
                let try_h = (current_hash_fn + 1 + h) % CUCKOO_NUM_HASHES;
                let bin = cuckoo_hash_int(evicted, keys[try_h], num_bins);
                if bin == current_bin {
                    continue;
                }
                if table[bin] == EMPTY {
                    table[bin] = evicted;
                    found_empty = true;
                    success = true;
                    break;
                }
            }
            if found_empty {
                break;
            }

            let alt_h = (current_hash_fn + 1 + kick % (CUCKOO_NUM_HASHES - 1)) % CUCKOO_NUM_HASHES;
            let alt_bin = cuckoo_hash_int(evicted, keys[alt_h], num_bins);
            let final_bin = if alt_bin == current_bin {
                let h2 = (alt_h + 1) % CUCKOO_NUM_HASHES;
                cuckoo_hash_int(evicted, keys[h2], num_bins)
            } else {
                alt_bin
            };

            current_id = evicted;
            current_hash_fn = alt_h;
            current_bin = final_bin;
        }

        if !success {
            panic!(
                "Cuckoo insertion failed for entry_id={} after {} kicks. \
                    Increase num_bins or CUCKOO_MAX_KICKS.",
                entry_id, CUCKOO_MAX_KICKS
            );
        }
    }

    table
}

// ─── Main ────────────────────────────────────────────────────────────────────

fn main() {
    println!("=== gen_2_onion: Build OnionPIR Main Database ===\n");
    let total_start = Instant::now();

    let paths = resolve_paths();
    let packed_file_path = paths.packed_file;
    let cuckoo_file = paths.cuckoo_file;

    // Initialise chain-derived seeds BEFORE any cuckoo work.
    init_chunk_master_seed(paths.anchor_file.as_ref());

    println!("Paths:");
    println!("  Input packed:    {}", packed_file_path);
    println!("  Output cuckoo:   {}", cuckoo_file);
    println!("  CHUNK master_seed: 0x{:016x}", chunk_master_seed());
    println!();

    // ── 1. Read packed entries ───────────────────────────────────────────
    //
    // OnionPIRv2 port (commit 5b): `packed_entry_size` is pulled from
    // the linked onionpir crate at startup (matches gen_1_onion's
    // packing size). The pre-port hardcoded `PACKED_ENTRY_SIZE = 3840`
    // is gone.
    let packed_entry_size = onion_entry_size();
    // The packed entries carry no script keys; the Onion INDEX records
    // written next to them by the same stage do, and are marked.
    build::schema_marker::require_or_exit(
        std::path::Path::new(&packed_file_path).with_file_name("onion_index.bin"),
    );
    println!("[1] Memory-mapping packed entries: {}", packed_file_path);
    let packed_file = File::open(&packed_file_path).expect("open packed entries file");
    let packed_mmap = unsafe { Mmap::map(&packed_file) }.expect("mmap packed entries");
    assert_eq!(
        packed_mmap.len() % packed_entry_size,
        0,
        "packed file not aligned: {} bytes, packed_entry_size={}",
        packed_mmap.len(),
        packed_entry_size
    );
    let num_entries = packed_mmap.len() / packed_entry_size;
    println!(
        "  {} entries ({:.2} GB), entry_size={} B",
        num_entries,
        packed_mmap.len() as f64 / 1e9,
        packed_entry_size
    );

    // ── 2, 3. (FHE parameters and the NTT-form store: `onion_prepare`.) ──

    // ── 4. Assign entries to PBC groups ─────────────────────────────────
    println!(
        "\n[4] Assigning {} entries to {} PBC groups ({} copies each)...",
        num_entries, K_CHUNK, NUM_HASHES
    );
    let t_assign = Instant::now();

    let expected_per_group = (num_entries * NUM_HASHES) / K_CHUNK + 1;
    let mut groups: Vec<Vec<u32>> = (0..K_CHUNK)
        .map(|_| Vec::with_capacity(expected_per_group))
        .collect();

    for entry_id in 0..num_entries as u32 {
        let assigned = derive_chunk_groups(entry_id);
        for &b in &assigned {
            groups[b].push(entry_id);
        }
    }

    let group_sizes: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    let max_group = *group_sizes.iter().max().unwrap();
    let min_group = *group_sizes.iter().min().unwrap();
    let avg_group = group_sizes.iter().sum::<usize>() as f64 / K_CHUNK as f64;
    println!("  Done in {:.2?}", t_assign.elapsed());
    println!(
        "  Group sizes: min={}, max={}, avg={:.0}",
        min_group, max_group, avg_group
    );

    // ── 5. Build cuckoo tables per group ────────────────────────────────
    // Uniform bins_per_table from max group size
    let bins_per_table = (max_group as f64 / CUCKOO_LOAD_FACTOR).ceil() as usize;
    println!(
        "\n[5] Building cuckoo tables ({}-hash, bs=1, bins_per_table={})...",
        CUCKOO_NUM_HASHES, bins_per_table
    );
    let t_cuckoo = Instant::now();

    let mut all_cuckoo_tables: Vec<Vec<u32>> = Vec::with_capacity(K_CHUNK);
    for (group_id, group) in groups.iter().enumerate().take(K_CHUNK) {
        // Sort entries for deterministic insertion
        let mut entries = group.clone();
        entries.sort_unstable();

        let mut keys = [0u64; CUCKOO_NUM_HASHES];
        for (h, key) in keys.iter_mut().enumerate().take(CUCKOO_NUM_HASHES) {
            *key = derive_cuckoo_key(group_id, h);
        }

        let table = build_cuckoo_bs1(&entries, &keys, bins_per_table);

        let occupied = table.iter().filter(|&&x| x != EMPTY).count();
        if group_id % 20 == 0 || group_id + 1 == K_CHUNK {
            eprintln!(
                "  Group {}/{}: {} entries, {} bins, {:.2}% fill",
                group_id + 1,
                K_CHUNK,
                entries.len(),
                bins_per_table,
                occupied as f64 / bins_per_table as f64 * 100.0
            );
        }

        all_cuckoo_tables.push(table);
    }
    println!("  Cuckoo tables built in {:.2?}", t_cuckoo.elapsed());

    // ── 6. Save cuckoo tables to disk ───────────────────────────────────
    println!("\n[6] Saving cuckoo tables to {}...", cuckoo_file);
    {
        let cuckoo_out = File::create(&cuckoo_file).expect("create cuckoo file");
        let mut writer = BufWriter::with_capacity(1024 * 1024, cuckoo_out);

        // Header: the magic XOR'd with the DB V3 snapshot/delta marker, a
        // 40-byte section of parameters, then the anchor bytes (36 snapshot /
        // 72 delta).
        const ONION_CHUNK_MAGIC: u64 = 0xBA7C_0010_0000_0001;
        let anchor = chunk_anchor();
        let magic = onion_schema::anchored_magic(ONION_CHUNK_MAGIC, anchor);
        writer.write_all(&magic.to_le_bytes()).unwrap();
        writer.write_all(&(K_CHUNK as u32).to_le_bytes()).unwrap();
        writer
            .write_all(&(CUCKOO_NUM_HASHES as u32).to_le_bytes())
            .unwrap();
        writer
            .write_all(&(bins_per_table as u32).to_le_bytes())
            .unwrap();
        writer
            .write_all(&chunk_master_seed().to_le_bytes())
            .unwrap();
        writer
            .write_all(&(num_entries as u32).to_le_bytes())
            .unwrap();
        // Padding to 40 bytes for alignment
        writer.write_all(&[0u8; 4]).unwrap();
        // The anchor: 36 or 72 trailing bytes.
        match anchor {
            HeaderAnchor::Snapshot(c) => writer.write_all(&c.to_bytes()).unwrap(),
            HeaderAnchor::Delta(d) => writer.write_all(&d.to_bytes()).unwrap(),
        }

        // Body: K_CHUNK tables, each bins_per_table × u32
        for table in &all_cuckoo_tables {
            for &entry_id in table {
                writer.write_all(&entry_id.to_le_bytes()).unwrap();
            }
        }
        writer.flush().unwrap();
    }

    let cuckoo_file_size = 40 + K_CHUNK * bins_per_table * 4;
    println!(
        "  Cuckoo file: {} (header 40B + {} groups × {} bins × 4B)",
        format_bytes(cuckoo_file_size as u64),
        K_CHUNK,
        bins_per_table
    );

    // ── Summary ─────────────────────────────────────────────────────────
    println!("\n=== Summary ===");
    println!(
        "Packed entries:    {} ({:.2} GB)",
        num_entries,
        packed_mmap.len() as f64 / 1e9
    );
    println!(
        "Cuckoo tables:     {} groups × {} bins = {}",
        K_CHUNK,
        bins_per_table,
        format_bytes(cuckoo_file_size as u64)
    );
    println!("Total time:        {:.2?}", total_start.elapsed());
}
