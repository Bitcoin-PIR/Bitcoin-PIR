//! Build the OnionPIR INDEX tables: 75 groups with 2-hash cuckoo.
//!
//! Reads the OnionPIR index file (27-byte entries from gen_1_onion), assigns
//! entries to 75 PBC groups, builds per-group cuckoo tables, and writes every
//! bin as the raw bytes of one OnionPIR entry. `onion_prepare` derives the
//! NTT-form tables the server reads from them.
//!
//! Each cuckoo bin holds `entry_size / 15` tagged index slots of 15 bytes
//! (512 slots in 7680 bytes), which is one OnionPIR entry.
//!
//! Index slot format (15 bytes):
//!   [8B tag | 4B entry_id | 2B byte_offset | 1B num_entries]
//!
//! Output:
//!   - onion_index_bins.bin: K groups of `bins_per_table` raw bins, no header
//!   - onion_index_bin_hashes.bin: SHA-256 of every bin, the Merkle leaves
//!     (DB V2 only)
//!   - onion_index_meta.bin: header with parameters for the server to load
//!
//! Usage:
//!   cargo run --release -p build --bin gen_3_onion [-- --data-dir <dir>]
//!
//! With no flags, reads `/Volumes/Bitcoin/data/intermediate/onion_index.bin`
//! and writes outputs to `/Volumes/Bitcoin/data/`.
//!
//! With `--data-dir <D>`, reads `<D>/onion_index.bin` and writes all outputs
//! under `<D>/`. Use this for delta DB builds.

use memmap2::Mmap;
use pir_core::cuckoo::{
    HeaderAnchor, ANCHOR_MAGIC_DELTA_XOR, ANCHOR_MAGIC_SNAPSHOT_XOR, ANCHOR_MAGIC_V3_DELTA_XOR,
    ANCHOR_MAGIC_V3_SNAPSHOT_XOR,
};
use pir_core::seeds::{AnchorSeeds, CHAIN_ANCHOR_BYTES, DELTA_ANCHOR_BYTES};
use rayon::prelude::*;
use std::env;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

// ─── Default paths (used when --data-dir is not specified) ──────────────────

const DEFAULT_INDEX_FILE: &str = "/Volumes/Bitcoin/data/intermediate/onion_index.bin";
const DEFAULT_INDEX_BINS_FILE: &str = "/Volumes/Bitcoin/data/onion_index_bins.bin";
const DEFAULT_META_FILE: &str = "/Volumes/Bitcoin/data/onion_index_meta.bin";
const DEFAULT_BIN_HASHES_FILE: &str = "/Volumes/Bitcoin/data/onion_index_bin_hashes.bin";

/// Groups serialized and hashed at a time (bounds memory at this many
/// groups of raw bins).
const GROUPS_PER_WRITE: usize = 8;

/// Paths resolved from optional `--data-dir <D>` argument.
struct GenPaths {
    index_file: String,
    index_bins_file: String,
    meta_file: String,
    bin_hashes_file: String,
}

struct GenArgs {
    paths: GenPaths,
    /// Optional chain/delta anchor for chain-derived seeds. If absent,
    /// LEGACY_MASTER_SEED + LEGACY_TAG_SEED are used with a warning.
    anchor_file: Option<PathBuf>,
    schema_v3: bool,
}

fn resolve_paths() -> GenArgs {
    let args: Vec<String> = env::args().collect();
    let mut data_dir: Option<String> = None;
    let mut anchor_file: Option<PathBuf> = None;
    let mut schema_v3 = false;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--data-dir" {
            if let Some(v) = args.get(i + 1) {
                data_dir = Some(v.clone());
                i += 1;
            }
        } else if args[i] == "--schema-v3" {
            schema_v3 = true;
        } else if args[i] == "--consolidate-only" {
            eprintln!(
                "error: --consolidate-only is gone; gen_3_onion writes raw bins and \
                 onion_prepare derives onion_index_all.bin from them"
            );
            std::process::exit(2);
        } else if args[i] == "--anchor" {
            if let Some(v) = args.get(i + 1) {
                anchor_file = Some(PathBuf::from(v));
                i += 1;
            }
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
    let paths = match data_dir {
        Some(d) => GenPaths {
            index_file: format!("{}/onion_index.bin", d),
            index_bins_file: format!("{}/onion_index_bins.bin", d),
            meta_file: format!("{}/onion_index_meta.bin", d),
            bin_hashes_file: format!("{}/onion_index_bin_hashes.bin", d),
        },
        None => GenPaths {
            index_file: DEFAULT_INDEX_FILE.to_string(),
            index_bins_file: DEFAULT_INDEX_BINS_FILE.to_string(),
            meta_file: DEFAULT_META_FILE.to_string(),
            bin_hashes_file: DEFAULT_BIN_HASHES_FILE.to_string(),
        },
    };
    GenArgs {
        paths,
        anchor_file,
        schema_v3,
    }
}

// ─── Chain-derived seeds (with legacy fallback) ─────────────────────────────

/// Legacy fallbacks for the INDEX cuckoo master + tag seeds, used only
/// when no `--anchor` is supplied. Match pre-chain-derivation builds.
const LEGACY_INDEX_MASTER_SEED: u64 = 0x71a2ef38b4c90d15;
const LEGACY_INDEX_TAG_SEED: u64 = 0xd4e5f6a7b8c91023;

static INDEX_MASTER_CELL: OnceLock<u64> = OnceLock::new();
static INDEX_TAG_CELL: OnceLock<u64> = OnceLock::new();
/// Chain anchor for embedding in the v2 onion_index_meta.bin header
/// (Phase C2). `None` → emit legacy ONION_INDEX_META_MAGIC.
static INDEX_ANCHOR_CELL: OnceLock<Option<HeaderAnchor>> = OnceLock::new();
static INDEX_SCHEMA_V3_CELL: OnceLock<bool> = OnceLock::new();

fn schema_v3() -> bool {
    INDEX_SCHEMA_V3_CELL.get().copied().unwrap_or(false)
}

fn script_hash_size() -> usize {
    if schema_v3() {
        32
    } else {
        20
    }
}

/// Both schemas: 8-byte tag, entry id, byte offset, entry count.
fn index_slot_size() -> usize {
    15
}

fn tag_size() -> usize {
    index_slot_size() - 7
}

fn onion_index_record_size() -> usize {
    script_hash_size() + 7
}

fn master_seed() -> u64 {
    *INDEX_MASTER_CELL
        .get()
        .expect("INDEX_MASTER_CELL not initialised — call init_index_seeds first")
}

fn tag_seed() -> u64 {
    *INDEX_TAG_CELL
        .get()
        .expect("INDEX_TAG_CELL not initialised — call init_index_seeds first")
}

fn index_anchor() -> Option<&'static HeaderAnchor> {
    INDEX_ANCHOR_CELL
        .get()
        .expect("INDEX_ANCHOR_CELL not initialised — call init_index_seeds first")
        .as_ref()
}

fn init_index_seeds(anchor: Option<&PathBuf>) {
    let (master, tag, header_anchor): (u64, u64, Option<HeaderAnchor>) = match anchor {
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
                    let s = AnchorSeeds::Snapshot(if schema_v3() {
                        pir_core::seeds::SnapshotSeeds::derive_v3(&a)
                    } else {
                        pir_core::seeds::SnapshotSeeds::derive(&a)
                    });
                    println!(
                        "Anchor: {} (snapshot, height={})",
                        path.display(),
                        a.block_height
                    );
                    (
                        s.index_master(),
                        s.index_tag(),
                        Some(HeaderAnchor::Snapshot(a)),
                    )
                }
                DELTA_ANCHOR_BYTES => {
                    let a = pir_core::seeds::DeltaAnchor::from_bytes(&bytes).unwrap_or_else(|e| {
                        eprintln!("error: bad DeltaAnchor {}: {}", path.display(), e);
                        std::process::exit(1);
                    });
                    let s = AnchorSeeds::Delta(if schema_v3() {
                        pir_core::seeds::DeltaSeeds::derive_v3(&a)
                    } else {
                        pir_core::seeds::DeltaSeeds::derive(&a)
                    });
                    println!(
                        "Anchor: {} (delta, {}→{})",
                        path.display(),
                        a.from.block_height,
                        a.to.block_height
                    );
                    (
                        s.index_master(),
                        s.index_tag(),
                        Some(HeaderAnchor::Delta(a)),
                    )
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
            eprintln!("WARNING: no --anchor supplied; using LEGACY hardcoded INDEX seeds.");
            eprintln!("         Output is NOT reproducible against peers without coordination.");
            (LEGACY_INDEX_MASTER_SEED, LEGACY_INDEX_TAG_SEED, None)
        }
    };
    INDEX_MASTER_CELL
        .set(master)
        .expect("init_index_seeds called twice");
    INDEX_TAG_CELL
        .set(tag)
        .expect("init_index_seeds called twice");
    INDEX_ANCHOR_CELL
        .set(header_anchor)
        .expect("init_index_seeds called twice");
}

fn onion_index_meta_magic_with_anchor(legacy_magic: u64, anchor: Option<&HeaderAnchor>) -> u64 {
    match anchor {
        None => legacy_magic,
        Some(HeaderAnchor::Snapshot(_)) => {
            legacy_magic
                ^ if schema_v3() {
                    ANCHOR_MAGIC_V3_SNAPSHOT_XOR
                } else {
                    ANCHOR_MAGIC_SNAPSHOT_XOR
                }
        }
        Some(HeaderAnchor::Delta(_)) => {
            legacy_magic
                ^ if schema_v3() {
                    ANCHOR_MAGIC_V3_DELTA_XOR
                } else {
                    ANCHOR_MAGIC_DELTA_XOR
                }
        }
    }
}

/// Record, key and slot widths are derived from the selected DB schema.

/// PBC parameters
const K: usize = 75;
const NUM_HASHES: usize = 3;

/// Cuckoo parameters for index level
const CUCKOO_NUM_HASHES: usize = 2;
const CUCKOO_LOAD_FACTOR: f64 = 0.95;
const CUCKOO_MAX_KICKS: usize = 5000;
const EMPTY: u32 = u32::MAX;

/// SLOTS_PER_BIN and ONIONPIR_ENTRY_SIZE derive from the linked onionpir crate
/// at startup (`CONFIG_N4096_K1_COMP`: 7680-byte bins, 512 15-byte slots/bin).
/// The pair must satisfy `slots_per_bin * index_slot_size() <= entry_size`
/// — asserted in `main()`.
fn onionpir_entry_size() -> usize {
    onionpir::params_info(0).entry_size as usize
}

/// Bytes of a bin that hold slots: all of it in DB V2; in DB V3 the last
/// 256 bytes are left zero for the Merkle path `gen_4_build_merkle_onion`
/// writes.
fn bin_payload_size() -> usize {
    let entry_size = onionpir_entry_size();
    if schema_v3() {
        pir_core::onion_merkle_v3::payload_bytes(entry_size)
            .expect("OnionPIR entry too small for the DB V3 Merkle path")
    } else {
        entry_size
    }
}

fn slots_per_bin() -> usize {
    bin_payload_size() / index_slot_size()
}

const FLAG_WHALE: u8 = 0x40;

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
fn sh_a(sh: &[u8]) -> u64 {
    u64::from_le_bytes([sh[0], sh[1], sh[2], sh[3], sh[4], sh[5], sh[6], sh[7]])
}

#[inline]
fn sh_b(sh: &[u8]) -> u64 {
    u64::from_le_bytes([sh[8], sh[9], sh[10], sh[11], sh[12], sh[13], sh[14], sh[15]])
}

#[inline]
fn sh_c(sh: &[u8]) -> u64 {
    u32::from_le_bytes([sh[16], sh[17], sh[18], sh[19]]) as u64
}

#[inline]
fn hash_for_group(sh: &[u8], nonce: u64) -> u64 {
    if schema_v3() {
        pir_core::hash::hash_for_group_v3(sh, nonce)
    } else {
        let mut h = sh_a(sh).wrapping_add(nonce.wrapping_mul(0x9e3779b97f4a7c15));
        h ^= sh_b(sh);
        splitmix64(h ^ sh_c(sh))
    }
}

fn derive_groups(sh: &[u8]) -> [usize; NUM_HASHES] {
    let mut groups = [0usize; NUM_HASHES];
    let mut nonce: u64 = 0;
    let mut count = 0;
    while count < NUM_HASHES {
        let h = hash_for_group(sh, nonce);
        let group = (h % K as u64) as usize;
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
        master_seed()
            .wrapping_add((group_id as u64).wrapping_mul(0x9e3779b97f4a7c15))
            .wrapping_add((hash_fn as u64).wrapping_mul(0x517cc1b727220a95)),
    )
}

#[inline]
fn cuckoo_hash(sh: &[u8], key: u64, num_bins: usize) -> usize {
    if schema_v3() {
        pir_core::hash::cuckoo_hash_v3(sh, key, num_bins)
    } else {
        let mut h = sh_a(sh) ^ key;
        h ^= sh_b(sh);
        h = splitmix64(h ^ sh_c(sh));
        (h % num_bins as u64) as usize
    }
}

#[inline]
fn compute_tag(tag_seed: u64, sh: &[u8]) -> [u8; 8] {
    if schema_v3() {
        pir_core::hash::compute_tag_v3(tag_seed, sh)
    } else {
        let mut h = sh_a(sh) ^ tag_seed;
        h ^= sh_b(sh);
        splitmix64(h ^ sh_c(sh)).to_le_bytes()
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.2} GB", bytes as f64 / 1e9)
    } else if bytes >= 1_000_000 {
        format!("{:.2} MB", bytes as f64 / 1e6)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", bytes as f64 / 1e3)
    } else {
        format!("{} B", bytes)
    }
}

// ─── Cuckoo table builder (2-hash, slots_per_bin=runtime) ───────────────────

/// Build a 2-hash cuckoo table with large slots_per_bin.
/// Returns (table, success). table[bin * slots_per_bin + slot] = entry index.
///
/// OnionPIRv2 port (commit 5b): `slots_per_bin` is a runtime parameter
/// (derived from `params_info(0).entry_size / index_slot_size()` in main())
/// instead of a const. CONFIG_N2048_K1 gives 221 (was 256 pre-port at
/// PlainMod=15).
fn build_index_cuckoo(
    group_id: usize,
    entries: &[u32],
    mmap: &[u8],
    num_bins: usize,
    slots_per_bin: usize,
) -> (Vec<u32>, bool) {
    let total_slots = num_bins * slots_per_bin;
    let mut table = vec![EMPTY; total_slots];
    let mut bin_occupancy = vec![0u16; num_bins];

    let key0 = derive_cuckoo_key(group_id, 0);
    let key1 = derive_cuckoo_key(group_id, 1);

    let get_sh = |idx: u32| -> &[u8] {
        let base = idx as usize * onion_index_record_size();
        &mmap[base..base + script_hash_size()]
    };

    let mut stash = 0usize;

    for &idx in entries {
        let sh = get_sh(idx);
        let bin0 = cuckoo_hash(sh, key0, num_bins);
        let bin1 = cuckoo_hash(sh, key1, num_bins);

        // Place in whichever bin has more room (2-choice)
        let (first, second) = if bin_occupancy[bin0] <= bin_occupancy[bin1] {
            (bin0, bin1)
        } else {
            (bin1, bin0)
        };

        let occ0 = bin_occupancy[first] as usize;
        if occ0 < slots_per_bin {
            table[first * slots_per_bin + occ0] = idx;
            bin_occupancy[first] += 1;
            continue;
        }

        let occ1 = bin_occupancy[second] as usize;
        if occ1 < slots_per_bin {
            table[second * slots_per_bin + occ1] = idx;
            bin_occupancy[second] += 1;
            continue;
        }

        // Both bins full — try cuckoo eviction
        let mut current_idx = idx;
        let mut current_bin = first;
        let mut success = false;

        for kick in 0..CUCKOO_MAX_KICKS {
            let occ = bin_occupancy[current_bin] as usize;
            let evict_slot = kick % occ;
            let evicted = table[current_bin * slots_per_bin + evict_slot];
            table[current_bin * slots_per_bin + evict_slot] = current_idx;

            let ev_sh = get_sh(evicted);
            let ev_bin0 = cuckoo_hash(ev_sh, key0, num_bins);
            let ev_bin1 = cuckoo_hash(ev_sh, key1, num_bins);
            let alt_bin = if ev_bin0 == current_bin {
                ev_bin1
            } else {
                ev_bin0
            };

            let alt_occ = bin_occupancy[alt_bin] as usize;
            if alt_occ < slots_per_bin {
                table[alt_bin * slots_per_bin + alt_occ] = evicted;
                bin_occupancy[alt_bin] += 1;
                success = true;
                break;
            }

            current_idx = evicted;
            current_bin = alt_bin;
        }

        if !success {
            stash += 1;
        }
    }

    (table, stash == 0)
}

/// Serialize a cuckoo table into one OnionPIR entry's worth of bytes.
/// Each bin (`slots_per_bin` slots × 15 bytes) becomes one
/// `entry_size`-byte OnionPIR entry.
///
/// OnionPIRv2 port (commit 5b): both `slots_per_bin` and `entry_size`
/// are runtime values now — the return type became `Vec<u8>` because
/// Rust fixed-size array lengths must be `const`. Length is always
/// exactly `entry_size`.
fn serialize_cuckoo_bin(
    table: &[u32],
    bin: usize,
    mmap: &[u8],
    slots_per_bin: usize,
    entry_size: usize,
) -> Vec<u8> {
    let mut entry = vec![0u8; entry_size];
    let base = bin * slots_per_bin;

    for slot in 0..slots_per_bin {
        let idx = table[base + slot];
        let slot_offset = slot * index_slot_size();

        if idx == EMPTY {
            // Zero-filled (already initialized)
            continue;
        }

        let entry_base = idx as usize * onion_index_record_size();
        let sh = &mmap[entry_base..entry_base + script_hash_size()];

        let tag = compute_tag(tag_seed(), sh);
        let tag_size = tag_size();
        entry[slot_offset..slot_offset + tag_size].copy_from_slice(&tag[..tag_size]);

        // entry_id + byte_offset + num_entries follow the script key.
        entry[slot_offset + tag_size..slot_offset + index_slot_size()].copy_from_slice(
            &mmap[entry_base + script_hash_size()..entry_base + onion_index_record_size()],
        );
    }

    entry
}

// ─── Main ────────────────────────────────────────────────────────────────────

fn main() {
    let gen_args = resolve_paths();
    INDEX_SCHEMA_V3_CELL
        .set(gen_args.schema_v3)
        .expect("schema initialized twice");
    // OnionPIRv2 port (commit 5b): pull the OnionPIR entry size from
    // the linked crate at startup; derive slots_per_bin from it.
    let onionpir_entry_size = onionpir_entry_size();
    let slots_per_bin = slots_per_bin();
    assert!(
        slots_per_bin * index_slot_size() <= bin_payload_size(),
        "slots_per_bin * slot_size must fit within the bin payload ({}*{}={} > {})",
        slots_per_bin,
        index_slot_size(),
        slots_per_bin * index_slot_size(),
        bin_payload_size(),
    );

    println!("=== gen_3_onion: Build OnionPIR Index Database ===\n");
    println!(
        "OnionPIR shape (from params_info): entry_size={} B, slots_per_bin={}, slot_size={} B",
        onionpir_entry_size,
        slots_per_bin,
        index_slot_size()
    );
    let total_start = Instant::now();

    let paths = &gen_args.paths;
    let index_file_path = &paths.index_file;
    let index_bins_file = &paths.index_bins_file;
    let meta_file = &paths.meta_file;
    let bin_hashes_file = &paths.bin_hashes_file;

    assert!(
        !gen_args.schema_v3 || gen_args.anchor_file.is_some(),
        "--schema-v3 requires an anchor"
    );
    // Initialise chain-derived INDEX cuckoo + tag seeds before any work
    // that would call derive_cuckoo_key or compute_tag.
    init_index_seeds(gen_args.anchor_file.as_ref());

    println!("Paths:");
    println!("  Input index:     {}", index_file_path);
    println!("  Output bins:     {}", index_bins_file);
    println!("  Output meta:     {}", meta_file);
    if !gen_args.schema_v3 {
        println!("  Output hashes:   {}", bin_hashes_file);
    }
    println!("  master_seed:     0x{:016x}", master_seed());
    println!("  tag_seed:        0x{:016x}", tag_seed());
    println!();

    // ── 1. Read index file ──────────────────────────────────────────────
    build::schema_marker::require_or_exit(index_file_path, gen_args.schema_v3);
    println!("[1] Memory-mapping index file: {}", index_file_path);
    let file = File::open(index_file_path).expect("open index file");
    let mmap = unsafe { Mmap::map(&file) }.expect("mmap index");
    let n = mmap.len() / onion_index_record_size();
    assert_eq!(
        mmap.len() % onion_index_record_size(),
        0,
        "index file not aligned"
    );
    println!("  {} entries ({})", n, format_bytes(mmap.len() as u64));

    // Count non-whale entries
    let mut non_whale = 0usize;
    for i in 0..n {
        let base = i * onion_index_record_size();
        let num_entries_byte = mmap[base + script_hash_size() + 6]; // num_entries or whale flag
                                                                    // Whale entries have num_entries = FLAG_WHALE (0x40) from gen_1_onion
                                                                    // Actually, gen_1_onion writes: entry_id=0, offset=0, num_entries=FLAG_WHALE
                                                                    // So the last byte (num_entries field) is 0x40 for whales
        if num_entries_byte != FLAG_WHALE {
            non_whale += 1;
        }
    }
    println!(
        "  Non-whale entries: {} (whale: {})",
        non_whale,
        n - non_whale
    );

    // ── 2. Assign entries to PBC groups ─────────────────────────────────
    println!("\n[2] Assigning entries to {} PBC groups...", K);
    let t_assign = Instant::now();

    let expected_per_group = (n * NUM_HASHES) / K + 1;
    let mut groups: Vec<Vec<u32>> = (0..K)
        .map(|_| Vec::with_capacity(expected_per_group))
        .collect();

    // Include whale entries — they must be findable in the index so clients
    // can detect them and skip the chunk phase.
    for i in 0..n {
        let base = i * onion_index_record_size();
        let sh = &mmap[base..base + script_hash_size()];
        let assigned = derive_groups(sh);
        for &b in &assigned {
            groups[b].push(i as u32);
        }
    }

    let group_sizes: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    let max_group = *group_sizes.iter().max().unwrap();
    let min_group = *group_sizes.iter().min().unwrap();
    let avg_group = group_sizes.iter().sum::<usize>() as f64 / K as f64;
    println!("  Done in {:.2?}", t_assign.elapsed());
    println!(
        "  Group sizes: min={}, max={}, avg={:.0}",
        min_group, max_group, avg_group
    );

    // ── 3. Build cuckoo tables in parallel ──────────────────────────────
    let bins_per_table =
        ((max_group as f64) / (slots_per_bin as f64 * CUCKOO_LOAD_FACTOR)).ceil() as usize;

    println!(
        "\n[3] Building cuckoo tables ({}-hash, bs={}, bins_per_table={})...",
        CUCKOO_NUM_HASHES, slots_per_bin, bins_per_table
    );
    let t_cuckoo = Instant::now();

    let mmap_slice: &[u8] = &mmap;
    let completed = AtomicUsize::new(0);

    let cuckoo_results: Vec<(usize, Vec<u32>, bool)> = groups
        .into_par_iter()
        .enumerate()
        .map(|(group_id, entries)| {
            // A slot is identified by its tag alone.
            let mut tags: Vec<u64> = entries
                .iter()
                .map(|&idx| {
                    let base = idx as usize * onion_index_record_size();
                    let sh = &mmap_slice[base..base + script_hash_size()];
                    u64::from_le_bytes(compute_tag(tag_seed(), sh))
                })
                .collect();
            build::tag_check::check_group_tags("OnionPIR INDEX", group_id, &mut tags, schema_v3());
            drop(tags);

            let (table, success) = build_index_cuckoo(
                group_id,
                &entries,
                mmap_slice,
                bins_per_table,
                slots_per_bin,
            );
            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if done.is_multiple_of(10) || done == K {
                eprint!("\r  Progress: {}/{} groups", done, K);
                let _ = io::stderr().flush();
            }
            (group_id, table, success)
        })
        .collect();

    eprintln!();
    println!("  Done in {:.2?}", t_cuckoo.elapsed());

    // Check for failures
    let failures: Vec<_> = cuckoo_results.iter().filter(|(_, _, s)| !s).collect();
    if !failures.is_empty() {
        for (bid, _, _) in &failures {
            eprintln!("  FAILED: group {}", bid);
        }
        panic!("{} groups failed cuckoo insertion!", failures.len());
    }

    // ── 4. Write raw bins and their hashes ──────────────────────────────
    //
    // Every bin is `entry_size` bytes, group after group. In DB V2 the
    // SHA-256 of a bin is its Merkle leaf (no domain prefix), in the same
    // order. DB V3 leaves bind the bin's position and cover its payload only;
    // `gen_4_build_merkle_onion --schema-v3` computes them from the bins.
    println!(
        "\n[4] Writing {} x {} raw bins to {}...",
        K, bins_per_table, index_bins_file
    );
    let t_bins = Instant::now();
    let entry_size = onionpir_entry_size;
    {
        let mut bins_w = BufWriter::with_capacity(
            16 * 1024 * 1024,
            File::create(index_bins_file).expect("create index bins file"),
        );
        let mut hashes_w = (!gen_args.schema_v3).then(|| {
            let mut w =
                BufWriter::new(File::create(bin_hashes_file).expect("create bin hashes file"));
            // Header: [4B K][4B bins_per_table]
            w.write_all(&(K as u32).to_le_bytes()).unwrap();
            w.write_all(&(bins_per_table as u32).to_le_bytes()).unwrap();
            w
        });
        for groups in cuckoo_results.chunks(GROUPS_PER_WRITE) {
            let serialized: Vec<(Vec<u8>, Vec<u8>)> = groups
                .par_iter()
                .map(|(_, table, _)| {
                    let mut bins = Vec::with_capacity(bins_per_table * entry_size);
                    let mut hashes = Vec::with_capacity(bins_per_table * 32);
                    for bin in 0..bins_per_table {
                        let entry_bytes =
                            serialize_cuckoo_bin(table, bin, mmap_slice, slots_per_bin, entry_size);
                        if !gen_args.schema_v3 {
                            hashes.extend_from_slice(&pir_core::merkle::sha256(&entry_bytes));
                        }
                        bins.extend_from_slice(&entry_bytes);
                    }
                    (bins, hashes)
                })
                .collect();
            for (bins, hashes) in &serialized {
                bins_w.write_all(bins).unwrap();
                if let Some(w) = hashes_w.as_mut() {
                    w.write_all(hashes).unwrap();
                }
            }
        }
        bins_w.flush().unwrap();
        if let Some(mut w) = hashes_w {
            w.flush().unwrap();
        }
    }
    let total_bins = K * bins_per_table;
    println!(
        "  Wrote {} bins ({}) in {:.2?}",
        total_bins,
        format_bytes((total_bins * entry_size) as u64),
        t_bins.elapsed()
    );

    // ── 5. Save metadata ────────────────────────────────────────────────
    println!("\n[5] Saving metadata to {}...", meta_file);
    {
        let meta_out = File::create(meta_file).expect("create meta file");
        let mut w = BufWriter::new(meta_out);
        // Phase C2 v2: legacy magic XOR'd with snapshot/delta marker when
        // a chain anchor is loaded, anchor bytes appended after the
        // 44-byte legacy header section. Byte-identical to legacy when
        // no --anchor.
        const ONION_INDEX_META_MAGIC: u64 = 0xBA7C_0010_0000_0002;
        let anchor = index_anchor();
        let magic = onion_index_meta_magic_with_anchor(ONION_INDEX_META_MAGIC, anchor);
        w.write_all(&magic.to_le_bytes()).unwrap();
        w.write_all(&(K as u32).to_le_bytes()).unwrap();
        w.write_all(&(CUCKOO_NUM_HASHES as u32).to_le_bytes())
            .unwrap();
        w.write_all(&(slots_per_bin as u32).to_le_bytes()).unwrap();
        w.write_all(&(bins_per_table as u32).to_le_bytes()).unwrap();
        w.write_all(&master_seed().to_le_bytes()).unwrap();
        w.write_all(&tag_seed().to_le_bytes()).unwrap();
        w.write_all(&(index_slot_size() as u32).to_le_bytes())
            .unwrap();
        if let Some(a) = anchor {
            match a {
                HeaderAnchor::Snapshot(c) => w.write_all(&c.to_bytes()).unwrap(),
                HeaderAnchor::Delta(d) => w.write_all(&d.to_bytes()).unwrap(),
            }
        }
        w.flush().unwrap();
    }
    println!("  Done");

    // ── Summary ─────────────────────────────────────────────────────────
    println!("\n=== Summary ===");
    println!("Index entries:     {} ({} non-whale)", n, non_whale);
    println!("PBC groups:        {}", K);
    println!(
        "Bins per table:    {} ({} slots × {} bytes = {} B/bin)",
        bins_per_table,
        slots_per_bin,
        index_slot_size(),
        onionpir_entry_size
    );
    println!(
        "Raw INDEX bins:    {}",
        format_bytes((total_bins * entry_size) as u64)
    );
    println!("Total time:        {:.2?}", total_start.elapsed());
}
