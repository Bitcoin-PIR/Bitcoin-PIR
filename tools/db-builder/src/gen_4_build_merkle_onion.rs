//! Build the Merkle trees of the OnionPIR tables.
//!
//! There are no sibling tables (docs/DB_V3_DESIGN.md §3): the bottom 8 levels
//! of siblings are stored in the last 256 bytes of every bin. This tool
//! builds 75 binary INDEX trees over the bins of each group and one binary
//! CHUNK tree over the packed entries, hashing the first `entry_size - 256`
//! bytes of each, and writes every leaf's path into `onion_index_bins.bin`
//! and `onion_packed_entries.bin` **in place**. It has to run before those
//! two files are hashed or handed to `onion_prepare`. Output:
//!   merkle_onion_tree_tops.bin  — the level-8 nodes of the 76 trees.
//!   merkle_onion_roots.bin      — 75 INDEX roots, then the CHUNK root.
//!   merkle_onion_root.bin       — the domain-separated super-root of those.
//!
//! Usage: gen_4_build_merkle_onion [--data-dir <dir>]

use memmap2::MmapMut;
use pir_core::merkle::Hash256;
use pir_core::onion_merkle_v3;
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufWriter, Write as IoWrite};
use std::time::Instant;

const DEFAULT_DATA_DIR: &str = "/Volumes/Bitcoin/data";

fn parse_args() -> String {
    let args: Vec<String> = std::env::args().collect();
    let mut data_dir = DEFAULT_DATA_DIR.to_string();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--data-dir" && i + 1 < args.len() {
            data_dir = args[i + 1].clone();
            i += 1;
        } else {
            eprintln!("error: unexpected argument: {}", args[i]);
            std::process::exit(2);
        }
        i += 1;
    }
    data_dir
}

const INDEX_META_MAGIC: u64 = 0xBA7C_0010_0000_0002;

fn map_read_write(path: &str) -> MmapMut {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("open {}: {}", path, e));
    unsafe { MmapMut::map_mut(&file) }.unwrap_or_else(|e| panic!("mmap {}: {}", path, e))
}

/// One tree's tree-top, its level-8 nodes:
/// `[1B cache_from_level = 8][4B total_nodes LE][2B arity = 2 LE]`
/// `[1B cached levels = 1][4B num_nodes LE][num_nodes × 32B]`.
fn write_tree_top(w: &mut impl IoWrite, tree: &onion_merkle_v3::Tree) {
    let top = tree.top();
    w.write_all(&[onion_merkle_v3::IN_BIN_LEVELS as u8])
        .unwrap();
    w.write_all(&(top.len() as u32).to_le_bytes()).unwrap();
    w.write_all(&2u16.to_le_bytes()).unwrap();
    w.write_all(&[1u8]).unwrap();
    w.write_all(&(top.len() as u32).to_le_bytes()).unwrap();
    for h in top {
        w.write_all(h).unwrap();
    }
}

fn main() {
    let data_dir = parse_args();
    let data_dir = data_dir.as_str();
    let entry_size = onionpir::params_info(0).entry_size as usize;
    let payload = onion_merkle_v3::payload_bytes(entry_size)
        .expect("OnionPIR entry too small for the DB V3 Merkle path");
    println!("=== Gen 4: Build DB V3 OnionPIR Merkle Trees ===");
    println!("Data dir:  {}", data_dir);
    println!(
        "Layout:    {} payload bytes + {} path bytes per bin; 75 INDEX trees + 1 CHUNK tree",
        payload,
        onion_merkle_v3::PATH_BYTES
    );
    let t_total = Instant::now();

    // 1. INDEX: one tree per PBC group over its bins.
    let meta_path = format!("{}/onion_index_meta.bin", data_dir);
    let meta = std::fs::read(&meta_path).unwrap_or_else(|e| panic!("read {}: {}", meta_path, e));
    assert!(meta.len() >= 44, "{} is truncated", meta_path);
    let magic_xor = u64::from_le_bytes(meta[0..8].try_into().unwrap()) ^ INDEX_META_MAGIC;
    assert!(
        magic_xor == pir_core::cuckoo::ANCHOR_MAGIC_V3_SNAPSHOT_XOR
            || magic_xor == pir_core::cuckoo::ANCHOR_MAGIC_V3_DELTA_XOR,
        "{} is not a DB V3 Onion INDEX header",
        meta_path
    );
    let k = u32::from_le_bytes(meta[8..12].try_into().unwrap()) as usize;
    let bins = u32::from_le_bytes(meta[20..24].try_into().unwrap()) as usize;
    assert!(k > 0 && k <= u16::MAX as usize && bins > 0, "bad K or bins");

    let bins_path = format!("{}/onion_index_bins.bin", data_dir);
    let mut index_bins = map_read_write(&bins_path);
    assert_eq!(
        index_bins.len(),
        k * bins * entry_size,
        "{} is not K * bins * entry_size bytes",
        bins_path
    );
    let t = Instant::now();
    let index_trees: Vec<onion_merkle_v3::Tree> = index_bins
        .par_chunks_mut(bins * entry_size)
        .enumerate()
        .map(|(group, raw)| {
            let leaves = raw
                .chunks_exact(entry_size)
                .enumerate()
                .map(|(bin, bytes)| {
                    onion_merkle_v3::index_leaf_hash(group as u16, bin as u32, &bytes[..payload])
                })
                .collect();
            let tree = onion_merkle_v3::Tree::build(leaves).expect("a group has bins");
            for (bin, bytes) in raw.chunks_exact_mut(entry_size).enumerate() {
                tree.write_path(bin, &mut bytes[payload..]);
            }
            tree
        })
        .collect();
    index_bins.flush().expect("flush index bins");
    drop(index_bins);
    println!(
        "  [index] {} trees over {} bins each, paths written to {} ({:.2?})",
        k,
        bins,
        bins_path,
        t.elapsed()
    );

    // 2. CHUNK: one tree over the packed entries.
    let packed_path = format!("{}/onion_packed_entries.bin", data_dir);
    let mut packed = map_read_write(&packed_path);
    assert!(
        !packed.is_empty() && packed.len().is_multiple_of(entry_size),
        "{} is not a whole number of entries",
        packed_path
    );
    let entries = packed.len() / entry_size;
    assert!(entries <= u32::MAX as usize, "entry_id overflows u32");
    let t = Instant::now();
    let leaves: Vec<Hash256> = packed
        .par_chunks_exact(entry_size)
        .enumerate()
        .map(|(entry_id, bytes)| {
            onion_merkle_v3::entry_leaf_hash(entry_id as u32, &bytes[..payload])
        })
        .collect();
    let chunk_tree = onion_merkle_v3::Tree::build(leaves).expect("at least one packed entry");
    packed
        .par_chunks_exact_mut(entry_size)
        .enumerate()
        .for_each(|(entry_id, bytes)| chunk_tree.write_path(entry_id, &mut bytes[payload..]));
    packed.flush().expect("flush packed entries");
    drop(packed);
    println!(
        "  [chunk] 1 tree over {} entries, paths written to {} ({:.2?})",
        entries,
        packed_path,
        t.elapsed()
    );

    // 3. Tree-tops, roots, super-root.
    let tree_tops_path = format!("{}/merkle_onion_tree_tops.bin", data_dir);
    {
        let f = File::create(&tree_tops_path).expect("create tree tops");
        let mut w = BufWriter::new(f);
        w.write_all(&((k + 1) as u32).to_le_bytes()).unwrap();
        for tree in index_trees.iter().chain(std::iter::once(&chunk_tree)) {
            write_tree_top(&mut w, tree);
        }
        w.flush().unwrap();
    }
    let index_roots: Vec<Hash256> = index_trees.iter().map(|t| t.root()).collect();
    let chunk_root = chunk_tree.root();
    let roots_path = format!("{}/merkle_onion_roots.bin", data_dir);
    let mut roots = Vec::with_capacity((k + 1) * 32);
    for root in index_roots.iter().chain(std::iter::once(&chunk_root)) {
        roots.extend_from_slice(root);
    }
    std::fs::write(&roots_path, &roots).expect("write roots");
    let super_root = onion_merkle_v3::super_root(&index_roots, &chunk_root);
    let super_root_path = format!("{}/merkle_onion_root.bin", data_dir);
    std::fs::write(&super_root_path, super_root).expect("write super-root");

    let hex: String = super_root.iter().map(|b| format!("{:02x}", b)).collect();
    println!(
        "  tree-tops: {} trees, {} B → {}",
        k + 1,
        std::fs::metadata(&tree_tops_path)
            .map(|m| m.len())
            .unwrap_or(0),
        tree_tops_path
    );
    println!("  super-root: {} → {}", hex, super_root_path);
    println!("Total time:   {:.1}s", t_total.elapsed().as_secs_f64());
}
