//! Build PER-GROUP Merkle trees for OnionPIR — one tree per PBC group.
//!
//! Phase 3 of the per-group Merkle redesign (retired PLAN_MERKLE_CODING.md /
//! MERKLE_COLOCATION_REVIEW.md §2–§6). Replaces the old flat per-table
//! trees — which spanned every PBC group and so needed a `gid`-cuckoo for
//! the sibling fetch (the batch-size leak, §1) — with one independent
//! tree per PBC group: 75 INDEX trees + 80 DATA(=CHUNK) trees.
//!
//! Each group's tree is arity-`ARITY` (`= onionpir entry_size / 32`, 240 at
//! 7680-byte bins) over that group's cuckoo bins. Leaf hashes are read verbatim from
//! `onion_{index,data}_bin_hashes.bin` — gen_2/gen_3 already applied
//! OnionPIR's no-prefix `SHA256(bin)` leaf hash (§2e), so the leaves are
//! never recomputed here. Internal nodes use `merkle::compute_parent_n`,
//! exactly as the old flat onion build did.
//!
//! Tree-top split: every level except the leaf level is cached
//! client-side (the "tree-top"); the single PIR sibling level (leaf →
//! level-1) is served by a tiny per-group OnionPIR FHE-PIR database whose
//! plaintexts are the level-1 parent rows (19 INDEX / 69 DATA rows per
//! group for mainnet at 7680-byte bins). This tool writes the rows as raw
//! bytes; `onion_prepare` derives the NTT-form tables from them.
//!
//! Output files:
//!   merkle_onion_sib_rows_index.bin / merkle_onion_sib_rows_data.bin
//!       — `[24B header][K groups of rows]`; row `r` of a group is the
//!         `arity` leaf hashes below level-1 node `r`, zero padded.
//!         Header: `[magic u64][K u32][arity u32][rows u32][row_bytes u32]`.
//!   merkle_onion_tree_tops.bin  — 155 per-group tree-tops, concatenated.
//!   merkle_onion_roots.bin      — 155 per-group roots (32B each).
//!   merkle_onion_root.bin       — super-root = SHA256(concat 155 roots) (§2f).
//!
//! # DB V3 (`--schema-v3`)
//!
//! DB V3 has no sibling tables (docs/DB_V3_DESIGN.md §3): the bottom 8 levels
//! of siblings are stored in the last 256 bytes of every bin. This tool then
//! builds 75 binary INDEX trees over the bins of each group and one binary
//! CHUNK tree over the packed entries, hashing the first `entry_size - 256`
//! bytes of each, and writes every leaf's path into `onion_index_bins.bin`
//! and `onion_packed_entries.bin` **in place**. It has to run before those
//! two files are hashed or handed to `onion_prepare`. Output:
//!   merkle_onion_tree_tops.bin  — the level-8 nodes of the 76 trees.
//!   merkle_onion_roots.bin      — 75 INDEX roots, then the CHUNK root.
//!   merkle_onion_root.bin       — the domain-separated super-root of those.
//!
//! Usage: gen_4_build_merkle_onion [--data-dir <dir>] [--schema-v3]

use memmap2::MmapMut;
use pir_core::merkle::{self, Hash256, ZERO_HASH};
use pir_core::onion_merkle_v3;
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufWriter, Write as IoWrite};
use std::time::Instant;

const DEFAULT_DATA_DIR: &str = "/Volumes/Bitcoin/data";

/// `cache_from_level = 1`: the leaf level (level 0) is the single PIR
/// sibling level; every level from 1 up is held in the tree-top cache.
const CACHE_FROM_LEVEL: usize = 1;

/// OnionPIR Merkle arity = `entry_size / 32`, so one internal node's
/// ARITY child hashes pack into exactly one OnionPIR plaintext.
fn onion_merkle_arity() -> usize {
    onionpir::params_info(0).entry_size as usize / 32
}

/// `(data_dir, schema_v3)`.
fn parse_args() -> (String, bool) {
    let args: Vec<String> = std::env::args().collect();
    let mut data_dir = DEFAULT_DATA_DIR.to_string();
    let mut schema_v3 = false;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--data-dir" && i + 1 < args.len() {
            data_dir = args[i + 1].clone();
            i += 1;
        } else if args[i] == "--schema-v3" {
            schema_v3 = true;
        }
        i += 1;
    }
    (data_dir, schema_v3)
}

/// Sibling-rows file magic (low byte = table type: 0 index, 1 data).
fn sib_rows_magic(tree_kind: &str) -> u64 {
    match tree_kind {
        "index" => 0xBA7C_0E52_0000_0000,
        "data" => 0xBA7C_0E52_0000_0001,
        _ => panic!("unknown tree_kind: {}", tree_kind),
    }
}

// ─── Read leaf (bin) hashes ─────────────────────────────────────────────────

/// Read bin hashes written by gen_2/gen_3.
/// Format: `[4B K LE][4B bins_per_table LE][K * bins_per_table * 32B hashes]`.
/// The hashes are OnionPIR's no-prefix `SHA256(bin)` leaves (§2e).
fn read_bin_hashes(path: &str) -> (usize, usize, Vec<Hash256>) {
    let data = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {}", path, e));
    assert!(data.len() >= 8, "{} too short", path);
    let k = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let bins_per_table = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    let total_bins = k * bins_per_table;
    assert_eq!(
        data.len(),
        8 + total_bins * 32,
        "{} size mismatch: expected {} got {}",
        path,
        8 + total_bins * 32,
        data.len()
    );

    let mut hashes = Vec::with_capacity(total_bins);
    for i in 0..total_bins {
        let off = 8 + i * 32;
        let mut h = [0u8; 32];
        h.copy_from_slice(&data[off..off + 32]);
        hashes.push(h);
    }
    (k, bins_per_table, hashes)
}

// ─── Per-group tree ─────────────────────────────────────────────────────────

/// One PBC group's arity-N Merkle tree.
struct PerGroupTree {
    /// `levels[0]` = leaf hashes, `levels[depth]` = `[root]`.
    levels: Vec<Vec<Hash256>>,
    root: Hash256,
}

/// Build a group's arity-N tree from its (already-hashed) leaves.
///
/// Incomplete final groups at each level pad with `ZERO_HASH` — no
/// power-of-arity padding (mirrors `merkle_bucket_builder::build_group_tree`).
fn build_group_tree(leaf_hashes: Vec<Hash256>, arity: usize) -> PerGroupTree {
    let mut levels: Vec<Vec<Hash256>> = vec![leaf_hashes];
    loop {
        let prev = levels.last().unwrap();
        if prev.len() <= 1 {
            break;
        }
        let next_len = prev.len().div_ceil(arity);
        let mut next_level = Vec::with_capacity(next_len);
        for i in 0..next_len {
            let start = i * arity;
            let end = (start + arity).min(prev.len());
            let mut children: Vec<Hash256> = prev[start..end].to_vec();
            children.resize(arity, ZERO_HASH);
            next_level.push(merkle::compute_parent_n(&children));
        }
        levels.push(next_level);
    }
    let root = levels.last().unwrap()[0];
    PerGroupTree { levels, root }
}

// ─── Per-group sibling rows ─────────────────────────────────────────────────

/// Sibling rows per group: the number of level-1 nodes, or 0 for a tree
/// that is a single leaf (its root is the leaf; there is nothing to fetch).
fn sibling_rows_per_group(tree: &PerGroupTree) -> usize {
    tree.levels.get(CACHE_FROM_LEVEL).map_or(0, Vec::len)
}

/// Append one group's sibling rows: row `r` holds the `arity` leaf hashes
/// that are children of level-1 node `r`, i.e. what a client fetches to
/// recompute that node. An incomplete last row is zero padded.
fn append_group_sibling_rows(out: &mut Vec<u8>, tree: &PerGroupTree, arity: usize, rows: usize) {
    let leaves = &tree.levels[0];
    for r in 0..rows {
        for c in 0..arity {
            match leaves.get(r * arity + c) {
                Some(hash) => out.extend_from_slice(hash),
                None => out.extend_from_slice(&ZERO_HASH),
            }
        }
    }
}

// ─── Build one tree kind (75 INDEX or 80 DATA groups) ───────────────────────

/// Build all `k` per-group trees for one tree kind, write their sibling
/// rows, and return the trees (for tree-tops + roots).
fn build_tree_kind(
    tree_kind: &str,
    k: usize,
    bins_per_table: usize,
    leaf_hashes: Vec<Hash256>,
    arity: usize,
    data_dir: &str,
) -> Vec<PerGroupTree> {
    assert_eq!(leaf_hashes.len(), k * bins_per_table);
    let t = Instant::now();

    // 1. Build the k per-group trees in parallel (pure hashing).
    let trees: Vec<PerGroupTree> = (0..k)
        .into_par_iter()
        .map(|g| {
            let start = g * bins_per_table;
            let group_leaves = leaf_hashes[start..start + bins_per_table].to_vec();
            build_group_tree(group_leaves, arity)
        })
        .collect();

    // Every group has the same bins_per_table → identical tree shape.
    let depth = trees[0].levels.len() - 1;
    let rows = sibling_rows_per_group(&trees[0]);
    for (g, tree) in trees.iter().enumerate() {
        assert_eq!(
            tree.levels.len() - 1,
            depth,
            "{} group {} tree depth differs from group 0",
            tree_kind,
            g
        );
        assert_eq!(
            sibling_rows_per_group(tree),
            rows,
            "{} group {} sibling-row count differs from group 0",
            tree_kind,
            g
        );
    }
    let shape: Vec<usize> = trees[0].levels.iter().map(|l| l.len()).collect();
    println!(
        "  [{}] {} groups, {} leaves/group, tree shape {:?} (depth {})",
        tree_kind, k, bins_per_table, shape, depth
    );

    // 2. Write the sibling rows: fixed stride, so no offset table.
    let row_bytes = arity * 32;
    let sib_path = format!("{}/merkle_onion_sib_rows_{}.bin", data_dir, tree_kind);
    let mut body = Vec::with_capacity(k * rows * row_bytes);
    for tree in &trees {
        append_group_sibling_rows(&mut body, tree, arity, rows);
    }
    {
        let f = File::create(&sib_path).expect("create sibling rows file");
        let mut w = BufWriter::with_capacity(16 * 1024 * 1024, f);
        // 24-byte header: magic, K, arity, rows per group, bytes per row.
        w.write_all(&sib_rows_magic(tree_kind).to_le_bytes())
            .unwrap();
        w.write_all(&(k as u32).to_le_bytes()).unwrap();
        w.write_all(&(arity as u32).to_le_bytes()).unwrap();
        w.write_all(&(rows as u32).to_le_bytes()).unwrap();
        w.write_all(&(row_bytes as u32).to_le_bytes()).unwrap();
        w.write_all(&body).unwrap();
        w.flush().unwrap();
    }
    println!(
        "  [{}] wrote {} — {} groups × {} rows × {} B = {:.1} MB",
        tree_kind,
        sib_path,
        k,
        rows,
        row_bytes,
        (24 + body.len()) as f64 / 1e6
    );
    println!("  [{}] done in {:.2?}", tree_kind, t.elapsed());

    trees
}

// ─── Tree-top + roots writers ───────────────────────────────────────────────

/// Write the 155 per-group tree-tops (75 INDEX then 80 DATA) to one blob.
///
/// Format:
///   `[4B num_trees LE]`
///   Per tree: `[1B cache_from_level][4B total_nodes LE][2B arity LE]`
///             `[1B num_cached_levels]`
///             Per cached level: `[4B num_nodes LE][num_nodes × 32B]`
fn write_tree_tops(
    path: &str,
    index_trees: &[PerGroupTree],
    data_trees: &[PerGroupTree],
    arity: usize,
) {
    let f = File::create(path).expect("create tree tops");
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, f);

    let num_trees = (index_trees.len() + data_trees.len()) as u32;
    w.write_all(&num_trees.to_le_bytes()).unwrap();
    for tree in index_trees.iter().chain(data_trees.iter()) {
        write_one_tree_top(&mut w, tree, arity);
    }
    w.flush().unwrap();

    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    println!(
        "  tree-tops: {} trees, {:.2} MB → {}",
        num_trees,
        size as f64 / 1e6,
        path
    );
}

fn write_one_tree_top(w: &mut impl IoWrite, tree: &PerGroupTree, arity: usize) {
    let cached = &tree.levels[CACHE_FROM_LEVEL..];
    let total_nodes: usize = cached.iter().map(|l| l.len()).sum();
    w.write_all(&[CACHE_FROM_LEVEL as u8]).unwrap();
    w.write_all(&(total_nodes as u32).to_le_bytes()).unwrap();
    w.write_all(&(arity as u16).to_le_bytes()).unwrap();
    w.write_all(&[cached.len() as u8]).unwrap();
    for level in cached {
        w.write_all(&(level.len() as u32).to_le_bytes()).unwrap();
        for h in level {
            w.write_all(h).unwrap();
        }
    }
}

/// Write the 155 per-group roots and the super-root (§2f).
fn write_roots(data_dir: &str, index_trees: &[PerGroupTree], data_trees: &[PerGroupTree]) {
    let roots: Vec<Hash256> = index_trees
        .iter()
        .chain(data_trees.iter())
        .map(|t| t.root)
        .collect();

    let roots_path = format!("{}/merkle_onion_roots.bin", data_dir);
    {
        let f = File::create(&roots_path).expect("create roots");
        let mut w = BufWriter::new(f);
        for r in &roots {
            w.write_all(r).unwrap();
        }
        w.flush().unwrap();
    }

    let mut preimage = Vec::with_capacity(roots.len() * 32);
    for r in &roots {
        preimage.extend_from_slice(r);
    }
    let super_root = merkle::sha256(&preimage);
    let super_root_path = format!("{}/merkle_onion_root.bin", data_dir);
    std::fs::write(&super_root_path, super_root).expect("write super-root");

    let hex: String = super_root
        .iter()
        .take(8)
        .map(|b| format!("{:02x}", b))
        .collect();
    println!("  roots: {} per-group roots → {}", roots.len(), roots_path);
    println!("  super-root: {}... → {}", hex, super_root_path);
}

// ─── DB V3: binary trees, bottom 8 sibling levels stored in the bins ────────

const INDEX_META_MAGIC: u64 = 0xBA7C_0010_0000_0002;

fn map_read_write(path: &str) -> MmapMut {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap_or_else(|e| panic!("open {}: {}", path, e));
    unsafe { MmapMut::map_mut(&file) }.unwrap_or_else(|e| panic!("mmap {}: {}", path, e))
}

/// One tree's tree-top: its level-8 nodes, in the per-tree layout of the DB
/// V2 blob with a single cached level.
fn write_v3_tree_top(w: &mut impl IoWrite, tree: &onion_merkle_v3::Tree) {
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

fn build_v3(data_dir: &str) {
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
            write_v3_tree_top(&mut w, tree);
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

// ─── Main ───────────────────────────────────────────────────────────────────

fn main() {
    let (data_dir, schema_v3) = parse_args();
    if schema_v3 {
        build_v3(&data_dir);
        return;
    }
    let arity = onion_merkle_arity();

    println!("=== Gen 4: Build Per-Group OnionPIR Merkle Trees ===");
    println!("Data dir:  {}", data_dir);
    println!("Arity:     {} (onionpir entry_size / 32)", arity);
    println!("Layout:    one tree per PBC group; 1 PIR sibling level (leaf → level-1)");
    println!();
    let t_total = Instant::now();

    // 1. Read leaf hashes (gen_2/gen_3 output; OnionPIR no-prefix SHA256).
    let index_path = format!("{}/onion_index_bin_hashes.bin", data_dir);
    println!("[1] Reading INDEX bin hashes from {}...", index_path);
    let (index_k, index_bins, index_hashes) = read_bin_hashes(&index_path);
    println!(
        "    K={}, bins/group={}, leaves={}",
        index_k,
        index_bins,
        index_k * index_bins
    );

    let data_path = format!("{}/onion_data_bin_hashes.bin", data_dir);
    println!("[2] Reading DATA bin hashes from {}...", data_path);
    let (data_k, data_bins, data_hashes) = read_bin_hashes(&data_path);
    println!(
        "    K={}, bins/group={}, leaves={}",
        data_k,
        data_bins,
        data_k * data_bins
    );

    // 2. Build per-group trees + per-group sibling rows.
    println!("\n[3] Building INDEX per-group trees...");
    let index_trees = build_tree_kind("index", index_k, index_bins, index_hashes, arity, &data_dir);

    println!("\n[4] Building DATA per-group trees...");
    let data_trees = build_tree_kind("data", data_k, data_bins, data_hashes, arity, &data_dir);

    // 3. Tree-tops + roots + super-root.
    println!("\n[5] Writing tree-tops + roots...");
    let tree_tops_path = format!("{}/merkle_onion_tree_tops.bin", data_dir);
    write_tree_tops(&tree_tops_path, &index_trees, &data_trees, arity);
    write_roots(&data_dir, &index_trees, &data_trees);

    println!();
    println!("=== Summary ===");
    println!("Arity:        {}", arity);
    println!(
        "INDEX:        {} trees, {} leaves/group",
        index_k, index_bins
    );
    println!("DATA:         {} trees, {} leaves/group", data_k, data_bins);
    println!("Total trees:  {}", index_k + data_k);
    println!("Total time:   {:.1}s", t_total.elapsed().as_secs_f64());
}
