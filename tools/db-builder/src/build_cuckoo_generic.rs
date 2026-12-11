//! Generic cuckoo table builder for any sub-table type (INDEX or CHUNK).
//!
//! This is the parameterized version of gen_2/gen_3 that works for both
//! main UTXO databases and delta databases. It reads table parameters
//! from the command line and uses pir-core's generic cuckoo building.
//!
//! For INDEX level:
//!   build_cuckoo_generic index <index_file> <output_file>
//!   Reads 25-byte index entries, builds K=75 cuckoo tables with tagged slots.
//!
//! For CHUNK level:
//!   build_cuckoo_generic chunk <chunks_file> <index_file> <output_file>
//!   Reads chunks data + index file, builds K=80 cuckoo tables with inlined data.

use memmap2::Mmap;
use pir_core::cuckoo::{self, HeaderAnchor};
use pir_core::hash;
use pir_core::params::*;
use pir_core::seeds::{
    ChainAnchor, DeltaAnchor, DeltaSeeds, SnapshotSeeds, CHAIN_ANCHOR_BYTES, DELTA_ANCHOR_BYTES,
};
use rayon::prelude::*;
use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// Legacy fallback seeds, used only when no --anchor is supplied.
///
/// These match the hardcoded values from pre-chain-derivation builds.
/// New builds should always pass --anchor pointing at chain_anchor.bin
/// (snapshot) or delta_anchor.bin (delta) so seeds are reproducible.
mod legacy {
    pub const INDEX_MASTER: u64 = 0x71a2ef38b4c90d15;
    pub const CHUNK_MASTER: u64 = 0xa3f7c2d918e4b065;
    pub const TAG_SEED: u64 = 0xd4e5f6a7b8c91023;
}

struct ResolvedAnchor {
    schema_v3: bool,
    /// Anchor to embed in the v2 cuckoo file header (Phase C). `None`
    /// means the legacy MAGIC + hardcoded seeds path is used and the
    /// output is byte-identical to a pre-Phase-C build.
    anchor: Option<HeaderAnchor>,
    index_master: u64,
    chunk_master: u64,
    index_tag: u64,
}

fn resolve_seeds(anchor_path: Option<&PathBuf>, schema_v3: bool) -> ResolvedAnchor {
    match anchor_path {
        Some(path) => {
            let bytes = std::fs::read(path).unwrap_or_else(|e| {
                eprintln!("error: failed to read anchor {}: {}", path.display(), e);
                std::process::exit(1);
            });
            match bytes.len() {
                CHAIN_ANCHOR_BYTES => {
                    let a = ChainAnchor::from_bytes(&bytes).unwrap_or_else(|e| {
                        eprintln!("error: bad ChainAnchor {}: {}", path.display(), e);
                        std::process::exit(1);
                    });
                    let s = if schema_v3 {
                        SnapshotSeeds::derive_v3(&a)
                    } else {
                        SnapshotSeeds::derive(&a)
                    };
                    println!(
                        "Anchor: {} (snapshot, height={})",
                        path.display(),
                        a.block_height
                    );
                    ResolvedAnchor {
                        schema_v3,
                        anchor: Some(HeaderAnchor::Snapshot(a)),
                        index_master: s.index_master,
                        chunk_master: s.chunk_master,
                        index_tag: s.index_tag,
                    }
                }
                DELTA_ANCHOR_BYTES => {
                    let a = DeltaAnchor::from_bytes(&bytes).unwrap_or_else(|e| {
                        eprintln!("error: bad DeltaAnchor {}: {}", path.display(), e);
                        std::process::exit(1);
                    });
                    let s = if schema_v3 {
                        DeltaSeeds::derive_v3(&a)
                    } else {
                        DeltaSeeds::derive(&a)
                    };
                    println!(
                        "Anchor: {} (delta, {}→{})",
                        path.display(),
                        a.from.block_height,
                        a.to.block_height
                    );
                    ResolvedAnchor {
                        schema_v3,
                        anchor: Some(HeaderAnchor::Delta(a)),
                        index_master: s.index_master,
                        chunk_master: s.chunk_master,
                        index_tag: s.index_tag,
                    }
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
            eprintln!("WARNING: --anchor not supplied; using LEGACY hardcoded seeds.");
            eprintln!("         Output is NOT reproducible against peers without coordination.");
            ResolvedAnchor {
                schema_v3,
                anchor: None,
                index_master: legacy::INDEX_MASTER,
                chunk_master: legacy::CHUNK_MASTER,
                index_tag: legacy::TAG_SEED,
            }
        }
    }
}

fn print_usage(prog: &str) {
    eprintln!("Usage:");
    eprintln!(
        "  {} index <index_file> <output_file> [--anchor <anchor.bin>]",
        prog
    );
    eprintln!(
        "  {} chunk <chunks_file> <index_file> <output_file> [--anchor <anchor.bin>]",
        prog
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage(&args[0]);
        std::process::exit(1);
    }

    // Parse --anchor first, then collect positional args.
    let mut positional: Vec<String> = Vec::new();
    let mut anchor: Option<PathBuf> = None;
    let mut schema_v3 = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--schema-v3" => schema_v3 = true,
            "--anchor" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --anchor requires a path argument");
                    std::process::exit(2);
                }
                anchor = Some(PathBuf::from(&args[i]));
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.is_empty() {
        print_usage(&args[0]);
        std::process::exit(1);
    }

    if schema_v3 && anchor.is_none() {
        eprintln!("error: --schema-v3 requires --anchor to select V3 magic and seeds");
        std::process::exit(2);
    }
    let seeds = resolve_seeds(anchor.as_ref(), schema_v3);

    match positional[0].as_str() {
        "index" => {
            if positional.len() != 3 {
                eprintln!(
                    "Usage: {} index <index_file> <output_file> [--anchor <path>]",
                    args[0]
                );
                std::process::exit(1);
            }
            build::schema_marker::require_or_exit(&positional[1], schema_v3);
            build_index_cuckoo(&positional[1], &positional[2], &seeds);
        }
        "chunk" => {
            if positional.len() != 4 {
                eprintln!(
                    "Usage: {} chunk <chunks_file> <index_file> <output_file> [--anchor <path>]",
                    args[0]
                );
                std::process::exit(1);
            }
            build::schema_marker::require_or_exit(&positional[2], schema_v3);
            build_chunk_cuckoo(&positional[1], &positional[2], &positional[3], &seeds);
        }
        _ => {
            eprintln!("Unknown mode: {}. Use 'index' or 'chunk'.", positional[0]);
            std::process::exit(1);
        }
    }
}

// ─── INDEX-level cuckoo builder ─────────────────────────────────────────────

fn build_index_cuckoo(index_file: &str, output_file: &str, seeds: &ResolvedAnchor) {
    let params = if seeds.schema_v3 {
        INDEX_PARAMS_V3.with_master_seed(seeds.index_master)
    } else {
        INDEX_PARAMS.with_master_seed(seeds.index_master)
    };
    let params = &params;
    let tag_seed = seeds.index_tag;
    let script_hash_size = if seeds.schema_v3 { 32 } else { 20 };
    let index_record_size = script_hash_size + 5;
    let index_slot_size = if seeds.schema_v3 {
        INDEX_SLOT_V3_SIZE
    } else {
        INDEX_SLOT_SIZE
    };

    println!("=== Generic Index Cuckoo Builder ===");
    println!("Input:  {}", index_file);
    println!("Output: {}", output_file);
    println!(
        "K={}, slots_per_bin={}, slot_size={}, num_hashes={}",
        params.k, params.slots_per_bin, params.slot_size, params.num_hashes
    );
    println!(
        "master_seed=0x{:016x}, tag_seed=0x{:016x}",
        params.master_seed, tag_seed
    );
    println!();

    // Memory-map input
    let f = File::open(index_file).expect("open index file");
    let mmap = unsafe { Mmap::map(&f) }.expect("mmap index file");
    assert_eq!(mmap.len() % index_record_size, 0, "malformed INDEX source");
    let n = mmap.len() / index_record_size;
    println!(
        "[1] Loaded {} index entries ({:.1} MB)",
        n,
        mmap.len() as f64 / 1e6
    );

    // Step 2: Assign entries to groups
    println!("[2] Assigning entries to {} groups...", params.k);
    let t = Instant::now();

    let mut group_entries: Vec<Vec<usize>> = vec![Vec::new(); params.k];
    for i in 0..n {
        let offset = i * index_record_size;
        let script_hash = &mmap[offset..offset + script_hash_size];
        let groups = if seeds.schema_v3 {
            hash::derive_groups_3_v3(script_hash, params.k)
        } else {
            hash::derive_groups_3(script_hash, params.k)
        };
        for &b in &groups {
            group_entries[b].push(i);
        }
    }

    let max_load = group_entries.iter().map(|v| v.len()).max().unwrap_or(0);
    let bins_per_table = cuckoo::compute_bins_per_table(max_load, params.slots_per_bin);
    println!(
        "    Max group load: {}, bins_per_table: {}",
        max_load, bins_per_table
    );
    println!("    Done in {:.2?}", t.elapsed());

    // Step 3: Build cuckoo tables in parallel
    println!("[3] Building cuckoo tables...");
    let t = Instant::now();
    let done_count = AtomicUsize::new(0);

    let tables: Vec<Vec<u32>> = (0..params.k)
        .into_par_iter()
        .map(|group_id| {
            let entries = &group_entries[group_id];
            let script_hashes: Vec<&[u8]> = entries
                .iter()
                .map(|&i| &mmap[i * index_record_size..i * index_record_size + script_hash_size])
                .collect();

            // A slot is identified by its tag alone.
            let mut tags: Vec<u64> = script_hashes
                .iter()
                .map(|script_hash| {
                    if seeds.schema_v3 {
                        u64::from_le_bytes(hash::compute_tag_v3(tag_seed, script_hash))
                    } else {
                        hash::compute_tag(tag_seed, script_hash)
                    }
                })
                .collect();
            build::tag_check::check_group_tags("INDEX", group_id, &mut tags, seeds.schema_v3);
            drop(tags);

            let table = if seeds.schema_v3 {
                cuckoo::build_byte_keyed_table_v3(&script_hashes, group_id, params, bins_per_table)
            } else {
                cuckoo::build_byte_keyed_table(&script_hashes, group_id, params, bins_per_table)
            };

            let d = done_count.fetch_add(1, Ordering::Relaxed) + 1;
            if d.is_multiple_of(10) || d == params.k {
                eprint!("\r    {}/{} tables built   ", d, params.k);
            }
            table
        })
        .collect();

    eprintln!();
    println!("    Done in {:.2?}", t.elapsed());

    // Step 4: Serialize
    println!("[4] Serializing to {}...", output_file);
    let t = Instant::now();

    let header = if seeds.schema_v3 {
        cuckoo::write_header_with_anchor_v3(
            params,
            bins_per_table,
            tag_seed,
            seeds.anchor.as_ref().expect("V3 requires an anchor"),
        )
    } else {
        cuckoo::write_header_with_anchor(params, bins_per_table, tag_seed, seeds.anchor.as_ref())
    };
    let f = File::create(output_file).expect("create output file");
    let mut w = BufWriter::with_capacity(16 * 1024 * 1024, f);
    w.write_all(&header).unwrap();
    let zero_slot = vec![0u8; index_slot_size];

    for group_id in 0..params.k {
        let table = &tables[group_id];
        let entries = &group_entries[group_id];

        for &entry_local in table.iter().take(bins_per_table * params.slots_per_bin) {
            if entry_local == cuckoo::EMPTY {
                // Empty slot: write zeros (13 bytes = index_slot_size)
                w.write_all(&zero_slot).unwrap();
            } else {
                let global_idx = entries[entry_local as usize];
                let offset = global_idx * index_record_size;
                let script_hash = &mmap[offset..offset + script_hash_size];

                // Write tagged entry: [8B tag][4B start_chunk_id][1B num_chunks]
                if seeds.schema_v3 {
                    let tag = hash::compute_tag_v3(tag_seed, script_hash);
                    w.write_all(&tag).unwrap();
                } else {
                    let tag = hash::compute_tag(tag_seed, script_hash);
                    w.write_all(&tag.to_le_bytes()).unwrap();
                }
                // start_chunk_id (4B) + num_chunks (1B)
                w.write_all(&mmap[offset + script_hash_size..offset + index_record_size])
                    .unwrap();
            }
        }
    }

    w.flush().unwrap();
    let file_size = std::fs::metadata(output_file).map(|m| m.len()).unwrap_or(0);
    println!(
        "    Written {:.2} GB in {:.2?}",
        file_size as f64 / 1e9,
        t.elapsed()
    );
    println!();
    println!("Done.");
}

// ─── CHUNK-level cuckoo builder ─────────────────────────────────────────────

fn build_chunk_cuckoo(
    chunks_file: &str,
    index_file: &str,
    output_file: &str,
    seeds: &ResolvedAnchor,
) {
    let _ = index_file; // referenced by the binary's CLI but currently unused here
    let params = CHUNK_PARAMS.with_master_seed(seeds.chunk_master);
    let params = &params;

    println!("=== Generic Chunk Cuckoo Builder ===");
    println!("Chunks: {}", chunks_file);
    println!("Index:  {}", index_file);
    println!("Output: {}", output_file);
    println!(
        "K={}, slots_per_bin={}, num_hashes={}",
        params.k, params.slots_per_bin, params.num_hashes
    );
    println!("master_seed=0x{:016x}", params.master_seed);
    println!();

    // Memory-map chunks data
    let f = File::open(chunks_file).expect("open chunks file");
    let chunks_mmap = unsafe { Mmap::map(&f) }.expect("mmap chunks file");
    let num_chunks = chunks_mmap.len() / CHUNK_SIZE;
    println!(
        "[1] Loaded {} chunks ({:.1} MB)",
        num_chunks,
        chunks_mmap.len() as f64 / 1e6
    );

    // Step 2: Assign chunks to groups
    println!(
        "[2] Assigning {} chunks to {} groups...",
        num_chunks, params.k
    );
    let t = Instant::now();

    let mut group_chunks: Vec<Vec<u32>> = vec![Vec::new(); params.k];
    for chunk_id in 0..num_chunks as u32 {
        let groups = hash::derive_int_groups_3(chunk_id, params.k);
        for &b in &groups {
            group_chunks[b].push(chunk_id);
        }
    }

    let max_load = group_chunks.iter().map(|v| v.len()).max().unwrap_or(0);
    let bins_per_table = cuckoo::compute_bins_per_table(max_load, params.slots_per_bin);
    println!(
        "    Max group load: {}, bins_per_table: {}",
        max_load, bins_per_table
    );
    println!("    Done in {:.2?}", t.elapsed());

    // Step 3: Build cuckoo tables in parallel
    println!("[3] Building cuckoo tables...");
    let t = Instant::now();
    let done_count = AtomicUsize::new(0);

    let tables: Vec<Vec<u32>> = (0..params.k)
        .into_par_iter()
        .map(|group_id| {
            let ids = &group_chunks[group_id];
            let table = cuckoo::build_int_keyed_table(ids, group_id, params, bins_per_table);

            let d = done_count.fetch_add(1, Ordering::Relaxed) + 1;
            if d.is_multiple_of(10) || d == params.k {
                eprint!("\r    {}/{} tables built   ", d, params.k);
            }
            table
        })
        .collect();

    eprintln!();
    println!("    Done in {:.2?}", t.elapsed());

    // Step 4: Serialize with inlined data
    println!("[4] Serializing to {}...", output_file);
    let t = Instant::now();

    let header = if seeds.schema_v3 {
        cuckoo::write_header_with_anchor_v3(
            params,
            bins_per_table,
            0,
            seeds.anchor.as_ref().expect("V3 requires an anchor"),
        )
    } else {
        cuckoo::write_header_with_anchor(params, bins_per_table, 0, seeds.anchor.as_ref())
    };
    let f = File::create(output_file).expect("create output file");
    let mut w = BufWriter::with_capacity(16 * 1024 * 1024, f);
    w.write_all(&header).unwrap();

    let slot_size = 4 + CHUNK_SIZE; // 44 bytes
    let zero_slot = vec![0u8; slot_size];

    for group_id in 0..params.k {
        let table = &tables[group_id];
        let ids = &group_chunks[group_id];

        for &entry_local in table.iter().take(bins_per_table * params.slots_per_bin) {
            if entry_local == cuckoo::EMPTY {
                w.write_all(&zero_slot).unwrap();
            } else {
                let chunk_id = ids[entry_local as usize];
                let data_offset = chunk_id as usize * CHUNK_SIZE;
                let chunk_data = &chunks_mmap[data_offset..data_offset + CHUNK_SIZE];

                // Write inlined slot: [4B chunk_id LE][40B data]
                w.write_all(&chunk_id.to_le_bytes()).unwrap();
                w.write_all(chunk_data).unwrap();
            }
        }
    }

    w.flush().unwrap();
    let file_size = std::fs::metadata(output_file).map(|m| m.len()).unwrap_or(0);
    println!(
        "    Written {:.2} GB in {:.2?}",
        file_size as f64 / 1e9,
        t.elapsed()
    );
    println!();
    println!("Done.");
}
