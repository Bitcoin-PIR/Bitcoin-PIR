//! Derive the NTT-form OnionPIR tables from the raw tables of a database.
//!
//! Input, in the database directory (attested for a production database):
//!
//! | File | Layout |
//! | --- | --- |
//! | `onion_packed_entries.bin` | `E` entries of `entry_size` bytes |
//! | `onion_index_bins.bin` | `K` groups of `bins` raw bins of `entry_size` bytes |
//! | `onion_index_meta.bin` | 44-byte header (`K`, `bins`, seeds) and the chain anchor |
//! | `merkle_onion_sib_rows_{index,data}.bin` | 24-byte header, then `K` groups of `rows` sibling rows |
//!
//! Output, in the derived directory, with a `DERIVED.toml` that names the
//! FHE parameters and the hash of every input and output
//! (`pir_runtime_core::onion_derived`):
//!
//! | File | Layout |
//! | --- | --- |
//! | `onion_shared_ntt.bin` | shared store of `E + 1` entries: `[level][entry]` u64. Entry `E` is all zero; empty bins point to it |
//! | `onion_index_all.bin` | 32-byte header, `K` per-group tables, the chain anchor |
//! | `merkle_onion_sib_{index,data}.bin` | 24-byte header, `K` per-group tables |
//!
//! The result is a function of the raw files and of the FHE parameters of
//! the linked `onionpir` only: two runs give the same bytes.

use memmap2::{Mmap, MmapMut};
use onionpir::{Client as PirClient, Server as PirServer};
use pir_core::onion_unpack::{pack_bytes_into_coefficients, unpack_onion_plaintext};
use pir_runtime_core::onion_derived::{
    OnionDerived, DERIVED_FILENAME, INDEX_ALL_FILENAME, INDEX_BINS_FILENAME, INDEX_META_FILENAME,
    PACKED_ENTRIES_FILENAME, SHARED_NTT_FILENAME, SIB_DATA_FILENAME, SIB_INDEX_FILENAME,
    SIB_ROWS_DATA_FILENAME, SIB_ROWS_INDEX_FILENAME,
};
use rayon::prelude::*;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

const INDEX_META_MAGIC: u64 = 0xBA7C_0010_0000_0002;
const INDEX_META_HEADER_BYTES: usize = 44;
const INDEX_ALL_MAGIC: u64 = 0xBA7C_0010_0000_0003;
const INDEX_ALL_HEADER_BYTES: usize = 32;
const SIB_ROWS_INDEX_MAGIC: u64 = 0xBA7C_0E52_0000_0000;
const SIB_ROWS_DATA_MAGIC: u64 = 0xBA7C_0E52_0000_0001;
const SIB_DB_INDEX_MAGIC: u64 = 0xBA7C_0E51_0000_0000;
const SIB_DB_DATA_MAGIC: u64 = 0xBA7C_0E51_0000_0001;
const SIB_HEADER_BYTES: usize = 24;

/// Entries transformed per call into the shared store.
const STORE_BATCH: usize = 64;

/// Entries of the shared store transformed in memory at a time. The store is
/// `[level][entry]`, so consecutive entries land in one run per level; a tile
/// is written as those runs, each once. 16,384 entries are 512 MiB at 4096
/// levels and give runs of 128 KiB.
const STORE_TILE: usize = 16_384;

/// What one run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub entry_size: usize,
    pub packed_entries: u64,
    pub index_groups: u32,
    pub index_bins_per_group: u32,
    pub sibling_rows_index: u32,
    pub sibling_rows_data: u32,
    /// Bytes of the four derived tables, in `OUTPUT_FILENAMES` order. A DB V3
    /// database has no sibling rows or tables: those four fields are 0.
    pub shared_ntt_bytes: u64,
    pub index_all_bytes: u64,
    pub sib_index_bytes: u64,
    pub sib_data_bytes: u64,
    /// Queries answered from the derived tables and compared with the raw
    /// bytes (0 when verification was skipped).
    pub verified_queries: usize,
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

fn map_read(path: &Path) -> Result<Mmap, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    // SAFETY: the file is a build input that nothing modifies while this tool runs.
    unsafe { Mmap::map(&file) }.map_err(|e| format!("cannot map {}: {e}", path.display()))
}

/// A new zero-filled file of `len` bytes, mapped for writing. `len` > 0.
fn map_new(path: &Path, len: u64) -> Result<MmapMut, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    file.set_len(len)
        .map_err(|e| format!("cannot size {}: {e}", path.display()))?;
    // SAFETY: the file was just created by this process and is not shared.
    unsafe { MmapMut::map_mut(&file) }.map_err(|e| format!("cannot map {}: {e}", path.display()))
}

/// A raw pointer rayon workers may share: each writes a disjoint entry range.
#[derive(Clone, Copy)]
struct StorePtr(*mut u64);
unsafe impl Send for StorePtr {}
unsafe impl Sync for StorePtr {}

impl StorePtr {
    /// A method, so that a closure captures the wrapper and not its field.
    fn get(self) -> *mut u64 {
        self.0
    }
}

/// `onion_packed_entries.bin` → `onion_shared_ntt.bin`. Returns `(E, bytes)`.
///
/// The entries of one level are far apart in the input order, so a store
/// filled entry by entry is written all over the file at once. Mapping the
/// file and scattering into it made the kernel write every page back many
/// times (13 GB took six minutes); a tile transformed in memory and written
/// as one run per level takes seconds.
fn prepare_shared_store(
    packed: &Path,
    out: &Path,
    entry_size: usize,
) -> Result<(u64, u64), String> {
    prepare_shared_store_tiled(packed, out, entry_size, STORE_TILE, STORE_BATCH)
}

fn prepare_shared_store_tiled(
    packed: &Path,
    out: &Path,
    entry_size: usize,
    store_tile: usize,
    store_batch: usize,
) -> Result<(u64, u64), String> {
    assert!(store_tile > 0 && store_batch > 0);
    let info = onionpir::params_info(1);
    let (n, levels) = (info.poly_degree as usize, info.coeff_val_cnt as usize);
    let input = map_read(packed)?;
    if input.len() % entry_size != 0 {
        return Err(format!(
            "{} is {} bytes, not a multiple of the entry size {entry_size}",
            packed.display(),
            input.len()
        ));
    }
    let entries = input.len() / entry_size;
    // One more entry than the database has: the all-zero entry that empty
    // bins and shape padding point to. A new file reads as zero, and the NTT
    // of the zero plaintext is zero, so it needs no write.
    let store_entries = entries + 1;
    let bytes = (levels * store_entries * 8) as u64;
    let failed = |e: std::io::Error| format!("cannot write {}: {e}", out.display());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    file.set_len(bytes).map_err(failed)?;

    let mut tile = vec![0u64; levels * store_tile.min(entries)];
    for first in (0..entries).step_by(store_tile) {
        let count = store_tile.min(entries - first);
        // `[level][entry of this tile]`: every element is written below.
        let tile = &mut tile[..levels * count];
        let ptr = StorePtr(tile.as_mut_ptr());
        let batches: Vec<usize> = (0..count).step_by(store_batch).collect();
        batches
            .par_iter()
            .try_for_each(|&at| -> Result<(), String> {
                let batch = store_batch.min(count - at);
                let mut coeffs = Vec::with_capacity(batch * n);
                for entry in first + at..first + at + batch {
                    let raw = &input[entry * entry_size..(entry + 1) * entry_size];
                    coeffs.extend_from_slice(&pack_bytes_into_coefficients(raw, entry_size, n));
                }
                // SAFETY: the tile holds `levels * count` u64 and this worker is
                // the only writer of its entries [at, at + batch).
                let ok = unsafe {
                    onionpir::ntt_into_shared_store_raw(
                        ptr.get(),
                        count as u64,
                        &coeffs,
                        batch as u64,
                        at as u64,
                    )
                };
                if ok {
                    Ok(())
                } else {
                    Err(format!(
                        "ntt_into_shared_store refused entries {}..{}",
                        first + at,
                        first + at + batch
                    ))
                }
            })?;
        for (level, run) in tile.chunks_exact(count).enumerate() {
            // SAFETY: a `u64` slice read as its bytes, in the byte order the
            // server maps the file with.
            let run =
                unsafe { std::slice::from_raw_parts(run.as_ptr().cast::<u8>(), run.len() * 8) };
            file.seek(SeekFrom::Start(
                ((level * store_entries + first) * 8) as u64,
            ))
            .map_err(failed)?;
            file.write_all(run).map_err(failed)?;
        }
    }
    file.sync_all().map_err(failed)?;
    Ok((entries as u64, bytes))
}

/// One per-group table: a server shaped for `rows` plaintexts holding `rows`
/// raw rows of `entry_size` bytes, written as its `save_db` blob into `out`.
/// Plaintexts beyond `rows` (shape padding) are zero.
fn write_group_table(
    raw_rows: &[u8],
    rows: usize,
    entry_size: usize,
    out: &mut [u8],
) -> Result<(), String> {
    let info = onionpir::params_info(rows as u64);
    let (n, num_pt) = (info.poly_degree as usize, info.num_plaintexts as usize);
    let mut server = PirServer::new(rows as u64);
    let zero = vec![0u8; entry_size];
    const PUSH: usize = 128;
    let mut first = 0;
    while first < num_pt {
        let count = PUSH.min(num_pt - first);
        let mut coeffs = Vec::with_capacity(count * n);
        for row in first..first + count {
            let raw = if row < rows {
                &raw_rows[row * entry_size..(row + 1) * entry_size]
            } else {
                &zero[..]
            };
            coeffs.extend_from_slice(&pack_bytes_into_coefficients(raw, entry_size, n));
        }
        if !server.push_plaintexts(&coeffs, count as u64, first as u64, &[]) {
            return Err(format!(
                "push_plaintexts refused rows {first}..{}",
                first + count
            ));
        }
        first += count;
    }
    if !server.save_db_to_buffer(out) {
        return Err("save_db_to_buffer refused the table".into());
    }
    Ok(())
}

/// Bytes of the per-group table of a server shaped for `rows` plaintexts.
fn group_table_len(rows: usize) -> usize {
    PirServer::new(rows as u64).db_blob_len() as usize
}

struct IndexMeta {
    k: usize,
    bins: usize,
    /// 0, or the snapshot / delta marker XOR'd into every Onion magic.
    magic_xor: u64,
    anchor: Vec<u8>,
}

impl IndexMeta {
    /// A DB V3 database: Merkle siblings in the bins, no sibling tables.
    fn schema_v3(&self) -> bool {
        matches!(
            self.magic_xor,
            ANCHOR_MAGIC_V3_SNAPSHOT_XOR | ANCHOR_MAGIC_V3_DELTA_XOR
        )
    }
}

use pir_core::cuckoo::{
    ANCHOR_MAGIC_DELTA_XOR, ANCHOR_MAGIC_SNAPSHOT_XOR, ANCHOR_MAGIC_V3_DELTA_XOR,
    ANCHOR_MAGIC_V3_SNAPSHOT_XOR,
};
const CHAIN_ANCHOR_BYTES: usize = 36;
const DELTA_ANCHOR_BYTES: usize = 72;

fn read_index_meta(path: &Path) -> Result<IndexMeta, String> {
    let data = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if data.len() < INDEX_META_HEADER_BYTES {
        return Err(format!("{} is truncated", path.display()));
    }
    let magic = u64_at(&data, 0);
    let magic_xor = magic ^ INDEX_META_MAGIC;
    let expected_anchor_len = match magic_xor {
        0 => 0,
        ANCHOR_MAGIC_SNAPSHOT_XOR | ANCHOR_MAGIC_V3_SNAPSHOT_XOR => CHAIN_ANCHOR_BYTES,
        ANCHOR_MAGIC_DELTA_XOR | ANCHOR_MAGIC_V3_DELTA_XOR => DELTA_ANCHOR_BYTES,
        _ => {
            return Err(format!(
                "{} has unknown magic 0x{magic:016x}",
                path.display()
            ))
        }
    };
    let anchor = data[INDEX_META_HEADER_BYTES..].to_vec();
    if anchor.len() != expected_anchor_len {
        return Err(format!(
            "{} has anchor length {}, expected {expected_anchor_len}",
            path.display(),
            anchor.len()
        ));
    }
    let (k, bins) = (u32_at(&data, 8) as usize, u32_at(&data, 20) as usize);
    if k == 0 || bins == 0 {
        return Err(format!("{} has K = {k}, bins = {bins}", path.display()));
    }
    Ok(IndexMeta {
        k,
        bins,
        magic_xor,
        anchor,
    })
}

/// `onion_index_bins.bin` + `onion_index_meta.bin` → `onion_index_all.bin`.
fn prepare_index_all(
    bins_path: &Path,
    meta: &IndexMeta,
    out: &Path,
    entry_size: usize,
) -> Result<u64, String> {
    let input = map_read(bins_path)?;
    let group_bytes = meta.bins * entry_size;
    if input.len() != meta.k * group_bytes {
        return Err(format!(
            "{} is {} bytes, expected K * bins * entry_size = {}",
            bins_path.display(),
            input.len(),
            meta.k * group_bytes
        ));
    }
    let blob_len = group_table_len(meta.bins);
    let bytes = (INDEX_ALL_HEADER_BYTES + meta.k * blob_len + meta.anchor.len()) as u64;
    let mut output = map_new(out, bytes)?;
    output[0..8].copy_from_slice(&(INDEX_ALL_MAGIC ^ meta.magic_xor).to_le_bytes());
    output[8..16].copy_from_slice(&(meta.k as u64).to_le_bytes());
    output[16..24].copy_from_slice(&(blob_len as u64).to_le_bytes());
    let tables_end = INDEX_ALL_HEADER_BYTES + meta.k * blob_len;
    output[tables_end..].copy_from_slice(&meta.anchor);
    output[INDEX_ALL_HEADER_BYTES..tables_end]
        .par_chunks_mut(blob_len)
        .enumerate()
        .try_for_each(|(group, table)| {
            let raw = &input[group * group_bytes..(group + 1) * group_bytes];
            write_group_table(raw, meta.bins, entry_size, table)
                .map_err(|e| format!("INDEX group {group}: {e}"))
        })?;
    output
        .flush()
        .map_err(|e| format!("cannot flush {}: {e}", out.display()))?;
    Ok(bytes)
}

/// `merkle_onion_sib_rows_*.bin` → `merkle_onion_sib_*.bin`. Returns
/// `(rows per group, bytes)`.
fn prepare_sibling_db(
    rows_path: &Path,
    out: &Path,
    index: bool,
    entry_size: usize,
) -> Result<(u32, u64), String> {
    let input = map_read(rows_path)?;
    if input.len() < SIB_HEADER_BYTES {
        return Err(format!("{} is truncated", rows_path.display()));
    }
    let (rows_magic, db_magic) = if index {
        (SIB_ROWS_INDEX_MAGIC, SIB_DB_INDEX_MAGIC)
    } else {
        (SIB_ROWS_DATA_MAGIC, SIB_DB_DATA_MAGIC)
    };
    let (k, arity) = (u32_at(&input, 8) as usize, u32_at(&input, 12) as usize);
    let (rows, row_bytes) = (u32_at(&input, 16) as usize, u32_at(&input, 20) as usize);
    if u64_at(&input, 0) != rows_magic
        || k == 0
        || row_bytes != arity * 32
        || row_bytes != entry_size
        || input.len() != SIB_HEADER_BYTES + k * rows * row_bytes
    {
        return Err(format!(
            "{} has a bad header or length (K = {k}, arity = {arity}, rows = {rows}, row bytes = {row_bytes}, entry size = {entry_size})",
            rows_path.display()
        ));
    }
    // A single-bin tree has no sibling rows: a header with no tables.
    let blob_len = if rows == 0 { 0 } else { group_table_len(rows) };
    let blob_len_u32 =
        u32::try_from(blob_len).map_err(|_| "sibling table exceeds 4 GiB".to_string())?;
    let mut header = Vec::with_capacity(SIB_HEADER_BYTES);
    header.extend_from_slice(&db_magic.to_le_bytes());
    header.extend_from_slice(&(k as u32).to_le_bytes());
    header.extend_from_slice(&(arity as u32).to_le_bytes());
    header.extend_from_slice(&(rows as u32).to_le_bytes());
    header.extend_from_slice(&blob_len_u32.to_le_bytes());
    let bytes = (SIB_HEADER_BYTES + k * blob_len) as u64;
    let mut output = map_new(out, bytes)?;
    output[..SIB_HEADER_BYTES].copy_from_slice(&header);
    if rows != 0 {
        let group_bytes = rows * row_bytes;
        output[SIB_HEADER_BYTES..]
            .par_chunks_mut(blob_len)
            .enumerate()
            .try_for_each(|(group, table)| {
                let start = SIB_HEADER_BYTES + group * group_bytes;
                write_group_table(&input[start..start + group_bytes], rows, row_bytes, table)
                    .map_err(|e| format!("sibling group {group}: {e}"))
            })?;
    }
    output
        .flush()
        .map_err(|e| format!("cannot flush {}: {e}", out.display()))?;
    Ok((rows as u32, bytes))
}

/// Answer a query for plaintext `pt` of `server` and return the decoded bin.
fn query_bin(
    server: &mut PirServer,
    shape: u64,
    pt: u64,
    entry_size: usize,
) -> Result<Vec<u8>, String> {
    let client = PirClient::new(shape);
    let id = client.id();
    if !server.set_galois_keys(id, &client.galois_keys())
        || !server.set_gsw_key(id, &client.gsw_key())
    {
        return Err("the server refused freshly generated keys".into());
    }
    let response = server.answer_query(id, &client.generate_query(pt));
    let plaintext = client.decrypt_response(&response);
    unpack_onion_plaintext(
        &plaintext,
        onionpir::params_info(1).poly_degree as usize,
        entry_size,
    )
    .ok_or_else(|| "the response did not decode".to_string())
}

/// Evenly spread sample of at most `want` values of `0..len`, ends included.
fn sample(len: usize, want: usize) -> Vec<usize> {
    let slots = want.min(len);
    let mut picks: Vec<usize> = (0..slots)
        .map(|i| {
            if slots <= 1 {
                0
            } else {
                i * (len - 1) / (slots - 1)
            }
        })
        .collect();
    picks.dedup();
    picks
}

/// Answer real queries from the derived tables and compare with the raw
/// bytes: entries of the shared store through an index table (including the
/// zero entry), bins of the first and last INDEX group, rows of the first
/// and last group of each sibling table. Returns the number of queries.
fn verify(db_dir: &Path, derived_dir: &Path, entry_size: usize) -> Result<usize, String> {
    let mut queries = 0;

    // Shared store: a small server whose index table selects sampled entries.
    let packed = map_read(&db_dir.join(PACKED_ENTRIES_FILENAME))?;
    let entries = packed.len() / entry_size;
    let store_map = map_read(&derived_dir.join(SHARED_NTT_FILENAME))?;
    let levels = onionpir::params_info(1).coeff_val_cnt as usize;
    if store_map.len() != (entries + 1) * levels * 8 {
        return Err("onion_shared_ntt.bin does not hold E + 1 entries".into());
    }
    // SAFETY: page-aligned mapping of whole u64s, alive until the end of this function.
    let store: &[u64] =
        unsafe { std::slice::from_raw_parts(store_map.as_ptr().cast(), store_map.len() / 8) };
    let shape = 200u64;
    let num_pt = onionpir::params_info(shape).num_plaintexts as usize;
    let picks = sample(entries, 3);
    let mut table = vec![entries as u32; num_pt];
    for (slot, &entry) in picks.iter().enumerate() {
        table[1 + slot * 61] = entry as u32;
    }
    let mut server = PirServer::new(shape);
    // SAFETY: `store` and `table` outlive `server`.
    if !unsafe { server.set_shared_database(store, (entries + 1) as u64, &table) } {
        return Err("the server refused the shared store".into());
    }
    for (slot, &entry) in picks.iter().enumerate() {
        let got = query_bin(&mut server, shape, (1 + slot * 61) as u64, entry_size)?;
        if got != packed[entry * entry_size..(entry + 1) * entry_size] {
            return Err(format!(
                "shared store: entry {entry} does not decrypt to the packed entry"
            ));
        }
        queries += 1;
    }
    if query_bin(&mut server, shape, 0, entry_size)? != vec![0u8; entry_size] {
        return Err("shared store: the zero entry does not decrypt to zeros".into());
    }
    queries += 1;
    drop(server);

    // Per-group tables.
    let meta = read_index_meta(&db_dir.join(INDEX_META_FILENAME))?;
    let index_bins = map_read(&db_dir.join(INDEX_BINS_FILENAME))?;
    let index_all = map_read(&derived_dir.join(INDEX_ALL_FILENAME))?;
    let blob_len = u64_at(&index_all, 16) as usize;
    let mut check_group =
        |label: &str, raw: &[u8], table: &[u8], rows: usize| -> Result<(), String> {
            let mut server = PirServer::new(rows as u64);
            // SAFETY: `table` outlives `server`.
            if !unsafe { server.load_db_from_borrowed(table) } {
                return Err(format!("{label}: the table does not load"));
            }
            for row in sample(rows, 2) {
                let got = query_bin(&mut server, rows as u64, row as u64, entry_size)?;
                if got != raw[row * entry_size..(row + 1) * entry_size] {
                    return Err(format!(
                        "{label}: row {row} does not decrypt to the raw bytes"
                    ));
                }
                queries += 1;
            }
            Ok(())
        };
    for group in sample(meta.k, 2) {
        let raw = &index_bins[group * meta.bins * entry_size..(group + 1) * meta.bins * entry_size];
        let start = INDEX_ALL_HEADER_BYTES + group * blob_len;
        check_group(
            &format!("INDEX group {group}"),
            raw,
            &index_all[start..start + blob_len],
            meta.bins,
        )?;
    }
    let sibling_tables: &[(&str, &str)] = if meta.schema_v3() {
        &[]
    } else {
        &[
            (SIB_ROWS_INDEX_FILENAME, SIB_INDEX_FILENAME),
            (SIB_ROWS_DATA_FILENAME, SIB_DATA_FILENAME),
        ]
    };
    for &(rows_name, db_name) in sibling_tables {
        let rows_file = map_read(&db_dir.join(rows_name))?;
        let db_file = map_read(&derived_dir.join(db_name))?;
        let (k, rows) = (
            u32_at(&rows_file, 8) as usize,
            u32_at(&rows_file, 16) as usize,
        );
        let blob_len = u32_at(&db_file, 20) as usize;
        if rows == 0 {
            continue;
        }
        for group in sample(k, 2) {
            let raw =
                &rows_file[SIB_HEADER_BYTES + group * rows * entry_size..][..rows * entry_size];
            let start = SIB_HEADER_BYTES + group * blob_len;
            check_group(
                &format!("{db_name} group {group}"),
                raw,
                &db_file[start..start + blob_len],
                rows,
            )?;
        }
    }
    Ok(queries)
}

/// Derive the tables of `db_dir` into `derived_dir`, which must not exist
/// or must be empty. With `verify`, a few queries are answered from the
/// result and compared with the raw bytes before `DERIVED.toml` is written,
/// so a directory with a sidecar is a complete, checked one.
pub fn prepare(db_dir: &Path, derived_dir: &Path, verify_queries: bool) -> Result<Report, String> {
    match std::fs::read_dir(derived_dir) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(format!("{} is not empty", derived_dir.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir_all(derived_dir)
            .map_err(|e| format!("cannot create {}: {e}", derived_dir.display()))?,
        Err(e) => return Err(format!("cannot read {}: {e}", derived_dir.display())),
    }
    let entry_size = onionpir::params_info(1).entry_size as usize;
    let step = |name: &str, started: Instant, bytes: u64| {
        println!(
            "{name}: {bytes} bytes in {:.1} s",
            started.elapsed().as_secs_f64()
        );
    };

    let started = Instant::now();
    let (packed_entries, shared_ntt_bytes) = prepare_shared_store(
        &db_dir.join(PACKED_ENTRIES_FILENAME),
        &derived_dir.join(SHARED_NTT_FILENAME),
        entry_size,
    )?;
    step(SHARED_NTT_FILENAME, started, shared_ntt_bytes);

    let started = Instant::now();
    let meta = read_index_meta(&db_dir.join(INDEX_META_FILENAME))?;
    let index_all_bytes = prepare_index_all(
        &db_dir.join(INDEX_BINS_FILENAME),
        &meta,
        &derived_dir.join(INDEX_ALL_FILENAME),
        entry_size,
    )?;
    step(INDEX_ALL_FILENAME, started, index_all_bytes);

    // A DB V3 database carries its Merkle siblings in the bins derived above.
    let mut siblings = [(0u32, 0u64); 2];
    if !meta.schema_v3() {
        for (slot, rows_name, db_name, index) in [
            (0, SIB_ROWS_INDEX_FILENAME, SIB_INDEX_FILENAME, true),
            (1, SIB_ROWS_DATA_FILENAME, SIB_DATA_FILENAME, false),
        ] {
            let started = Instant::now();
            siblings[slot] = prepare_sibling_db(
                &db_dir.join(rows_name),
                &derived_dir.join(db_name),
                index,
                entry_size,
            )?;
            step(db_name, started, siblings[slot].1);
        }
    }
    let [(sibling_rows_index, sib_index_bytes), (sibling_rows_data, sib_data_bytes)] = siblings;

    let verified_queries = if verify_queries {
        let started = Instant::now();
        let count = verify(db_dir, derived_dir, entry_size)?;
        println!(
            "verified {count} queries in {:.1} s",
            started.elapsed().as_secs_f64()
        );
        count
    } else {
        0
    };

    let started = Instant::now();
    let sidecar = OnionDerived::describe(
        db_dir,
        derived_dir,
        &onionpir::params_id(),
        meta.schema_v3(),
    )?;
    let tmp_sidecar = derived_dir.join(format!(".{DERIVED_FILENAME}.tmp"));
    let final_sidecar = derived_dir.join(DERIVED_FILENAME);
    {
        let mut f = File::create(&tmp_sidecar)
            .map_err(|e| format!("cannot create {}: {e}", tmp_sidecar.display()))?;
        f.write_all(sidecar.to_toml().as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp_sidecar.display()))?;
    }
    std::fs::rename(&tmp_sidecar, &final_sidecar)
        .map_err(|e| format!("cannot publish {DERIVED_FILENAME}: {e}"))?;
    println!(
        "{DERIVED_FILENAME}: hashed in {:.1} s",
        started.elapsed().as_secs_f64()
    );

    Ok(Report {
        entry_size,
        packed_entries,
        index_groups: meta.k as u32,
        index_bins_per_group: meta.bins as u32,
        sibling_rows_index,
        sibling_rows_data,
        shared_ntt_bytes,
        index_all_bytes,
        sib_index_bytes,
        sib_data_bytes,
        verified_queries,
    })
}

#[cfg(test)]
mod tests;
