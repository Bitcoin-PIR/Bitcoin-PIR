//! The per-bucket Merkle leaves must cover the full INDEX bin (52 B) of a
//! DB V3 table, and a table of another schema is refused.

use build::merkle_bucket_builder::build_bucket_merkle;
use pir_core::cuckoo::{write_header_with_anchor_v3, HeaderAnchor};
use pir_core::merkle::{compute_bin_leaf_hash, compute_parent_n, Hash256, ZERO_HASH};
use pir_core::params::{TableParams, CHUNK_PARAMS, INDEX_PARAMS};
use pir_core::seeds::ChainAnchor;
use std::path::Path;

const BINS: usize = 5;

fn header(params: &TableParams) -> Vec<u8> {
    let anchor = HeaderAnchor::Snapshot(ChainAnchor {
        block_hash: [7; 32],
        block_height: 900_000,
    });
    write_header_with_anchor_v3(params, BINS, 1, &anchor)
}

/// The header with the snapshot marker of a DB V2 table in its magic. Byte 4
/// of the magic holds the marker: 3 for a DB V3 snapshot, 1 for a DB V2 one.
fn header_v2(params: &TableParams) -> Vec<u8> {
    let mut header = header(params);
    assert_eq!(header[4], 3);
    header[4] = 1;
    header
}

/// `k` tables of `BINS` bins, every byte position distinguishable.
fn body(params: &TableParams) -> Vec<u8> {
    (0..params.k * BINS * params.bin_size())
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0])
        .collect()
}

fn write_table(dir: &Path, name: &str, header: &[u8], body: &[u8]) {
    std::fs::write(dir.join(name), [header, body].concat()).unwrap();
}

/// Root of one group's tree, from bins of `bin_size` bytes.
fn group_root(body: &[u8], group: usize, bin_size: usize) -> Hash256 {
    let table = &body[group * BINS * bin_size..][..BINS * bin_size];
    let mut leaves: Vec<Hash256> = table
        .chunks_exact(bin_size)
        .enumerate()
        .map(|(bin, content)| compute_bin_leaf_hash(bin as u32, content))
        .collect();
    leaves.resize(8, ZERO_HASH);
    compute_parent_n(&leaves)
}

#[test]
fn leaves_cover_the_full_bin() {
    let index_params = INDEX_PARAMS;
    let dir = tempfile::tempdir().unwrap();
    let index = body(&index_params);
    let chunk = body(&CHUNK_PARAMS);
    write_table(
        dir.path(),
        "batch_pir_cuckoo.bin",
        &header(&INDEX_PARAMS),
        &index,
    );
    write_table(
        dir.path(),
        "chunk_pir_cuckoo.bin",
        &header(&CHUNK_PARAMS),
        &chunk,
    );

    build_bucket_merkle(dir.path().to_str().unwrap());

    let roots = std::fs::read(dir.path().join("merkle_bucket_roots.bin")).unwrap();
    let roots: Vec<&[u8]> = roots.chunks_exact(32).collect();
    assert_eq!(roots.len(), INDEX_PARAMS.k + CHUNK_PARAMS.k);
    let index_bin = 52;
    assert_eq!(index_params.bin_size(), index_bin);
    for (group, root) in roots.iter().enumerate().take(INDEX_PARAMS.k) {
        assert_eq!(*root, group_root(&index, group, index_bin));
    }
    for group in 0..CHUNK_PARAMS.k {
        assert_eq!(
            roots[INDEX_PARAMS.k + group],
            group_root(&chunk, group, CHUNK_PARAMS.bin_size())
        );
    }
}

#[test]
#[should_panic(expected = "for DB schema V3 (52-byte bins)")]
fn a_table_that_is_not_whole_bins_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let index = body(&INDEX_PARAMS);
    write_table(
        dir.path(),
        "batch_pir_cuckoo.bin",
        &header(&INDEX_PARAMS),
        &index[..index.len() - 1],
    );
    write_table(
        dir.path(),
        "chunk_pir_cuckoo.bin",
        &header(&CHUNK_PARAMS),
        &body(&CHUNK_PARAMS),
    );
    build_bucket_merkle(dir.path().to_str().unwrap());
}

#[test]
#[should_panic(
    expected = "batch_pir_cuckoo.bin: cuckoo header: not a DB V3 table: magic 0xba7cc001c0000004"
)]
fn a_db_v2_index_table_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_table(
        dir.path(),
        "batch_pir_cuckoo.bin",
        &header_v2(&INDEX_PARAMS),
        &body(&INDEX_PARAMS),
    );
    write_table(
        dir.path(),
        "chunk_pir_cuckoo.bin",
        &header(&CHUNK_PARAMS),
        &body(&CHUNK_PARAMS),
    );
    build_bucket_merkle(dir.path().to_str().unwrap());
}

#[test]
#[should_panic(
    expected = "chunk_pir_cuckoo.bin: cuckoo header: not a DB V3 table: magic 0xba7cc001c0000002"
)]
fn a_db_v2_chunk_table_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    write_table(
        dir.path(),
        "batch_pir_cuckoo.bin",
        &header(&INDEX_PARAMS),
        &body(&INDEX_PARAMS),
    );
    write_table(
        dir.path(),
        "chunk_pir_cuckoo.bin",
        &header_v2(&CHUNK_PARAMS),
        &body(&CHUNK_PARAMS),
    );
    build_bucket_merkle(dir.path().to_str().unwrap());
}
