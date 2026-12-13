//! Every stage builds DB V3 only: an input that is not marked DB V3, a
//! header of another schema, a build without a chain anchor and the
//! `--schema-v3` option are refused before anything is written.

use std::path::Path;
use std::process::{Command, Output};

fn run(bin: &str, args: &[&str]) -> Output {
    Command::new(bin).args(args).output().unwrap()
}

/// The stage failed with `why` on stderr and left none of `outputs` behind.
fn refused(output: Output, why: &str, dir: &Path, outputs: &[&str]) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "the stage ran: {stderr}");
    assert!(stderr.contains(why), "{stderr}");
    for name in outputs {
        assert!(!dir.join(name).exists(), "a refused stage wrote {name}");
    }
}

const ANCHOR: [u8; 36] = [0x3c; 36];

/// A flat UTXO set of DB V2: 68-byte records with 20-byte HASH160 keys and
/// no schema marker. 340 records are 23,120 bytes, which is also 289 records
/// of 80 bytes.
#[test]
fn an_unmarked_utxo_set_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let d = dir.to_str().unwrap();
    std::fs::write(dir.join("utxo_set.bin"), vec![7u8; 340 * 68]).unwrap();

    refused(
        run(
            env!("CARGO_BIN_EXE_gen_1_build_utxo_chunks"),
            &["--data-dir", d],
        ),
        "not marked DB V3",
        dir,
        &["utxo_chunks_nodust.bin", "utxo_chunks_index_nodust.bin"],
    );
    refused(
        run(env!("CARGO_BIN_EXE_gen_1_onion"), &["--data-dir", d]),
        "not marked DB V3",
        dir,
        &["onion_packed_entries.bin", "onion_index.bin"],
    );
}

/// OnionPIR index records without the marker, and marked records without the
/// chain anchor the seeds are derived from.
#[test]
fn the_onion_cuckoo_stages_need_marked_records_and_an_anchor() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let d = dir.to_str().unwrap();
    let entry_size = onionpir::params_info(0).entry_size as usize;
    std::fs::write(dir.join("onion_packed_entries.bin"), vec![0u8; entry_size]).unwrap();
    std::fs::write(dir.join("onion_index.bin"), vec![1u8; 39 * 27]).unwrap();
    let stages = [
        (env!("CARGO_BIN_EXE_gen_2_onion"), "onion_chunk_cuckoo.bin"),
        (env!("CARGO_BIN_EXE_gen_3_onion"), "onion_index_bins.bin"),
    ];

    for (bin, output) in stages {
        refused(run(bin, &["--data-dir", d]), "no anchor", dir, &[output]);
    }
    std::fs::write(dir.join("chain_anchor.bin"), ANCHOR).unwrap();
    for (bin, output) in stages {
        refused(
            run(bin, &["--data-dir", d]),
            "not marked DB V3",
            dir,
            &[output],
        );
    }
}

/// `onion_index_meta.bin` under the DB V2 snapshot magic: the Merkle stage
/// leaves the bins alone.
#[test]
fn the_onion_merkle_stage_refuses_a_db_v2_header() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let entry_size = onionpir::params_info(0).entry_size as usize;
    let bins = vec![5u8; 2 * entry_size];
    std::fs::write(dir.join("onion_index_bins.bin"), &bins).unwrap();
    std::fs::write(dir.join("onion_packed_entries.bin"), &bins).unwrap();
    // K = 2, 2 cuckoo hashes, slots per bin, 1 bin per group, two seeds,
    // 15-byte slots, the anchor.
    let mut meta = 0xBA7C_0011_0000_0002u64.to_le_bytes().to_vec();
    for word in [2u32, 2, 512, 1] {
        meta.extend_from_slice(&word.to_le_bytes());
    }
    meta.extend_from_slice(&[0u8; 16]);
    meta.extend_from_slice(&15u32.to_le_bytes());
    meta.extend_from_slice(&ANCHOR);
    std::fs::write(dir.join("onion_index_meta.bin"), meta).unwrap();

    refused(
        run(
            env!("CARGO_BIN_EXE_gen_4_build_merkle_onion"),
            &["--data-dir", dir.to_str().unwrap()],
        ),
        "is not a DB V3 Onion INDEX header",
        dir,
        &["merkle_onion_tree_tops.bin", "merkle_onion_root.bin"],
    );
    assert_eq!(
        std::fs::read(dir.join("onion_index_bins.bin")).unwrap(),
        bins
    );
    assert_eq!(
        std::fs::read(dir.join("onion_packed_entries.bin")).unwrap(),
        bins
    );
}

/// The schema is not an option: a caller that passes the switch is told so
/// instead of having it read as a path or dropped.
#[test]
fn the_schema_switch_is_not_an_option() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let d = dir.to_str().unwrap();
    for (bin, args) in [
        (
            env!("CARGO_BIN_EXE_gen_0_extract_utxo_set"),
            &["utxo.dat", "--data-dir", d, "--schema-v3"][..],
        ),
        (
            env!("CARGO_BIN_EXE_gen_1_build_utxo_chunks"),
            &["--data-dir", d, "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_gen_1_onion"),
            &["--data-dir", d, "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_gen_2_onion"),
            &["--data-dir", d, "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_gen_3_onion"),
            &["--data-dir", d, "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_gen_4_build_merkle_onion"),
            &["--data-dir", d, "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_build_cuckoo_generic"),
            &["chunk", "chunks.bin", "index.bin", "out.bin", "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_delta_gen_0"),
            &["utxo.dat", d, "100", "200", "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_delta_gen_1"),
            &["100", "200", "--schema-v3"],
        ),
        (
            env!("CARGO_BIN_EXE_delta_gen_1_onion"),
            &["100", "200", "--data-dir", d, "--schema-v3"],
        ),
    ] {
        let output = run(bin, args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{bin}: {stderr}");
        assert!(stderr.contains("--schema-v3"), "{bin}: {stderr}");
        assert_eq!(
            std::fs::read_dir(dir).unwrap().count(),
            0,
            "{bin} wrote into the data dir"
        );
    }
}
