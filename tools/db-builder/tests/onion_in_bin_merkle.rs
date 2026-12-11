//! A DB V3 OnionPIR build, stage by stage, on a small UTXO set: every INDEX
//! bin and every packed entry must carry a Merkle path that leads from its
//! payload to the published tree-top, and the tree-tops to the super-root
//! (docs/DB_V3_DESIGN.md §3).

use pir_core::merkle::Hash256;
use pir_core::onion_merkle_v3::{
    entry_leaf_hash, index_leaf_hash, payload_bytes, root_of_top, super_root, verify_path,
    IN_BIN_LEVELS, PATH_BYTES,
};
use std::path::Path;
use std::process::Command;

const SLOT: usize = 15;

/// One 80-byte DB V3 UTXO record.
fn utxo(out: &mut Vec<u8>, script: u32, n: u32, amount: u64) {
    let mut key = [0u8; 32];
    // The first byte selects gen_1_onion's partition; spread it.
    key[0] = (script % 251) as u8;
    key[1..5].copy_from_slice(&script.to_le_bytes());
    key[5..9].copy_from_slice(&script.wrapping_mul(0x9e37_79b9).to_le_bytes());
    out.extend_from_slice(&key);
    let mut txid = [0u8; 32];
    txid[..4].copy_from_slice(&script.to_le_bytes());
    txid[4..8].copy_from_slice(&n.to_le_bytes());
    txid[8] = 0xa7;
    out.extend_from_slice(&txid);
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(&(800_000 + n).to_le_bytes());
}

fn run(bin: &str, args: &[&str]) {
    let output = Command::new(bin).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{bin} {args:?} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The level-8 nodes of each tree in `merkle_onion_tree_tops.bin`.
fn read_tree_tops(blob: &[u8]) -> Vec<Vec<Hash256>> {
    let trees = u32::from_le_bytes(blob[0..4].try_into().unwrap()) as usize;
    let mut at = 4;
    let mut tops = Vec::with_capacity(trees);
    for _ in 0..trees {
        assert_eq!(blob[at] as usize, IN_BIN_LEVELS, "cache_from_level");
        let total = u32::from_le_bytes(blob[at + 1..at + 5].try_into().unwrap()) as usize;
        assert_eq!(
            u16::from_le_bytes(blob[at + 5..at + 7].try_into().unwrap()),
            2
        );
        assert_eq!(blob[at + 7], 1, "one cached level");
        let nodes = u32::from_le_bytes(blob[at + 8..at + 12].try_into().unwrap()) as usize;
        assert_eq!(nodes, total);
        at += 12;
        tops.push(
            blob[at..at + nodes * 32]
                .chunks_exact(32)
                .map(|h| h.try_into().unwrap())
                .collect(),
        );
        at += nodes * 32;
    }
    assert_eq!(at, blob.len(), "trailing bytes in the tree-top blob");
    tops
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

#[test]
fn db_v3_bins_carry_paths_to_the_published_tree_tops() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("server-db");
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();

    // 14,000 scripts with one UTXO (two INDEX bins per group), 600 with 90
    // (more than 256 packed entries, so the CHUNK tree-top has several
    // nodes), a whale, and dust.
    let mut utxos = Vec::new();
    for script in 0..14_000u32 {
        utxo(&mut utxos, script, 0, 10_000 + script as u64);
    }
    for script in 14_000..14_600u32 {
        for n in 0..90 {
            utxo(&mut utxos, script, n, 1_000_000 + n as u64 * 977);
        }
    }
    for n in 0..101 {
        utxo(&mut utxos, 14_600, n, 5_000);
    }
    utxo(&mut utxos, 14_601, 0, 500);
    std::fs::write(dir.join("utxo_set.bin"), &utxos).unwrap();
    std::fs::write(dir.join("utxo_set.bin.schema"), b"3\n").unwrap();
    let anchor = pir_core::seeds::ChainAnchor {
        block_hash: [0x3c; 32],
        block_height: 976_083,
    };
    std::fs::write(dir.join("chain_anchor.bin"), anchor.to_bytes()).unwrap();

    run(
        env!("CARGO_BIN_EXE_gen_1_onion"),
        &["--data-dir", d, "--schema-v3", "--partitions", "3"],
    );
    run(
        env!("CARGO_BIN_EXE_gen_2_onion"),
        &["--data-dir", d, "--schema-v3"],
    );
    run(
        env!("CARGO_BIN_EXE_gen_3_onion"),
        &["--data-dir", d, "--schema-v3"],
    );
    // Before the Merkle stage the path bytes of every bin are zero.
    let entry_size = onionpir::params_info(0).entry_size as usize;
    let payload = payload_bytes(entry_size).unwrap();
    for name in ["onion_index_bins.bin", "onion_packed_entries.bin"] {
        assert!(read(&dir, name)
            .chunks_exact(entry_size)
            .all(|bin| bin[payload..].iter().all(|&b| b == 0)));
    }
    let packed_before = read(&dir, "onion_packed_entries.bin");
    run(
        env!("CARGO_BIN_EXE_gen_4_build_merkle_onion"),
        &["--data-dir", d, "--schema-v3"],
    );

    // No DB V2 Merkle artifacts.
    for name in [
        "onion_index_bin_hashes.bin",
        "onion_data_bin_hashes.bin",
        "merkle_onion_sib_rows_index.bin",
        "merkle_onion_sib_rows_data.bin",
    ] {
        assert!(!dir.join(name).exists(), "{name} is a DB V2 artifact");
    }

    let meta = read(&dir, "onion_index_meta.bin");
    let word = |at: usize| u32::from_le_bytes(meta[at..at + 4].try_into().unwrap()) as usize;
    let (k, slots, bins, slot_size) = (word(8), word(16), word(20), word(40));
    assert_eq!((k, slot_size), (75, SLOT));
    assert_eq!(slots, payload / SLOT);
    assert!(
        bins >= 2,
        "the fixture is meant to give several bins per group"
    );

    let tops = read_tree_tops(&read(&dir, "merkle_onion_tree_tops.bin"));
    assert_eq!(tops.len(), k + 1);
    let roots: Vec<Hash256> = tops.iter().map(|top| root_of_top(top).unwrap()).collect();
    assert_eq!(read(&dir, "merkle_onion_roots.bin"), roots.concat());
    assert_eq!(
        read(&dir, "merkle_onion_root.bin"),
        super_root(&roots[..k], &roots[k])
    );

    // INDEX: every bin of every group, and only at its own position.
    let index_bins = read(&dir, "onion_index_bins.bin");
    assert_eq!(index_bins.len(), k * bins * entry_size);
    for (i, bin) in index_bins.chunks_exact(entry_size).enumerate() {
        let (group, b) = (i / bins, (i % bins) as u32);
        assert!(
            bin[slots * SLOT..payload].iter().all(|&x| x == 0),
            "padding"
        );
        let leaf = index_leaf_hash(group as u16, b, &bin[..payload]);
        assert!(verify_path(leaf, b, &bin[payload..], &tops[group]));
        assert!(!verify_path(leaf, b ^ 1, &bin[payload..], &tops[group]));
        assert!(!verify_path(
            leaf,
            b,
            &bin[payload..],
            &tops[(group + 1) % k]
        ));
    }

    // CHUNK: every packed entry under its entry_id; the payloads are the
    // bytes gen_1_onion packed.
    let packed = read(&dir, "onion_packed_entries.bin");
    let entries = packed.len() / entry_size;
    assert!(entries > 1 << IN_BIN_LEVELS, "{entries} entries");
    assert_eq!(tops[k].len(), entries.div_ceil(1 << IN_BIN_LEVELS));
    for (e, (entry, before)) in packed
        .chunks_exact(entry_size)
        .zip(packed_before.chunks_exact(entry_size))
        .enumerate()
    {
        assert_eq!(entry[..payload], before[..payload]);
        let leaf = entry_leaf_hash(e as u32, &entry[..payload]);
        assert!(verify_path(leaf, e as u32, &entry[payload..], &tops[k]));
        assert_ne!(entry[payload..], [0u8; PATH_BYTES]);
        // Another entry's payload under this path, or this entry elsewhere.
        let other = (e + 1) % entries;
        let swapped = entry_leaf_hash(e as u32, &packed[other * entry_size..][..payload]);
        assert!(!verify_path(swapped, e as u32, &entry[payload..], &tops[k]));
        assert!(!verify_path(
            leaf,
            other as u32,
            &entry[payload..],
            &tops[k]
        ));
    }

    // The stage is a function of the payloads: a second run changes nothing.
    run(
        env!("CARGO_BIN_EXE_gen_4_build_merkle_onion"),
        &["--data-dir", d, "--schema-v3"],
    );
    assert_eq!(read(&dir, "onion_packed_entries.bin"), packed);
    assert_eq!(read(&dir, "onion_index_bins.bin"), index_bins);

    // The serving host derives two tables and no sibling tables, and its
    // sample queries decrypt to the raw bins, paths included.
    let derived = root.path().join("server-db.onion-derived");
    run(
        env!("CARGO_BIN_EXE_onion_prepare"),
        &[d, derived.to_str().unwrap()],
    );
    let sidecar = std::fs::read_to_string(derived.join("DERIVED.toml")).unwrap();
    assert!(!sidecar.contains("merkle_onion_sib"), "{sidecar}");
    assert!(derived.join("onion_shared_ntt.bin").exists());
    assert!(derived.join("onion_index_all.bin").exists());
    assert!(!derived.join("merkle_onion_sib_index.bin").exists());
}
