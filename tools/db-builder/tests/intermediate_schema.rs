//! The headerless intermediate artifacts carry no key width. A stage must
//! read only artifacts with the 32-byte script keys of DB V3.

use build::delta_grouped::parse_grouped_delta;
use build::schema_marker::{record, require, sidecar};
use pir_core::codec::write_varint;

/// A grouped delta with `key_len`-byte keys: per script, `spent` spent
/// outpoints and `new` new UTXOs.
fn grouped(key_len: usize, shape: &[(u64, u64)]) -> Vec<u8> {
    let mut out = (shape.len() as u32).to_le_bytes().to_vec();
    for (script, &(spent, new)) in shape.iter().enumerate() {
        out.extend((0..key_len).map(|i| (script * 31 + i * 7 + 1) as u8));
        write_varint(spent, &mut out);
        for item in 0..spent {
            out.extend([0xa0 | item as u8; 32]);
            write_varint(item * 300, &mut out);
        }
        write_varint(new, &mut out);
        for item in 0..new {
            out.extend([0xb0 | item as u8; 32]);
            write_varint(item, &mut out);
            write_varint(1_000_000 + item * 70_000, &mut out);
        }
    }
    out
}

const SHAPE: &[(u64, u64)] = &[(0, 1), (2, 0), (3, 4), (0, 0), (1, 1)];

#[test]
fn grouped_delta_splits_into_keys_and_bodies() {
    let key_len = 32;
    let data = grouped(key_len, SHAPE);
    let scripts = parse_grouped_delta(&data).unwrap();
    assert_eq!(scripts.len(), SHAPE.len());
    assert_eq!(scripts[0].key, 4..4 + key_len);
    assert_eq!(scripts.last().unwrap().delta.end, data.len());
    for (script, &(spent, new)) in scripts.iter().zip(SHAPE) {
        assert_eq!(script.key.len(), key_len);
        assert_eq!(script.delta.start, script.key.end);
        assert_eq!(data[script.delta.start] as u64, spent);
        assert!(script.delta.len() as u64 >= 2 + spent * 33 + new * 34);
    }
}

/// A grouped delta with 20-byte HASH160 keys, the DB V2 width.
#[test]
fn grouped_delta_of_another_key_width_is_refused() {
    assert!(parse_grouped_delta(&grouped(20, SHAPE))
        .unwrap_err()
        .contains("malformed"));
    assert!(parse_grouped_delta(&grouped(33, SHAPE)).is_err());
}

#[test]
fn grouped_delta_must_be_consumed_exactly() {
    let data = grouped(32, SHAPE);
    let mut trailing = data.clone();
    trailing.push(0);
    assert!(parse_grouped_delta(&trailing)
        .unwrap_err()
        .contains("1 bytes left"));
    for cut in [0, 3, 4, 30, data.len() - 1] {
        assert!(parse_grouped_delta(&data[..cut]).is_err(), "cut {cut}");
    }
    // A count that promises more scripts than the file holds.
    let mut overcount = data;
    overcount[0] += 1;
    assert!(parse_grouped_delta(&overcount).is_err());
}

#[test]
fn a_stage_needs_inputs_marked_db_v3() {
    let dir = tempfile::tempdir().unwrap();
    // 925 bytes is 37 records with 20-byte keys and 25 records with 32-byte
    // keys: the length cannot tell them apart.
    let index = dir.path().join("utxo_chunks_index_nodust.bin");
    std::fs::write(&index, [0u8; 925]).unwrap();

    // Unmarked: not a DB V3 artifact.
    assert!(require(&index).unwrap_err().contains("not marked DB V3"));

    record(&index).unwrap();
    assert_eq!(std::fs::read(sidecar(&index)).unwrap(), b"3\n");
    require(&index).unwrap();

    std::fs::write(sidecar(&index), b"2\n").unwrap();
    assert!(require(&index).unwrap_err().contains("is not `3`"));
    std::fs::remove_file(sidecar(&index)).unwrap();
    assert!(require(&index).is_err());
}

/// One stage end to end: `build_cuckoo_generic index` over tiny INDEX
/// records, unmarked and marked.
#[test]
fn the_index_cuckoo_stage_checks_the_marker_and_writes_its_schema() {
    use pir_core::cuckoo::{read_cuckoo_header_with_anchor, verify_anchor_seeds};
    use pir_core::params::INDEX_PARAMS;
    use pir_core::seeds::{domain, ChainAnchor};
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let anchor = dir.path().join("chain_anchor.bin");
    let chain_anchor = ChainAnchor {
        block_hash: [9; 32],
        block_height: 900_000,
    };
    std::fs::write(&anchor, chain_anchor.to_bytes()).unwrap();

    let table_path = dir.path().join("batch_pir_cuckoo.bin");
    let stage = |index: &std::path::Path, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_build_cuckoo_generic"))
            .arg("index")
            .arg(index)
            .arg(&table_path)
            .arg("--anchor")
            .arg(&anchor)
            .args(extra)
            .output()
            .unwrap()
    };
    let refused = |output: std::process::Output, why: &str| {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(why), "{stderr}");
        assert!(!table_path.exists(), "a refused stage wrote a table");
    };

    // 1024 INDEX records: [key][u32 start_chunk][u8 num_chunks], with
    // hash-like keys as real script hashes are.
    let records = |key_len: usize| -> Vec<u8> {
        (0..1024u32)
            .flat_map(|record| {
                let key = pir_core::merkle::sha256(&record.to_le_bytes());
                let mut bytes = key[..key_len].to_vec();
                bytes.extend_from_slice(&record.to_le_bytes());
                bytes.push(1);
                bytes
            })
            .collect()
    };

    // DB V2 records (20-byte keys) carry no marker: refused, whatever their
    // length divides by.
    let index_v2 = dir.path().join("index_v2.bin");
    std::fs::write(&index_v2, records(20)).unwrap();
    refused(stage(&index_v2, &[]), "not marked DB V3");

    let (key_len, params) = (32, INDEX_PARAMS);
    let index = dir.path().join("index_v3.bin");
    std::fs::write(&index, records(key_len)).unwrap();
    refused(stage(&index, &[]), "not marked DB V3");
    record(&index).unwrap();

    // The schema is not an option of the stage.
    refused(
        stage(&index, &["--schema-v3"]),
        "unknown option: --schema-v3",
    );
    // Nor is a build without the anchor the seeds come from.
    let no_anchor = Command::new(env!("CARGO_BIN_EXE_build_cuckoo_generic"))
        .arg("index")
        .arg(&index)
        .arg(&table_path)
        .output()
        .unwrap();
    refused(no_anchor, "--anchor is required");

    let built = stage(&index, &[]);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let table = std::fs::read(&table_path).unwrap();
    let header = read_cuckoo_header_with_anchor(&table, &INDEX_PARAMS).unwrap();
    // Byte 4 of the magic holds the marker: 3 for a DB V3 snapshot.
    assert_eq!(table[4], 3);
    verify_anchor_seeds(
        &header,
        domain::INDEX_CUCKOO_MASTER,
        Some(domain::INDEX_TAG_FINGERPRINT),
    )
    .unwrap();
    assert_eq!(
        table.len(),
        header.header_size + params.k * params.table_byte_size(header.bins_per_table)
    );
}
