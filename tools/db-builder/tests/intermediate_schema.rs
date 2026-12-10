//! The headerless intermediate artifacts differ between DB schemas only in
//! key width. A stage must not read one with the other schema's width.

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
    for key_len in [20, 32] {
        let data = grouped(key_len, SHAPE);
        let scripts = parse_grouped_delta(&data, key_len).unwrap();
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
}

#[test]
fn grouped_delta_of_the_other_key_width_is_refused() {
    assert!(parse_grouped_delta(&grouped(32, SHAPE), 20).is_err());
    assert!(parse_grouped_delta(&grouped(20, SHAPE), 32).is_err());
}

#[test]
fn grouped_delta_must_be_consumed_exactly() {
    let data = grouped(20, SHAPE);
    let mut trailing = data.clone();
    trailing.push(0);
    assert!(parse_grouped_delta(&trailing, 20)
        .unwrap_err()
        .contains("1 bytes left"));
    for cut in [0, 3, 4, 30, data.len() - 1] {
        assert!(parse_grouped_delta(&data[..cut], 20).is_err(), "cut {cut}");
    }
    // A count that promises more scripts than the file holds.
    let mut overcount = data;
    overcount[0] += 1;
    assert!(parse_grouped_delta(&overcount, 20).is_err());
}

#[test]
fn a_stage_needs_inputs_of_its_own_schema() {
    let dir = tempfile::tempdir().unwrap();
    // 925 bytes is 37 DB V2 records and 25 DB V3 records.
    let index = dir.path().join("utxo_chunks_index_nodust.bin");
    std::fs::write(&index, [0u8; 925]).unwrap();

    // Unmarked: a DB V2 artifact, as every artifact built before DB V3.
    require(&index, false).unwrap();
    assert!(require(&index, true)
        .unwrap_err()
        .contains("not marked DB V3"));

    record(&index, true).unwrap();
    assert_eq!(std::fs::read(sidecar(&index)).unwrap(), b"3\n");
    require(&index, true).unwrap();
    assert!(require(&index, false)
        .unwrap_err()
        .contains("is a DB V3 artifact"));

    // Rebuilding the same path for DB V2 leaves no marker behind.
    record(&index, false).unwrap();
    assert!(!sidecar(&index).exists());
    require(&index, false).unwrap();
    record(&index, false).unwrap();

    std::fs::write(sidecar(&index), b"2\n").unwrap();
    assert!(require(&index, false).is_err());
    assert!(require(&index, true).is_err());
}

/// One stage end to end: `build_cuckoo_generic index` over tiny INDEX
/// records of each schema, with and without the matching flag.
#[test]
fn the_index_cuckoo_stage_checks_the_marker_and_writes_its_schema() {
    use pir_core::cuckoo::{read_cuckoo_header_with_anchor, verify_anchor_seeds};
    use pir_core::params::{INDEX_PARAMS, INDEX_PARAMS_V3};
    use pir_core::seeds::{domain, ChainAnchor};
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let anchor = dir.path().join("chain_anchor.bin");
    let chain_anchor = ChainAnchor {
        block_hash: [9; 32],
        block_height: 900_000,
    };
    std::fs::write(&anchor, chain_anchor.to_bytes()).unwrap();

    let stage = |index: &std::path::Path, schema_v3: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_build_cuckoo_generic"));
        command
            .arg("index")
            .arg(index)
            .arg(dir.path().join("batch_pir_cuckoo.bin"))
            .arg("--anchor")
            .arg(&anchor);
        if schema_v3 {
            command.arg("--schema-v3");
        }
        command.output().unwrap()
    };

    for (schema_v3, key_len, params) in [(false, 20, INDEX_PARAMS), (true, 32, INDEX_PARAMS_V3)] {
        // 1024 INDEX records: [key][u32 start_chunk][u8 num_chunks], with
        // hash-like keys as real script hashes are.
        let index = dir
            .path()
            .join(format!("index_v{}.bin", 2 + schema_v3 as u8));
        let records: Vec<u8> = (0..1024u32)
            .flat_map(|record| {
                let key = pir_core::merkle::sha256(&record.to_le_bytes());
                let mut bytes = key[..key_len].to_vec();
                bytes.extend_from_slice(&record.to_le_bytes());
                bytes.push(1);
                bytes
            })
            .collect();
        std::fs::write(&index, records).unwrap();
        record(&index, schema_v3).unwrap();

        let wrong = stage(&index, !schema_v3);
        assert!(!wrong.status.success());
        let stderr = String::from_utf8_lossy(&wrong.stderr);
        assert!(stderr.contains("DB V3"), "{stderr}");

        let built = stage(&index, schema_v3);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let table = std::fs::read(dir.path().join("batch_pir_cuckoo.bin")).unwrap();
        let header = read_cuckoo_header_with_anchor(&table, &INDEX_PARAMS).unwrap();
        assert_eq!(header.schema_version, if schema_v3 { 3 } else { 2 });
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
}
