//! What a client of a DB V4 server reads from the published gas table and
//! how it classifies and pre-funds the frames it sends, as literals.

use pir_credit::gas::MeteredOp;
use pir_sdk_client::credit_frames::{classify_frame, expected_response_bytes};
use pir_sdk_client::credits::ServerGasCard;

const INFO_JSON: &str = r#"{"role":"primary","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"onion_tree_tops":5},"1":{"oram_lookup":512}}}}"#;

fn ops() -> Vec<MeteredOp> {
    vec![
        MeteredOp::OnionRegisterKeys,
        MeteredOp::OnionIndexQuery,
        MeteredOp::OnionChunkQuery,
        MeteredOp::OnionTreeTops,
        MeteredOp::OramLookup,
    ]
}

#[test]
fn frame_gas_from_the_published_table() {
    let card = ServerGasCard::from_info_json(INFO_JSON).unwrap().unwrap();
    let gas = |db_id: u8| -> Vec<Option<u64>> {
        ops()
            .into_iter()
            .map(|op| card.frame_gas(db_id, op))
            .collect()
    };
    assert_eq!(gas(0), GAS_DB0);
    assert_eq!(gas(1), GAS_DB1);
    assert!(card.database(2).is_none());
}

const GAS_DB0: [Option<u64>; 5] = [Some(220), Some(84070), Some(214794), Some(25), None];
const GAS_DB1: [Option<u64>; 5] = [None, None, None, Some(25), Some(532)];

#[test]
fn response_bytes_a_client_pre_funds() {
    let bytes: Vec<u64> = ops().into_iter().map(expected_response_bytes).collect();
    assert_eq!(bytes, RESPONSE_BYTES);
}

const RESPONSE_BYTES: [u64; 5] = [1024, 4194304, 2097152, 2097152, 65536];

fn frame(variant: u8, body: &[u8]) -> Vec<u8> {
    let mut out = ((1 + body.len()) as u32).to_le_bytes().to_vec();
    out.push(variant);
    out.extend_from_slice(body);
    out
}

fn onion_batch(queries: u8, db_id: u8) -> Vec<u8> {
    let mut body = 7u16.to_le_bytes().to_vec();
    body.push(queries);
    for _ in 0..queries {
        body.extend(2u32.to_le_bytes());
        body.extend([5, 5]);
    }
    if db_id != 0 {
        body.push(db_id);
    }
    body
}

type Classified = Option<(MeteredOp, u8)>;

#[test]
fn frames_a_db_v4_client_sends_are_classified() {
    let mut register = 3u32.to_le_bytes().to_vec();
    register.extend([1, 1, 1]);
    register.extend(2u32.to_le_bytes());
    register.extend([2, 2]);
    let mut oram = vec![1u8, 1, 0];
    oram.extend([7u8; 32]);
    let cases: Vec<(Vec<u8>, Classified)> = vec![
        (
            frame(0x50, &register),
            Some((MeteredOp::OnionRegisterKeys, 0)),
        ),
        (
            frame(0x51, &onion_batch(2, 0)),
            Some((MeteredOp::OnionIndexQuery, 0)),
        ),
        (
            frame(0x52, &onion_batch(1, 1)),
            Some((MeteredOp::OnionChunkQuery, 1)),
        ),
        (frame(0x54, &[]), Some((MeteredOp::OnionTreeTops, 0))),
        (frame(0x56, &[1]), Some((MeteredOp::OnionTreeTops, 1))),
        (frame(0x61, &oram), Some((MeteredOp::OramLookup, 1))),
        // Unmetered: ping, info, catalog, proof, attest, retired DPF & Harmony opcodes.
        (frame(0x00, &[]), None),
        (frame(0x03, &[]), None),
        (frame(0x11, &[]), None),
        (frame(0x16, &[]), None),
        (frame(0x0c, &[0]), None),
        (frame(0x15, &[0; 32]), None),
        (frame(0x21, &[]), None),
        (frame(0x33, &[]), None),
        (frame(0x34, &[]), None),
        (frame(0x43, &[]), None),
        (frame(0x44, &[0xff, 0]), None),
        (frame(0x47, &[0xff, 0, 1]), None),
    ];
    for (bytes, expected) in cases {
        assert_eq!(
            classify_frame(&bytes),
            expected,
            "variant 0x{:02x}",
            bytes[4]
        );
    }
}
