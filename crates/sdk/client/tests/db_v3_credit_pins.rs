//! What a client of a DB V3 server reads from the published gas table and
//! how it classifies and pre-funds the frames it sends, as literals.

use pir_credit::gas::{MeteredOp, TableKind};
use pir_sdk_client::credit_frames::{classify_frame, expected_response_bytes};
use pir_sdk_client::credits::ServerGasCard;

/// The `"gas"` object of a server with a production-size DB V3 database
/// (db 0) and a Direct ORAM database (db 1).
const INFO_JSON: &str = r#"{"role":"primary","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"dpf_index_round":1406,"dpf_chunk_round":4633,"dpf_index_sibling_pass":[464,58,7],"dpf_chunk_sibling_pass":[930,116,15],"tree_tops":5,"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"harmony_pool_entry":132224,"harmony_index_sibling_set":[3843,480,60],"harmony_chunk_sibling_set":[7707,963,120],"harmony_query_index":8,"harmony_query_chunk":12},"1":{"dpf_index_sibling_pass":[],"dpf_chunk_sibling_pass":[],"harmony_index_sibling_set":[],"harmony_chunk_sibling_set":[],"oram_lookup":512}}}}"#;

fn ops() -> Vec<MeteredOp> {
    vec![
        MeteredOp::DpfIndexRound,
        MeteredOp::DpfChunkRound,
        MeteredOp::DpfSiblingPass {
            table: TableKind::Index,
            level: 0,
        },
        MeteredOp::DpfSiblingPass {
            table: TableKind::Chunk,
            level: 2,
        },
        MeteredOp::TreeTops,
        MeteredOp::OnionRegisterKeys,
        MeteredOp::OnionIndexQuery,
        MeteredOp::OnionChunkQuery,
        MeteredOp::OnionTreeTops,
        MeteredOp::HarmonyPoolEntry,
        MeteredOp::HarmonyContinuation,
        MeteredOp::HarmonyHintSet { level: 0 },
        MeteredOp::HarmonyHintSet { level: 1 },
        MeteredOp::HarmonyHintSet { level: 11 },
        MeteredOp::HarmonyHintSet { level: 20 },
        MeteredOp::HarmonyQuery {
            level: 0,
            sub_queries: 1,
        },
        MeteredOp::HarmonyQuery {
            level: 21,
            sub_queries: 3,
        },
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

const GAS_DB0: [Option<u64>; 18] = [
    Some(1426),
    Some(4653),
    Some(484),
    Some(35),
    Some(25),
    Some(220),
    Some(84070),
    Some(214794),
    Some(25),
    Some(132244),
    Some(66132),
    Some(44094),
    Some(88170),
    Some(500),
    Some(7727),
    Some(28),
    Some(56),
    None,
];
/// `OnionTreeTops` (index 8) is priced at the built-in 5 when a database
/// lists no `tree_tops`.
const GAS_DB1: [Option<u64>; 18] = {
    let mut gas = [None; 18];
    gas[8] = Some(25);
    gas[17] = Some(532);
    gas
};

#[test]
fn response_bytes_a_client_pre_funds() {
    let bytes: Vec<u64> = ops().into_iter().map(expected_response_bytes).collect();
    assert_eq!(bytes, RESPONSE_BYTES);
}

const RESPONSE_BYTES: [u64; 18] = [
    16384, 32768, 32768, 32768, 12582912, 1024, 4194304, 2097152, 2097152, 20971520, 16777216,
    5242880, 16777216, 3145728, 12582912, 5242880, 4194304, 65536,
];

fn frame(variant: u8, body: &[u8]) -> Vec<u8> {
    let mut out = ((1 + body.len()) as u32).to_le_bytes().to_vec();
    out.push(variant);
    out.extend_from_slice(body);
    out
}

/// `[round_id][groups][keys per group]`, `[len u16][key]` per key, then
/// the database id when it is not 0.
fn dpf_batch(round_id: u16, groups: u8, keys: u8, db_id: u8) -> Vec<u8> {
    let mut body = round_id.to_le_bytes().to_vec();
    body.extend([groups, keys]);
    for _ in 0..usize::from(groups) * usize::from(keys) {
        body.extend(3u16.to_le_bytes());
        body.extend([9, 9, 9]);
    }
    if db_id != 0 {
        body.push(db_id);
    }
    body
}

/// `[round_id][queries]`, `[len u32][query]` per query, then the database
/// id when it is not 0.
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

/// The metered request kind and database of a frame.
type Classified = Option<(MeteredOp, u8)>;

#[test]
fn frames_a_db_v3_client_sends_are_classified() {
    let index = MeteredOp::DpfSiblingPass {
        table: TableKind::Index,
        level: 1,
    };
    let chunk = MeteredOp::DpfSiblingPass {
        table: TableKind::Chunk,
        level: 0,
    };
    let mut register = 3u32.to_le_bytes().to_vec();
    register.extend([1, 1, 1]);
    register.extend(2u32.to_le_bytes());
    register.extend([2, 2]);
    let mut harmony_query = vec![1u8, 0, 0, 1, 0, 2, 4];
    for _ in 0..2 {
        harmony_query.extend(1u32.to_le_bytes());
        harmony_query.extend(9u32.to_le_bytes());
    }
    let mut oram = vec![1u8, 1, 0];
    oram.extend([7u8; 32]);
    let cases: Vec<(Vec<u8>, Classified)> = vec![
        (
            frame(0x11, &dpf_batch(0, 2, 2, 0)),
            Some((MeteredOp::DpfIndexRound, 0)),
        ),
        (
            frame(0x21, &dpf_batch(3, 2, 2, 1)),
            Some((MeteredOp::DpfChunkRound, 1)),
        ),
        (frame(0x33, &dpf_batch(1, 2, 1, 0)), Some((index, 0))),
        (frame(0x33, &dpf_batch(100, 2, 1, 1)), Some((chunk, 1))),
        (frame(0x34, &[]), Some((MeteredOp::TreeTops, 0))),
        (frame(0x34, &[1]), Some((MeteredOp::TreeTops, 1))),
        (
            frame(0x44, &[0xff, 0]),
            Some((MeteredOp::HarmonyPoolEntry, 0)),
        ),
        (
            frame(0x47, &[0xff, 0, 1]),
            Some((MeteredOp::HarmonyPoolEntry, 1)),
        ),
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
        (
            frame(0x43, &harmony_query),
            Some((
                MeteredOp::HarmonyQuery {
                    level: 1,
                    sub_queries: 2,
                },
                0,
            )),
        ),
        (frame(0x61, &oram), Some((MeteredOp::OramLookup, 1))),
        // Unmetered: ping, info, catalog, proof, attest, handshake.
        (frame(0x00, &[]), None),
        (frame(0x03, &[]), None),
        (frame(0x16, &[]), None),
        (frame(0x0c, &[0]), None),
        (frame(0x15, &[0; 32]), None),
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
