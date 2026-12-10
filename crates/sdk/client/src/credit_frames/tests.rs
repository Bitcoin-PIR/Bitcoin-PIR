use super::*;

fn frame(variant: u8, body: &[u8]) -> Vec<u8> {
    crate::protocol::encode_request(variant, body)
}

fn batch_body(round_id: u16, groups: u8, keys_per_group: u8, db_id: u8) -> Vec<u8> {
    let mut body = round_id.to_le_bytes().to_vec();
    body.push(groups);
    body.push(keys_per_group);
    for _ in 0..u16::from(groups) * u16::from(keys_per_group) {
        body.extend_from_slice(&3u16.to_le_bytes());
        body.extend_from_slice(&[7, 8, 9]);
    }
    if db_id != 0 {
        body.push(db_id);
    }
    body
}

#[test]
fn dpf_frames() {
    assert_eq!(
        classify_frame(&frame(REQ_INDEX_BATCH, &batch_body(0, 75, 2, 0))),
        Some((MeteredOp::DpfIndexRound, 0))
    );
    assert_eq!(
        classify_frame(&frame(REQ_CHUNK_BATCH, &batch_body(4, 80, 3, 1))),
        Some((MeteredOp::DpfChunkRound, 1))
    );
    assert_eq!(
        classify_frame(&frame(
            REQ_BUCKET_MERKLE_SIB_BATCH,
            &batch_body(102, 25, 1, 0)
        )),
        Some((
            MeteredOp::DpfSiblingPass {
                table: TableKind::Chunk,
                level: 2
            },
            0
        ))
    );
    // An unknown sibling table code is not priced.
    assert_eq!(
        classify_frame(&frame(
            REQ_BUCKET_MERKLE_SIB_BATCH,
            &batch_body(200, 25, 1, 0)
        )),
        None
    );
    assert_eq!(
        classify_frame(&frame(REQ_BUCKET_MERKLE_TREE_TOPS, &[])),
        Some((MeteredOp::TreeTops, 0))
    );
    assert_eq!(
        classify_frame(&frame(REQ_BUCKET_MERKLE_TREE_TOPS, &[2])),
        Some((MeteredOp::TreeTops, 2))
    );
    // Truncated keys or two trailing bytes: not a frame the server takes.
    let mut short = batch_body(0, 2, 2, 0);
    short.truncate(short.len() - 2);
    assert_eq!(classify_frame(&frame(REQ_INDEX_BATCH, &short)), None);
    let mut long = batch_body(0, 2, 2, 0);
    long.extend_from_slice(&[1, 1]);
    assert_eq!(classify_frame(&frame(REQ_INDEX_BATCH, &long)), None);
}

#[test]
fn harmony_and_oram_frames() {
    let mut hints = vec![0xaa; 16];
    hints.push(1);
    hints.push(21);
    hints.push(2);
    hints.extend_from_slice(&[0, 1]);
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_HINTS, &hints)),
        Some((MeteredOp::HarmonyHintSet { level: 21 }, 0))
    );
    hints[17] = 7; // a level that is not a table
    assert_eq!(classify_frame(&frame(REQ_HARMONY_HINTS, &hints)), None);
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_HINTS_V2, &[0xff, 0x00, 3])),
        Some((MeteredOp::HarmonyPoolEntry, 3))
    );
    let mut half = vec![0x11; 16];
    half.push(1);
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_HINTS_V2_HALF, &half)),
        Some((MeteredOp::HarmonyContinuation, 0))
    );
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_HINTS_V3, &[0xff, 0x00, 2])),
        Some((MeteredOp::HarmonyPoolEntry, 2))
    );
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_HINTS_V3, &[0xff, 0x00, 0x00])),
        None
    );
    let mut half_v3 = vec![0x22; 16];
    half_v3.push(1);
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_HINTS_V3_HALF, &half_v3)),
        Some((MeteredOp::HarmonyContinuation, 0))
    );
    let mut hints_256 = vec![0xbb; 32];
    hints_256.push(3);
    hints_256.push(10);
    hints_256.push(2);
    hints_256.extend_from_slice(&[0, 1]);
    hints_256.push(1);
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_HINTS_256, &hints_256)),
        Some((MeteredOp::HarmonyHintSet { level: 10 }, 1))
    );
    let mut batch = vec![10u8];
    batch.extend_from_slice(&3u16.to_le_bytes());
    batch.extend_from_slice(&2u16.to_le_bytes());
    batch.push(2);
    for group in [0u8, 1] {
        batch.push(group);
        for _ in 0..2 {
            batch.extend_from_slice(&1u32.to_le_bytes());
            batch.extend_from_slice(&9u32.to_le_bytes());
        }
    }
    batch.push(1);
    assert_eq!(
        classify_frame(&frame(REQ_HARMONY_BATCH_QUERY, &batch)),
        Some((
            MeteredOp::HarmonyQuery {
                level: 10,
                sub_queries: 2
            },
            1
        ))
    );
    let mut oram = vec![1u8];
    oram.extend_from_slice(&1u16.to_le_bytes());
    oram.extend_from_slice(&[0u8; 20]);
    assert_eq!(
        classify_frame(&frame(REQ_ORAM_LOOKUP, &oram)),
        Some((MeteredOp::OramLookup, 1))
    );
    let mut oram_v3 = vec![2u8];
    oram_v3.extend_from_slice(&2u16.to_le_bytes());
    oram_v3.extend_from_slice(&[0u8; 64]);
    assert_eq!(
        classify_frame(&frame(REQ_ORAM_LOOKUP_V2, &oram_v3)),
        Some((MeteredOp::OramLookup, 2))
    );
}

#[test]
fn onion_frames_and_unmetered_variants() {
    let mut keys = 2u32.to_le_bytes().to_vec();
    keys.extend_from_slice(&[1, 2]);
    keys.extend_from_slice(&1u32.to_le_bytes());
    keys.push(3);
    keys.push(1);
    assert_eq!(
        classify_frame(&frame(REQ_REGISTER_KEYS, &keys)),
        Some((MeteredOp::OnionRegisterKeys, 1))
    );
    let mut query = 0u16.to_le_bytes().to_vec();
    query.push(2);
    for _ in 0..2 {
        query.extend_from_slice(&4u32.to_le_bytes());
        query.extend_from_slice(&[0; 4]);
    }
    assert_eq!(
        classify_frame(&frame(REQ_ONIONPIR_CHUNK_QUERY, &query)),
        Some((MeteredOp::OnionChunkQuery, 0))
    );
    assert_eq!(
        classify_frame(&frame(REQ_ONIONPIR_MERKLE_DATA_SIBLING, &query)),
        Some((
            MeteredOp::OnionSiblingQuery {
                table: TableKind::Chunk
            },
            0
        ))
    );
    assert_eq!(
        classify_frame(&frame(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, &[])),
        Some((MeteredOp::OnionTreeTops, 0))
    );
    for unmetered in [
        0x00u8, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x0c, 0x12, 0x16, 0x40, 0x70, 0x80,
    ] {
        assert_eq!(
            classify_frame(&frame(unmetered, &[1, 2, 3])),
            None,
            "0x{unmetered:02x}"
        );
    }
    // A frame whose length prefix disagrees with its length is not classified.
    let mut bad = frame(REQ_BUCKET_MERKLE_TREE_TOPS, &[]);
    bad.push(0);
    assert_eq!(classify_frame(&bad), None);
    assert_eq!(classify_frame(&[]), None);
}

#[test]
fn response_estimates_cover_the_corpora() {
    assert!(expected_response_bytes(MeteredOp::TreeTops) > 9_155_389);
    assert!(expected_response_bytes(MeteredOp::HarmonyPoolEntry) > 15_440_184 + 4_149_986);
    assert!(
        expected_response_bytes(MeteredOp::HarmonyQuery {
            level: 1,
            sub_queries: 1
        }) > 15_418_011
    );
    assert!(
        expected_response_bytes(MeteredOp::HarmonyQuery {
            level: 20,
            sub_queries: 1
        }) > 10_547_611
    );
    assert!(expected_response_bytes(MeteredOp::HarmonyHintSet { level: 10 }) > 7_219_586);
    // 24,576-byte answers with 4 bytes of framing each, 8 for the frame.
    assert!(expected_response_bytes(MeteredOp::OnionIndexQuery) > 150 * 24_580 + 8);
    assert!(expected_response_bytes(MeteredOp::OnionChunkQuery) > 80 * 24_580 + 8);
    for table in [TableKind::Index, TableKind::Chunk] {
        assert!(expected_response_bytes(MeteredOp::OnionSiblingQuery { table }) > 80 * 24_580 + 8);
    }
    assert!(
        expected_response_bytes(MeteredOp::DpfSiblingPass {
            table: TableKind::Chunk,
            level: 0
        }) > 20_649
    );
    assert_ne!(
        op_family(MeteredOp::HarmonyHintSet { level: 10 }),
        op_family(MeteredOp::HarmonyQuery {
            level: 10,
            sub_queries: 1
        })
    );
}

/// The OnionPIR estimates cover full frames of the linked parameter set:
/// 150 answers per INDEX frame, 80 per CHUNK frame, at most 80 per sibling
/// frame, each with 4 bytes of framing.
#[cfg(feature = "onion")]
#[test]
fn onion_response_estimates_cover_the_linked_parameter_set() {
    let answer = onionpir::wire_sizes().response_bytes + 4;
    assert!(expected_response_bytes(MeteredOp::OnionIndexQuery) >= 150 * answer + 8);
    assert!(expected_response_bytes(MeteredOp::OnionChunkQuery) >= 80 * answer + 8);
    for table in [TableKind::Index, TableKind::Chunk] {
        assert!(expected_response_bytes(MeteredOp::OnionSiblingQuery { table }) >= 80 * answer + 8);
    }
}
