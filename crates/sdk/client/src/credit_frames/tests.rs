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
fn oram_frames() {
    // A lookup of one 20-byte key under 0x60 is not a request.
    let mut oram = vec![1u8];
    oram.extend_from_slice(&1u16.to_le_bytes());
    oram.extend_from_slice(&[0u8; 20]);
    assert_eq!(classify_frame(&frame(0x60, &oram)), None);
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
    // 0x53 and 0x55 with the body of an OnionPIR query are not requests.
    for removed in [0x53u8, 0x55] {
        assert_eq!(classify_frame(&frame(removed, &query)), None);
    }
    assert_eq!(
        classify_frame(&frame(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, &[])),
        Some((MeteredOp::OnionTreeTops, 0))
    );
    for unmetered in [
        0x00u8, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x0c, 0x12, 0x16, 0x40, 0x41, 0x42,
        0x43, 0x44, 0x46, 0x47, 0x48, 0x49, 0x53, 0x55, 0x60, 0x70, 0x80,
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
    // 24,576-byte answers with 4 bytes of framing each, 8 for the frame.
    assert!(expected_response_bytes(MeteredOp::OnionIndexQuery) > 150 * 24_580 + 8);
    assert!(expected_response_bytes(MeteredOp::OnionChunkQuery) > 80 * 24_580 + 8);
    assert!(
        expected_response_bytes(MeteredOp::DpfSiblingPass {
            table: TableKind::Chunk,
            level: 0
        }) > 20_649
    );
}

/// The OnionPIR estimates cover full frames of the linked parameter set:
/// 150 answers per INDEX frame and 80 per CHUNK frame, each with 4 bytes
/// of framing.
#[cfg(feature = "onion")]
#[test]
fn onion_response_estimates_cover_the_linked_parameter_set() {
    let answer = onionpir::wire_sizes().response_bytes + 4;
    assert!(expected_response_bytes(MeteredOp::OnionIndexQuery) >= 150 * answer + 8);
    assert!(expected_response_bytes(MeteredOp::OnionChunkQuery) >= 80 * answer + 8);
}
