use super::*;

fn frame(variant: u8, body: &[u8]) -> Vec<u8> {
    crate::protocol::encode_request(variant, body)
}

#[test]
fn oram_frames() {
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
    for removed in [0x53u8, 0x55] {
        assert_eq!(classify_frame(&frame(removed, &query)), None);
    }
    assert_eq!(
        classify_frame(&frame(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, &[])),
        Some((MeteredOp::OnionTreeTops, 0))
    );
    for unmetered in [
        0x00u8, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x0c, 0x11, 0x12, 0x16, 0x21, 0x33,
        0x34, 0x40, 0x41, 0x42, 0x43, 0x44, 0x46, 0x47, 0x48, 0x49, 0x53, 0x55, 0x60, 0x70, 0x80,
    ] {
        assert_eq!(
            classify_frame(&frame(unmetered, &[1, 2, 3])),
            None,
            "0x{unmetered:02x}"
        );
    }
    let mut bad = frame(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, &[]);
    bad.push(0);
    assert_eq!(classify_frame(&bad), None);
    assert_eq!(classify_frame(&[]), None);
}

#[test]
fn response_estimates_cover_the_corpora() {
    assert!(expected_response_bytes(MeteredOp::OnionIndexQuery) > 150 * 24_580 + 8);
    assert!(expected_response_bytes(MeteredOp::OnionChunkQuery) > 80 * 24_580 + 8);
}

#[cfg(feature = "onion")]
#[test]
fn onion_response_estimates_cover_the_linked_parameter_set() {
    let answer = onionpir::wire_sizes().response_bytes + 4;
    assert!(expected_response_bytes(MeteredOp::OnionIndexQuery) >= 150 * answer + 8);
    assert!(expected_response_bytes(MeteredOp::OnionChunkQuery) >= 80 * answer + 8);
}
