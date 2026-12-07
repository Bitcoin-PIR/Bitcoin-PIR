use super::*;
use pir_runtime_core::protocol::{encode_harmony_batch_query, HarmonyBatchItem, HarmonyBatchQuery};

fn make_batch(per_group_counts: &[Vec<u32>], sub_queries_per_group: u8) -> HarmonyBatchQuery {
    let items = per_group_counts
        .iter()
        .enumerate()
        .map(|(i, counts_for_group)| {
            assert_eq!(
                counts_for_group.len(),
                sub_queries_per_group as usize,
                "fixture mismatch"
            );
            let sub_queries: Vec<Vec<u32>> = counts_for_group
                .iter()
                .map(|&c| (0u32..c).collect())
                .collect();
            HarmonyBatchItem {
                group_id: i as u8,
                sub_queries,
            }
        })
        .collect();
    HarmonyBatchQuery {
        level: 1,
        round_id: 7,
        sub_queries_per_group,
        items,
        db_id: 0,
    }
}

#[test]
fn strip_envelope_full_wire_frame() {
    // [4B len = 6][1B opcode][6B fake payload]
    let mut wire = Vec::new();
    wire.extend_from_slice(&7u32.to_le_bytes()); // payload_len = opcode + 6
    wire.push(OPCODE_HARMONY_BATCH_QUERY);
    wire.extend_from_slice(&[0xAA; 6]);
    let payload = strip_envelope(&wire).unwrap();
    assert_eq!(payload, &[0xAA; 6]);
}

#[test]
fn strip_envelope_stripped_envelope_with_opcode() {
    // [1B opcode][payload]
    let mut wire = vec![OPCODE_HARMONY_BATCH_QUERY];
    wire.extend_from_slice(&[0xBB; 4]);
    let payload = strip_envelope(&wire).unwrap();
    assert_eq!(payload, &[0xBB; 4]);
}

#[test]
fn strip_envelope_raw_payload() {
    // No envelope, no opcode. The leading byte is *not* 0x43 and the
    // length prefix doesn't match, so we fall through to raw.
    let payload_bytes = [0x01, 0x07, 0x00, 0x00, 0x00, 0x01];
    let payload = strip_envelope(&payload_bytes).unwrap();
    assert_eq!(payload, &payload_bytes[..]);
}

#[test]
fn strip_envelope_empty_input_errs() {
    assert!(strip_envelope(&[]).is_err());
}

#[test]
fn strip_envelope_prefers_full_wire_frame_when_both_match() {
    // Crafted so byte 0 *also* equals 0x43 (would match shape 2) AND
    // the LE length prefix is consistent with shape 1 — we expect
    // the shape-1 branch to win because it's more specific.
    //
    // Shape-1 requires `u32::from_le(frame[0..4]) == frame.len() - 4`
    // AND `frame[4] == 0x43`. To also have `frame[0] == 0x43` so
    // shape-2 *would* also match, we set the length prefix bytes to
    // `[0x43, 0x00, 0x00, 0x00]`, i.e. declared_len = 67. Then we
    // need `frame.len() - 4 == 67`, so `frame.len() == 71`, i.e. 4
    // header + 1 opcode + 66 payload bytes (67 trailing bytes total
    // matches the declared length, of which the opcode is one).
    let mut wire = Vec::new();
    wire.extend_from_slice(&67u32.to_le_bytes()); // frame[0..4] = [0x43, 0, 0, 0]
    wire.push(OPCODE_HARMONY_BATCH_QUERY); // frame[4] = 0x43
    wire.extend(std::iter::repeat(0xCC).take(66)); // 66 bytes of "payload"
    assert_eq!(wire[0], OPCODE_HARMONY_BATCH_QUERY); // shape 2 plausible
    assert_eq!(wire[4], OPCODE_HARMONY_BATCH_QUERY); // shape 1 trigger
    assert_eq!(wire.len(), 71);
    let payload = strip_envelope(&wire).unwrap();
    // Shape 1 wins → payload is `&frame[5..]`, length 66, all 0xCC.
    // (If shape 2 had won we'd get 70 bytes starting with [0, 0, 0, opcode, …].)
    assert_eq!(payload.len(), 66);
    assert!(payload.iter().all(|&b| b == 0xCC));
}

#[test]
fn harmony_decode_counts_matches_native_encoder() {
    // Build a representative batch via the canonical native encoder
    // and verify our wasm-side decoder recovers identical counts.
    // Three groups, two sub-queries per group, varying counts.
    let per_group = vec![vec![3u32, 5u32], vec![0u32, 7u32], vec![4u32, 4u32]];
    let batch = make_batch(&per_group, 2);
    let mut payload = Vec::new();
    encode_harmony_batch_query(&mut payload, &batch);

    // Test all three input shapes:

    // Raw payload.
    let counts_raw = decode_payload_counts(&payload).unwrap();
    assert_eq!(counts_raw, vec![3, 5, 0, 7, 4, 4]);

    // [opcode][payload].
    let mut stripped = vec![OPCODE_HARMONY_BATCH_QUERY];
    stripped.extend_from_slice(&payload);
    let counts_stripped = decode_payload_counts(strip_envelope(&stripped).unwrap()).unwrap();
    assert_eq!(counts_stripped, vec![3, 5, 0, 7, 4, 4]);

    // Full wire frame: [4B len][1B opcode][payload].
    let mut full = Vec::new();
    full.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
    full.push(OPCODE_HARMONY_BATCH_QUERY);
    full.extend_from_slice(&payload);
    let counts_full = decode_payload_counts(strip_envelope(&full).unwrap()).unwrap();
    assert_eq!(counts_full, vec![3, 5, 0, 7, 4, 4]);
}

#[test]
fn harmony_decode_counts_with_nonzero_db_id_trailing_byte() {
    // db_id != 0 means the encoder appends a trailing byte. Our
    // decoder must not be confused by it.
    let per_group = vec![vec![1u32]];
    let mut batch = make_batch(&per_group, 1);
    batch.db_id = 7;
    let mut payload = Vec::new();
    encode_harmony_batch_query(&mut payload, &batch);
    // The encoder appends 1 byte for the nonzero db_id.
    assert_eq!(*payload.last().unwrap(), 7);
    let counts = decode_payload_counts(&payload).unwrap();
    assert_eq!(counts, vec![1]);
}

#[test]
fn harmony_decode_counts_t_minus_1_symmetry_witness() {
    // The privacy invariant this binding exists to validate: every
    // slot reports count = T-1 for a fixed T. With T=4 → count=3.
    // Three groups × two sub-queries, all 3.
    let t_minus_1 = 3u32;
    let per_group = vec![vec![t_minus_1; 2]; 3];
    let batch = make_batch(&per_group, 2);
    let mut payload = Vec::new();
    encode_harmony_batch_query(&mut payload, &batch);
    let counts = decode_payload_counts(&payload).unwrap();
    // The invariant the JS-side check will assert against:
    assert!(counts.iter().all(|&c| c == t_minus_1));
    assert_eq!(counts.len(), 6);
}

#[test]
fn decode_payload_counts_truncated_header_errs() {
    assert!(decode_payload_counts(&[0u8; 5]).is_err());
}

#[test]
fn decode_payload_counts_count_past_eof_errs() {
    // Header says 1 group, 1 sub_query/group, count=10 — but no
    // bytes follow. Decoder must reject.
    let mut bad = Vec::new();
    bad.push(0u8); // level
    bad.extend_from_slice(&0u16.to_le_bytes()); // round_id
    bad.extend_from_slice(&1u16.to_le_bytes()); // num_groups
    bad.push(1u8); // sub_queries_per_group
    bad.push(0u8); // group_id
    bad.extend_from_slice(&10u32.to_le_bytes()); // count
                                                 // No actual indices bytes — should error.
    let err = decode_payload_counts(&bad).unwrap_err();
    assert!(err.contains("truncated") || err.contains("declared"));
}

#[test]
fn decode_payload_counts_zero_groups_is_ok() {
    // A valid empty batch (legal in theory) decodes to an empty
    // counts vec.
    let mut payload = Vec::new();
    payload.push(0u8); // level
    payload.extend_from_slice(&0u16.to_le_bytes()); // round_id
    payload.extend_from_slice(&0u16.to_le_bytes()); // num_groups = 0
    payload.push(2u8); // sub_queries_per_group (irrelevant when no groups)
    let counts = decode_payload_counts(&payload).unwrap();
    assert!(counts.is_empty());
}
