use super::*;
use crate::transport::mock::MockTransport;

mod delta_tests;
use pir_sdk::AtomicMetrics;
use std::sync::Arc;

fn framed(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_test_response(db_id: u8, items: &[OramLookupItem]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(RESP_ORAM_LOOKUP_V2);
    payload.push(db_id);
    payload.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for item in items {
        let mut flags = 0u8;
        if item.found {
            flags |= 0x01;
        }
        if item.whale {
            flags |= 0x02;
        }
        payload.push(flags);
        payload.extend_from_slice(&item.start_chunk_id.to_le_bytes());
        payload.push(item.num_chunks);
        payload.extend_from_slice(&(item.raw_chunk_data.len() as u32).to_le_bytes());
        payload.extend_from_slice(&item.raw_chunk_data);
    }
    framed(&payload)
}

fn append_frame_padding(mut frame: Vec<u8>, padding_len: usize) -> Vec<u8> {
    let payload_len = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize;
    let padded_len = payload_len + padding_len;
    frame[0..4].copy_from_slice(&(padded_len as u32).to_le_bytes());
    frame.resize(4 + padded_len, 0);
    frame
}

#[tokio::test]
async fn lookup_raw_sends_expected_frame_and_decodes_response() {
    let script_hash = [7u8; SCRIPT_HASH_V3_SIZE];
    let item = OramLookupItem {
        found: true,
        whale: false,
        start_chunk_id: 42,
        num_chunks: 1,
        raw_chunk_data: vec![1, 2, 3],
    };
    let mut mock = MockTransport::new("mock://oram");
    mock.enqueue_response(encode_test_response(3, std::slice::from_ref(&item)));

    let mut client = OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(mock));
    let result = client.lookup_raw(&[script_hash], 3).await.unwrap();

    assert_eq!(
        result,
        OramLookupResult {
            db_id: 3,
            items: vec![item]
        }
    );
}

#[tokio::test]
async fn lookup_raw_ignores_trailing_response_padding() {
    let script_hash = [7u8; SCRIPT_HASH_V3_SIZE];
    let item = OramLookupItem {
        found: true,
        whale: false,
        start_chunk_id: 42,
        num_chunks: 1,
        raw_chunk_data: vec![1, 2, 3],
    };
    let mut mock = MockTransport::new("mock://oram");
    mock.enqueue_response(append_frame_padding(
        encode_test_response(3, std::slice::from_ref(&item)),
        17,
    ));

    let mut client = OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(mock));
    let result = client.lookup_raw(&[script_hash], 3).await.unwrap();

    assert_eq!(
        result,
        OramLookupResult {
            db_id: 3,
            items: vec![item]
        }
    );
}

#[test]
fn encode_lookup_request_matches_wire_format() {
    let a = [1u8; SCRIPT_HASH_V3_SIZE];
    let b = [2u8; SCRIPT_HASH_V3_SIZE];
    let encoded = encode_oram_lookup_request(4, &[a, b]).unwrap();

    assert_eq!(&encoded[..4], &(68u32).to_le_bytes());
    assert_eq!(encoded[4], 0x61);
    assert_eq!(encoded[5], 4);
    assert_eq!(&encoded[6..8], &(2u16).to_le_bytes());
    assert_eq!(&encoded[8..40], &a);
    assert_eq!(&encoded[40..72], &b);
    assert_eq!(encoded.len(), 72);
}

#[test]
fn encode_padded_lookup_request_marks_empty_slots() {
    let a = [1u8; SCRIPT_HASH_V3_SIZE];
    let b = [2u8; SCRIPT_HASH_V3_SIZE];
    let slots = [
        OramLookupSlot::present(a),
        OramLookupSlot::empty(),
        OramLookupSlot::present(b),
    ];
    let encoded = encode_oram_lookup_slots_request(4, &slots).unwrap();

    assert_eq!(&encoded[..4], &(105u32).to_le_bytes());
    assert_eq!(encoded[4], 0x61);
    assert_eq!(encoded[5], 4);
    assert_eq!(&encoded[6..8], &ORAM_LOOKUP_PADDED_MARKER.to_le_bytes());
    assert_eq!(&encoded[8..10], &3u16.to_le_bytes());
    assert_eq!(&encoded[10..13], &[1, 0, 1]);
    assert_eq!(&encoded[13..45], &a);
    assert_eq!(&encoded[45..77], &[0u8; SCRIPT_HASH_V3_SIZE]);
    assert_eq!(&encoded[77..109], &b);
    assert_eq!(encoded.len(), 109);

    // A request whose slots are all present is the unpadded request.
    let all_present = [OramLookupSlot::present(a), OramLookupSlot::present(b)];
    assert_eq!(
        encode_oram_lookup_slots_request(4, &all_present).unwrap(),
        encode_oram_lookup_request(4, &[a, b]).unwrap()
    );
}

#[tokio::test]
async fn query_batch_decodes_utxos_and_preserves_raw_chunk_data() {
    let script_hash = [9u8; SCRIPT_HASH_V3_SIZE];
    let raw = pir_core::codec::serialize_utxo_data(&[pir_core::codec::UtxoEntry {
        txid: [0xab; 32],
        vout: 2,
        amount: 50_000,
    }]);
    let item = OramLookupItem {
        found: true,
        whale: false,
        start_chunk_id: 11,
        num_chunks: 1,
        raw_chunk_data: raw.clone(),
    };
    let mut mock = MockTransport::new("mock://oram");
    mock.enqueue_response(encode_test_response(0, &[item]));

    let mut client = OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(mock));
    let results = client.query_batch(&[script_hash], 0).await.unwrap();

    let qr = results[0].as_ref().unwrap();
    assert_eq!(qr.entries.len(), 1);
    assert_eq!(qr.entries[0].txid, [0xab; 32]);
    assert_eq!(qr.entries[0].vout, 2);
    assert_eq!(qr.entries[0].amount_sats, 50_000);
    assert_eq!(qr.raw_chunk_data.as_ref(), Some(&raw));
}

#[tokio::test]
async fn query_batch_padded_strips_empty_slot_results() {
    let a = [9u8; SCRIPT_HASH_V3_SIZE];
    let b = [10u8; SCRIPT_HASH_V3_SIZE];
    let raw_a = pir_core::codec::serialize_utxo_data(&[pir_core::codec::UtxoEntry {
        txid: [0xab; 32],
        vout: 2,
        amount: 50_000,
    }]);
    let mut mock = MockTransport::new("mock://oram");
    mock.enqueue_response(encode_test_response(
        0,
        &[
            OramLookupItem {
                found: true,
                whale: false,
                start_chunk_id: 11,
                num_chunks: 1,
                raw_chunk_data: raw_a.clone(),
            },
            OramLookupItem {
                found: false,
                whale: false,
                start_chunk_id: 0,
                num_chunks: 0,
                raw_chunk_data: Vec::new(),
            },
            OramLookupItem {
                found: false,
                whale: false,
                start_chunk_id: 0,
                num_chunks: 0,
                raw_chunk_data: Vec::new(),
            },
        ],
    ));

    let mut client = OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(mock));
    let metrics = Arc::new(AtomicMetrics::new());
    client.set_metrics_recorder(Some(metrics.clone()));
    let results = client.query_batch_padded(&[a, b], 3, 0).await.unwrap();

    assert_eq!(results.len(), 2);
    assert!(results[0].is_some());
    assert!(results[1].is_none());
    assert_eq!(metrics.snapshot().frames_sent, 1);
    assert_eq!(metrics.snapshot().roundtrips_observed, 1);
}

#[test]
fn padded_lookup_slots_rejects_too_many_real_hashes() {
    let script_hashes = [[1u8; SCRIPT_HASH_V3_SIZE], [2u8; SCRIPT_HASH_V3_SIZE]];
    match padded_lookup_slots(&script_hashes, 1) {
        Err(PirError::Protocol(msg)) => assert!(msg.contains("smaller than real")),
        other => panic!("expected padded slot protocol error, got {:?}", other),
    }
}

#[tokio::test]
async fn lookup_raw_rejects_oversized_batch_before_send() {
    let mut client = OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(MockTransport::new("mock://oram")));
    let script_hashes = vec![[0u8; SCRIPT_HASH_V3_SIZE]; MAX_ORAM_LOOKUP_SCRIPTHASHES + 1];

    match client.lookup_raw(&script_hashes, 0).await {
        Err(PirError::Protocol(msg)) => assert!(msg.contains("exceeds maximum")),
        other => panic!("expected oversized batch protocol error, got {:?}", other),
    }
}

/// A lookup is answered with `RESP_ORAM_LOOKUP_V2` for the database asked
/// for. Any other response variant, or another `db_id`, is an error.
#[tokio::test]
async fn lookup_rejects_another_response_variant_or_database() {
    let item = OramLookupItem {
        found: false,
        whale: false,
        start_chunk_id: 0,
        num_chunks: 0,
        raw_chunk_data: Vec::new(),
    };
    let key = [7u8; SCRIPT_HASH_V3_SIZE];

    let mut other_variant = encode_test_response(3, std::slice::from_ref(&item));
    other_variant[4] = 0x60;
    let mut mock = MockTransport::new("mock://oram");
    mock.enqueue_response(other_variant);
    let mut client = OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(mock));
    assert!(matches!(
        client.lookup_raw(&[key], 3).await,
        Err(PirError::UnexpectedResponse { .. })
    ));

    let mut mock = MockTransport::new("mock://oram");
    mock.enqueue_response(encode_test_response(4, std::slice::from_ref(&item)));
    let mut client = OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(mock));
    assert!(matches!(
        client
            .lookup_raw_slots(&[OramLookupSlot::present(key), OramLookupSlot::empty()], 3)
            .await,
        Err(PirError::Decode(_))
    ));
}

#[test]
fn a_chunk_budget_refusal_is_explained() {
    let refusal =
        "Direct ORAM lookup failed: direct ORAM chunk demand 72 exceeds remaining access budget 25";
    let mut response = vec![RESP_ERROR];
    response.extend_from_slice(&(refusal.len() as u32).to_le_bytes());
    response.extend_from_slice(refusal.as_bytes());
    let message = match decode_oram_lookup_response(&response).unwrap_err() {
        PirError::ServerError(message) => message,
        other => panic!("expected ServerError, got {other:?}"),
    };
    assert!(message.starts_with(refusal));
    assert!(message.contains("hold 72 chunks"));
    assert!(message.contains("reads at most 25"));
    assert!(message.contains("DPF-PIR, HarmonyPIR or OnionPIR"));

    // Another server error is passed through unchanged.
    for other in ["nope", "chunk demand x exceeds remaining access budget 25"] {
        assert_eq!(explain_chunk_budget_refusal(other.to_string()), other);
    }
}

#[test]
fn decode_error_response_accepts_length_prefixed_envelope() {
    let mut response = vec![RESP_ERROR];
    response.extend_from_slice(&4u32.to_le_bytes());
    response.extend_from_slice(b"nope");
    match decode_error_response(&response) {
        PirError::ServerError(msg) => assert_eq!(msg, "nope"),
        other => panic!("expected ServerError, got {:?}", other),
    }
}
