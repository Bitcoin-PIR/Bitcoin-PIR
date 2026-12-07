use super::*;

#[tokio::test]
async fn api_key_presentation_sends_the_key_and_reads_the_answer() {
    use crate::transport::mock::MockTransport;
    // The mock returns what a real roundtrip would: the frame minus its
    // 4-byte length prefix.
    let framed = |body: &[u8]| {
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(body);
        frame
    };
    let mut ok = MockTransport::new("mock://pir");
    ok.enqueue_response(framed(&[RESP_API_KEY_OK]));
    present_api_key(&mut ok, "bpk_test").await.unwrap();
    assert_eq!(ok.sent, vec![encode_request(REQ_API_KEY, b"bpk_test")]);

    let mut refused = MockTransport::new("mock://pir");
    let message = b"unknown API key";
    let mut error = vec![RESP_ERROR];
    error.extend_from_slice(&(message.len() as u32).to_le_bytes());
    error.extend_from_slice(message);
    refused.enqueue_response(framed(&error));
    match present_api_key(&mut refused, "bpk_wrong").await {
        Err(PirError::ServerError(text)) => assert_eq!(text, "unknown API key"),
        other => panic!("unexpected {other:?}"),
    }

    let mut unused = MockTransport::new("mock://pir");
    assert!(present_api_key(&mut unused, "").await.is_err());
    assert!(
        present_api_key(&mut unused, &"k".repeat(MAX_API_KEY_LEN + 1))
            .await
            .is_err()
    );
    assert!(unused.sent.is_empty());
}

const INFO: &str = r#"{"index_bins_per_table":1,"role":"primary","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"dpf_index_round":1380,"dpf_chunk_round":4550,"dpf_index_sibling_pass":[456,57,7],"dpf_chunk_sibling_pass":[914,114,14],"tree_tops":5,"onion_register_keys":200,"onion_index_query":197506,"onion_chunk_query":403260,"onion_sibling_query":21000,"harmony_pool_entry":129970,"harmony_index_sibling_set":[3780,470,60],"harmony_chunk_sibling_set":[7570,950,120],"harmony_query_index":8,"harmony_query_chunk":12},"1":{"oram_lookup":512}}}}"#;

#[test]
fn frame_body_and_response_codecs() {
    let body = encode_credit_present_body(CREDIT_PRESENT_KIND_CASHU, &[1, 2, 3]).unwrap();
    assert_eq!(body, vec![1, 3, 0, 0, 0, 1, 2, 3]);
    assert!(encode_credit_present_body(1, &[]).is_err());
    assert!(encode_credit_present_body(1, &vec![0; MAX_CREDIT_PRESENT_PAYLOAD_LEN + 1]).is_err());
    let mut ok = vec![RESP_CREDIT_OK];
    ok.extend_from_slice(&72_000u64.to_le_bytes());
    ok.extend_from_slice(&(-15i64).to_le_bytes());
    assert_eq!(
        parse_credit_response(&ok).unwrap(),
        CreditReceipt {
            gas_added: 72_000,
            gas_balance: -15
        }
    );
    assert!(parse_credit_response(&ok[..16]).is_err());
    let mut error = vec![RESP_ERROR];
    error.extend_from_slice(&11u32.to_le_bytes());
    error.extend_from_slice(b"double_spend");
    assert!(
        matches!(parse_credit_response(&error), Err(PirError::ServerError(m)) if m == "double_spen")
    );
    assert!(parse_credit_response(&[]).is_err());
    assert!(parse_credit_response(&[0x11]).is_err());
}

#[test]
fn refusal_messages_are_parsed_exactly() {
    assert_eq!(
            parse_insufficient_gas("insufficient gas: this frame needs 1400 and the connection has -7; present credits with REQ_CREDIT_PRESENT"),
            Some((1_400, -7))
        );
    assert_eq!(
        parse_insufficient_gas("credits not enabled on this server"),
        None
    );
}

#[test]
fn gas_card_prices_frames_like_the_server() {
    let card = ServerGasCard::from_info_json(INFO).unwrap().unwrap();
    assert_eq!(card.unit, "cpu_ms_pir1");
    assert_eq!(card.params, GasParams::PRODUCTION_2026_09);
    assert_eq!(card.frame_gas(0, MeteredOp::DpfIndexRound), Some(1_400));
    assert_eq!(
        card.frame_gas(
            0,
            MeteredOp::DpfSiblingPass {
                table: TableKind::Chunk,
                level: 2
            }
        ),
        Some(34)
    );
    assert_eq!(
        card.frame_gas(
            0,
            MeteredOp::DpfSiblingPass {
                table: TableKind::Chunk,
                level: 3
            }
        ),
        None
    );
    assert_eq!(card.frame_gas(0, MeteredOp::OnionChunkQuery), Some(403_280));
    assert_eq!(
        card.frame_gas(0, MeteredOp::HarmonyHintSet { level: 21 }),
        Some(970)
    );
    assert_eq!(
        card.frame_gas(
            0,
            MeteredOp::HarmonyQuery {
                level: 1,
                sub_queries: 3
            }
        ),
        Some(56)
    );
    assert_eq!(
        card.frame_gas(0, MeteredOp::HarmonyContinuation),
        Some(20 + 129_970 / 2)
    );
    assert_eq!(card.frame_gas(0, MeteredOp::OramLookup), None);
    assert_eq!(card.frame_gas(1, MeteredOp::OramLookup), Some(532));
    assert_eq!(card.frame_gas(2, MeteredOp::OramLookup), None);
    assert!(ServerGasCard::from_info_json(r#"{"role":"primary"}"#)
        .unwrap()
        .is_none());
    assert!(ServerGasCard::from_info_json("nope").is_err());
}

#[test]
fn meter_tops_up_exactly_what_the_next_frame_needs() {
    let card = ServerGasCard::from_info_json(INFO).unwrap().unwrap();
    let mut meter = ConnectionCreditMeter::new(card);
    let index = meter.frame_gas(0, MeteredOp::DpfIndexRound).unwrap();
    // 1,400 gas of work plus 8 KiB of egress: one credit.
    assert_eq!(meter.credits_to_present(index, 8_192), 1);
    meter.record_receipt(CreditReceipt {
        gas_added: 72_000,
        gas_balance: 72_000,
    });
    assert_eq!(meter.credits_to_present(index, 8_192), 0);
    meter.record_frame(index);
    meter.record_response(8_192);
    assert_eq!(meter.balance(), 72_000 - 1_400 - 8);
    // An OnionPIR CHUNK query needs six more credits from that balance.
    let chunk = meter.frame_gas(0, MeteredOp::OnionChunkQuery).unwrap();
    assert_eq!(meter.credits_to_present(chunk, 1_000_000), 5);
    // The server's own numbers win on a refusal.
    assert_eq!(
            meter.record_refusal("insufficient gas: this frame needs 403280 and the connection has 100; present credits with REQ_CREDIT_PRESENT"),
            Some(403_280)
        );
    assert_eq!(meter.balance(), 100);
    assert_eq!(meter.credits_to_present(403_280, 0), 6);
}
