use super::*;

#[test]
fn info_round_trips_and_tolerates_absent_optional_sections() {
    let info = IssuerInfoV2 {
        service: "bitcoinpir-issuer".into(),
        version: ISSUER_API_VERSION,
        credit_sat: 10,
        gas_per_credit: 72_000,
        base_gas_per_frame: 20,
        egress_gas_per_mb: 1_000,
        mints: vec!["https://mint.example".into()],
        rate_card: vec![RateCardEntryV2 {
            flow: "onion_single_address".into(),
            credits: 10,
        }],
    };
    let json = serde_json::to_string(&info).unwrap();
    assert_eq!(serde_json::from_str::<IssuerInfoV2>(&json).unwrap(), info);
    assert_eq!(
        info.gas_params(),
        crate::params::GasParams::PRODUCTION_2026_09
    );
    let minimal = r#"{"service":"x","version":2,"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000}"#;
    let parsed = serde_json::from_str::<IssuerInfoV2>(minimal).unwrap();
    assert!(parsed.mints.is_empty() && parsed.rate_card.is_empty());
}

#[test]
fn redeem_preimage_is_canonical_and_length_prefixed() {
    let nonce = [7u8; REDEEM_NONCE_LEN];
    let a =
        RedeemRequestV1::signing_preimage("pir1", &nonce, 1_800_000_000, &[(1, b"ab"), (2, b"c")]);
    let b =
        RedeemRequestV1::signing_preimage("pir1", &nonce, 1_800_000_000, &[(1, b"ab"), (2, b"c")]);
    assert_eq!(a, b);
    let mut expected = REDEEM_SIGNING_DOMAIN_V1.to_vec();
    expected.extend_from_slice(&4u16.to_le_bytes());
    expected.extend_from_slice(b"pir1");
    expected.extend_from_slice(&nonce);
    expected.extend_from_slice(&1_800_000_000u64.to_le_bytes());
    expected.extend_from_slice(&2u32.to_le_bytes());
    expected.extend_from_slice(&[1, 2, 0, 0, 0, b'a', b'b', 2, 1, 0, 0, 0, b'c']);
    assert_eq!(a, expected);
    // Moving a byte across the item boundary changes the preimage.
    let c =
        RedeemRequestV1::signing_preimage("pir1", &nonce, 1_800_000_000, &[(1, b"a"), (2, b"bc")]);
    assert_ne!(a, c);
    let d =
        RedeemRequestV1::signing_preimage("pir2", &nonce, 1_800_000_000, &[(1, b"ab"), (2, b"c")]);
    assert_ne!(a, d);
}

#[test]
fn redeem_bodies_round_trip() {
    let request = RedeemRequestV1 {
        server_id: "pir2".into(),
        identity_cert_hex: "000102".into(),
        nonce_hex: "00".repeat(REDEEM_NONCE_LEN),
        unix_time: 1,
        items: vec![RedeemItemV1 {
            kind: CREDIT_PRESENT_KIND_CASHU,
            payload_hex: "010203".into(),
        }],
        signature_hex: "ff".repeat(64),
    };
    let json = serde_json::to_string(&request).unwrap();
    assert_eq!(
        serde_json::from_str::<RedeemRequestV1>(&json).unwrap(),
        request
    );
    let response = RedeemResponseV1 {
        gas_added: 72_000,
        sat_value: 10,
        items_accepted: 1,
        issuer_signature_hex: "00".repeat(64),
    };
    let json = serde_json::to_string(&response).unwrap();
    assert_eq!(
        json,
        format!(
            r#"{{"gas_added":72000,"sat_value":10,"items_accepted":1,"issuer_signature_hex":"{}"}}"#,
            "00".repeat(64)
        )
    );
    let nonce = [3u8; REDEEM_NONCE_LEN];
    let mut expected = REDEEM_RESPONSE_SIGNING_DOMAIN_V1.to_vec();
    expected.extend_from_slice(&nonce);
    expected.extend_from_slice(&72_000u64.to_le_bytes());
    expected.extend_from_slice(&10u64.to_le_bytes());
    expected.extend_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        RedeemResponseV1::signing_preimage(&nonce, 72_000, 10, 1),
        expected
    );
    let error: IssuerErrorV1 =
        serde_json::from_str(r#"{"error":"double_spend","message":"tag seen"}"#).unwrap();
    assert_eq!(error.error, "double_spend");
}
