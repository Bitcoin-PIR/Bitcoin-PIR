use super::*;

fn endpoint(url: &str) -> DirectoryEndpointV1 {
    DirectoryEndpointV1 {
        transport: DirectoryTransportV1::Wss,
        url: url.to_owned(),
    }
}

fn assertion(epoch: u64, key: &SigningKey) -> DirectoryOperatorAssertionV1 {
    assertion_with_endpoints(
        epoch,
        key,
        vec![
            endpoint("wss://a.example/v1"),
            endpoint("wss://b.example:8443/v1"),
        ],
    )
}

fn assertion_with_endpoints(
    epoch: u64,
    key: &SigningKey,
    endpoints: Vec<DirectoryEndpointV1>,
) -> DirectoryOperatorAssertionV1 {
    DirectoryOperatorAssertionV1::sign("pir-a".to_owned(), epoch, 1_000, 2_000, endpoints, key)
        .unwrap()
}

#[test]
fn provider_id_derivation_is_domain_separated_and_length_prefixed() {
    let key = [7; 32];
    assert_ne!(derive_provider_id(&key, "a"), derive_provider_id(&key, "b"));
    assert_ne!(
        derive_provider_id(&key, "ab"),
        derive_provider_id(&[8; 32], "ab")
    );
    let mut hasher = Sha256::new();
    hasher.update(PROVIDER_ID_DOMAIN_V1);
    hasher.update(key);
    hasher.update(5u32.to_le_bytes());
    hasher.update(b"pir-a");
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(derive_provider_id(&key, "pir-a"), expected);
}

#[test]
fn signed_assertion_roundtrips_and_binds_expected_identity() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let value = assertion(4, &key);
    let bytes = value.encode().unwrap();
    let decoded = DirectoryOperatorAssertionV1::decode(&bytes).unwrap();
    assert_eq!(decoded, value);
    assert_eq!(
        decoded.provider_id,
        derive_provider_id(&key.verifying_key().to_bytes(), "pir-a")
    );

    let verified = decoded
        .verify_current_for(
            &value.provider_id,
            &key.verifying_key().to_bytes(),
            1_500,
            &DirectoryAssertionRollbackGuardV1::initial(),
        )
        .unwrap();
    assert_eq!(verified.assertion(), &value);
    assert_ne!(verified.assertion_digest(), [0; 32]);

    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        DirectoryOperatorAssertionV1::decode(&trailing),
        Err(DirectoryAssertionErrorV1::TrailingBytes(1))
    );
}

#[test]
fn expected_key_provider_and_signature_are_not_self_asserted_trust() {
    let key = SigningKey::from_bytes(&[4; 32]);
    let other = SigningKey::from_bytes(&[5; 32]);
    let mut value = assertion(1, &key);
    assert!(value
        .verify_current_for(
            &value.provider_id,
            &other.verifying_key().to_bytes(),
            1_500,
            &DirectoryAssertionRollbackGuardV1::initial(),
        )
        .is_err());
    let mut wrong_provider = value.provider_id;
    wrong_provider[0] ^= 1;
    assert!(value
        .verify_current_for(
            &wrong_provider,
            &key.verifying_key().to_bytes(),
            1_500,
            &DirectoryAssertionRollbackGuardV1::initial(),
        )
        .is_err());
    value.signature_ed25519[0] ^= 1;
    assert!(matches!(
        value.verify_current_for(
            &value.provider_id,
            &key.verifying_key().to_bytes(),
            1_500,
            &DirectoryAssertionRollbackGuardV1::initial(),
        ),
        Err(DirectoryAssertionErrorV1::BadSignature)
    ));

    let mut wrong_endpoint = assertion(2, &key);
    wrong_endpoint.endpoints[0].url = "wss://a.example/v2".to_owned();
    assert!(matches!(
        wrong_endpoint.verify_current_for(
            &wrong_endpoint.provider_id,
            &key.verifying_key().to_bytes(),
            1_500,
            &DirectoryAssertionRollbackGuardV1::initial(),
        ),
        Err(DirectoryAssertionErrorV1::BadSignature)
    ));
}

#[test]
fn assertion_epoch_is_monotonic_and_same_epoch_forks_fail() {
    let key = SigningKey::from_bytes(&[6; 32]);
    let current = assertion(7, &key);
    let current_verified = current
        .verify_current_for(
            &current.provider_id,
            &key.verifying_key().to_bytes(),
            1_500,
            &DirectoryAssertionRollbackGuardV1::initial(),
        )
        .unwrap();
    let guard = DirectoryAssertionRollbackGuardV1::from_verified(&current_verified);
    assert!(current
        .verify_current_for(
            &current.provider_id,
            &key.verifying_key().to_bytes(),
            1_500,
            &guard,
        )
        .is_ok());
    let lower = assertion(6, &key);
    assert!(lower
        .verify_current_for(
            &lower.provider_id,
            &key.verifying_key().to_bytes(),
            1_500,
            &guard,
        )
        .is_err());
    let fork = assertion_with_endpoints(7, &key, vec![endpoint("wss://fork.example/v1")]);
    assert!(fork
        .verify_current_for(
            &fork.provider_id,
            &key.verifying_key().to_bytes(),
            1_500,
            &guard,
        )
        .is_err());
}

#[test]
fn invalid_validity_and_noncanonical_endpoints_fail_closed() {
    let key = SigningKey::from_bytes(&[8; 32]);
    let value = assertion(1, &key);
    for now in [999, 2_001] {
        assert!(value
            .verify_current_for(
                &value.provider_id,
                &key.verifying_key().to_bytes(),
                now,
                &DirectoryAssertionRollbackGuardV1::initial(),
            )
            .is_err());
    }
    for bad in [
        "ws://a.example/v1",
        "wss://A.example/v1",
        "wss://user@a.example/v1",
        "wss://a.example:443/v1",
        "wss://127.0.0.1/v1",
        "wss://internal/v1",
        "wss://a.example/v1/",
        "wss://a.example/v1?x=1",
        "wss://a.example//query",
        "wss://a.example/v1//query",
        &format!(
            "wss://a.example/{}",
            "x".repeat(MAX_DIRECTORY_ENDPOINT_LEN_V1)
        ),
    ] {
        assert!(!is_canonical_public_wss_endpoint_v1(bad), "accepted {bad}");
    }
    assert!(is_canonical_public_wss_endpoint_v1("wss://a.example/v1"));
    assert!(is_canonical_public_wss_endpoint_v1(
        "wss://a.example:8443/v1"
    ));
    assert!(is_canonical_public_wss_endpoint_v1(
        "wss://weikeng1.bitcoinpir.org"
    ));
    assert!(is_canonical_public_wss_origin_v1("wss://a.example"));
    assert!(is_canonical_public_wss_origin_v1("wss://a.example:8443"));
    assert!(!is_canonical_public_wss_origin_v1("wss://a.example/v1"));
    assert!(!is_canonical_public_wss_origin_v1("wss://a.example/"));
    assert!(!is_canonical_public_wss_origin_v1("wss://a.example:443"));
    assert!(!is_canonical_public_wss_origin_v1("wss://a.example:0"));
    assert!(!is_canonical_public_wss_origin_v1("wss://a.example:08443"));
}

#[test]
fn endpoints_must_be_strictly_sorted_and_unique() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let result = DirectoryOperatorAssertionV1::sign(
        "pir-a".to_owned(),
        1,
        1,
        10,
        vec![
            endpoint("wss://b.example/v1"),
            endpoint("wss://a.example/v1"),
        ],
        &key,
    );
    assert!(result.is_err());
}

#[test]
fn validity_window_and_epoch_must_be_nonzero_and_bounded() {
    let key = SigningKey::from_bytes(&[10; 32]);
    for (epoch, not_before, valid_until) in [
        (0, 1, 10),
        (1, 0, 10),
        (1, 10, 9),
        (1, 1, 1 + MAX_DIRECTORY_ASSERTION_VALIDITY_SECONDS_V1 + 1),
    ] {
        let result = DirectoryOperatorAssertionV1::sign(
            "pir-a".to_owned(),
            epoch,
            not_before,
            valid_until,
            vec![endpoint("wss://a.example/v1")],
            &key,
        );
        assert!(matches!(
            result,
            Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "DirectoryOperatorAssertionV1",
                ..
            })
        ));
    }
}
