use super::*;
use crate::assertion::DirectoryTransportV1;

#[test]
fn hybrid_operator_assertion_v2_roundtrip_and_dual_verify() {
    let key = HybridDirectorySigningKey::from_seed(&[0x42u8; HYBRID_ASSERTION_SEED_LEN]);
    let ed_pk = key.ed25519_pubkey();
    let pq_pk = *key.mldsa65_pubkey();
    let pid = derive_provider_id_v2(&ed_pk, &pq_pk, "pir1-pq");

    let assertion = HybridOperatorAssertionV2::sign(
        "pir1-pq".into(),
        7,
        1_750_000_000,
        1_751_000_000,
        vec![DirectoryEndpointV1 {
            transport: DirectoryTransportV1::Wss,
            url: "wss://pir1.example.com".into(),
        }],
        &key,
        &[0x11u8; 32],
    )
    .unwrap();

    let encoded = assertion.encode().unwrap();
    let decoded = HybridOperatorAssertionV2::decode(&encoded).unwrap();
    assert_eq!(decoded, assertion);
    decoded
        .verify_current_for(
            &pid,
            &ed_pk,
            &pq_pk,
            1_750_500_000,
            &DirectoryAssertionRollbackGuardV1::initial(),
        )
        .unwrap();

    // Tampering Ed25519 fails.
    let mut bad_ed = decoded.clone();
    bad_ed.signature_ed25519[0] ^= 1;
    assert!(matches!(
        bad_ed.verify_current_for(
            &pid,
            &ed_pk,
            &pq_pk,
            1_750_500_000,
            &DirectoryAssertionRollbackGuardV1::initial(),
        ),
        Err(DirectoryAssertionErrorV1::BadSignature)
    ));

    // Tampering ML-DSA-65 fails.
    let mut bad_pq = decoded;
    bad_pq.signature_mldsa65[0] ^= 1;
    assert!(matches!(
        bad_pq.verify_current_for(
            &pid,
            &ed_pk,
            &pq_pk,
            1_750_500_000,
            &DirectoryAssertionRollbackGuardV1::initial(),
        ),
        Err(DirectoryAssertionErrorV1::BadSignature)
    ));
}
