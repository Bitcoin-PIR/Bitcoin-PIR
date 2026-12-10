use super::*;

#[test]
fn hybrid_identity_bundle_roundtrip_and_dual_algorithm_enforcement() {
    let op_sk = HybridSigningKey::from_seed(&[0x11u8; HYBRID_SEED_LEN]);
    let srv_sk = HybridSigningKey::from_seed(&[0x22u8; HYBRID_SEED_LEN]);

    let cert = sign_identity_cert_v2(
        &op_sk,
        "pir1-pq",
        srv_sk.verifying_key(),
        1_700_000_000,
        1_900_000_000,
    )
    .unwrap();
    let manifest = sign_channel_manifest_v2(
        &srv_sk,
        "pir1-pq",
        [0x33u8; 32],
        [0x44u8; MLKEM768_EK_LEN],
        [0x55u8; 32],
        "deadbeef",
        vec![[0x66u8; 32]],
        1_750_000_000,
    )
    .unwrap();

    let bundle = AnnouncementBundleV2 {
        cert: cert.clone(),
        manifest: manifest.clone(),
    };
    let encoded = bundle.encode();
    let decoded = AnnouncementBundleV2::decode(&encoded).unwrap();
    decoded.cert.verify().unwrap();
    decoded.cert.check_validity(1_750_000_000).unwrap();
    decoded.verify_chain().unwrap();
    assert_eq!(decoded, bundle);

    // Tampering Ed25519 signature alone must fail even when ML-DSA-65 is intact.
    let mut bad_ed = bundle.clone();
    bad_ed.cert.ed25519_sig[0] ^= 0x01;
    assert_eq!(bad_ed.cert.verify(), Err(IdentityError::BadSignature));

    // Tampering ML-DSA-65 signature alone must fail even when Ed25519 is intact.
    let mut bad_pq = bundle.clone();
    bad_pq.cert.mldsa65_sig[10] ^= 0x01;
    assert_eq!(bad_pq.cert.verify(), Err(IdentityError::BadSignature));

    // Tampering bound channel_kem_ek breaks manifest verification.
    let mut bad_kem = bundle.clone();
    bad_kem.manifest.channel_kem_ek[0] ^= 0x01;
    assert_eq!(bad_kem.verify_chain(), Err(IdentityError::BadSignature));

    // Mismatched server_id fails chain verification.
    let mut bad_sid = bundle;
    bad_sid.manifest.server_id = "pir2".into();
    let bad_sid_manifest = sign_channel_manifest_v2(
        &srv_sk,
        "pir2",
        [0x33u8; 32],
        [0x44u8; MLKEM768_EK_LEN],
        [0x55u8; 32],
        "deadbeef",
        vec![[0x66u8; 32]],
        1_750_000_000,
    )
    .unwrap();
    bad_sid.manifest = bad_sid_manifest;
    assert_eq!(bad_sid.verify_chain(), Err(IdentityError::BadSignature));
}
