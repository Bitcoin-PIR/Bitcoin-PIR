use super::*;
use ed25519_dalek::SigningKey;
use pir_identity::sign_identity_cert;
use tempfile::tempdir;

fn fake_sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn load_identity_cert_verifies_signature() {
    let dir = tempdir().unwrap();
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    let path = dir.path().join("identity.cert");
    fs::write(&path, cert.encode()).unwrap();
    let loaded = load_identity_cert(&path).unwrap();
    assert_eq!(loaded.operator_pubkey, op_sk.verifying_key().to_bytes());
    assert_eq!(loaded.server_id, "pir1");
}

#[test]
fn load_identity_cert_rejects_tampered_blob() {
    let dir = tempdir().unwrap();
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    let path = dir.path().join("identity.cert");
    let mut bytes = cert.encode();
    // Flip a byte in the server_id field — preimage diverges.
    let server_id_start = 2 + 32 + 2; // version + type + operator_pub + len
    bytes[server_id_start] ^= 0x01;
    fs::write(&path, &bytes).unwrap();
    let err = load_identity_cert(&path).unwrap_err();
    assert!(matches!(err, IdentityLoadError::CertSignatureInvalid(_)));
}

#[test]
fn build_bundle_with_matching_key_and_cert_succeeds() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    let identity = build_announcement_bundle(
        &id_sk,
        cert,
        "pir1",
        [0xCCu8; 32],
        [0xAAu8; 32],
        "abc",
        vec![],
        1_700_000_000,
    )
    .unwrap();
    // Encoded bundle round-trips and verifies end-to-end.
    let parsed = pir_identity::AnnouncementBundle::decode(&identity.encoded_bundle).unwrap();
    parsed.cert.verify().unwrap();
    parsed.verify_chain().unwrap();
    assert_eq!(parsed.cert.server_id, "pir1");
    assert_eq!(parsed.manifest.channel_pub, [0xCCu8; 32]);
    assert_eq!(parsed.manifest.binary_sha256, [0xAAu8; 32]);
    assert_eq!(parsed.manifest.issued_at, 1_700_000_000);
}

#[test]
fn build_bundle_rejects_mismatched_identity_key() {
    let op_sk = fake_sk(0x11);
    let id_sk_on_disk = fake_sk(0x22);
    let id_sk_in_cert = fake_sk(0x33); // different!
    let cert = sign_identity_cert(
        &op_sk,
        "pir1",
        id_sk_in_cert.verifying_key().to_bytes(),
        0,
        0,
    );
    let err = build_announcement_bundle(
        &id_sk_on_disk,
        cert,
        "pir1",
        [0u8; 32],
        [0u8; 32],
        "v",
        vec![],
        0,
    )
    .unwrap_err();
    assert!(matches!(err, IdentityLoadError::PubkeyMismatch { .. }));
}

#[test]
fn build_bundle_rejects_server_id_mismatch() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    // Server is started with server_id = "pir2" but cert says "pir1".
    let err = build_announcement_bundle(&id_sk, cert, "pir2", [0u8; 32], [0u8; 32], "v", vec![], 0)
        .unwrap_err();
    assert!(matches!(err, IdentityLoadError::PubkeyMismatch { .. }));
}
