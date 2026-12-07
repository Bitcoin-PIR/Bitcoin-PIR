use super::*;
use ed25519_dalek::SigningKey;

fn fake_sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn identity_cert_sign_then_verify_ok() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(
        &op_sk,
        "pir1",
        id_sk.verifying_key().to_bytes(),
        1_700_000_000,
        1_800_000_000,
    );
    cert.verify().expect("honest cert must verify");
}

#[test]
fn identity_cert_tampered_server_id_fails() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let mut cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    cert.server_id = "pir2".into(); // attacker re-targets
    assert!(matches!(cert.verify(), Err(IdentityError::BadSignature)));
}

#[test]
fn identity_cert_tampered_identity_pub_fails() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let mut cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    cert.identity_pubkey = fake_sk(0x33).verifying_key().to_bytes();
    assert!(matches!(cert.verify(), Err(IdentityError::BadSignature)));
}

#[test]
fn identity_cert_wrong_operator_pubkey_fails() {
    let op_sk = fake_sk(0x11);
    let attacker_sk = fake_sk(0x99);
    let id_sk = fake_sk(0x22);
    let mut cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    // Attacker swaps the bound operator_pubkey — preimage diverges
    // and the signature (still made by op_sk) no longer matches.
    cert.operator_pubkey = attacker_sk.verifying_key().to_bytes();
    assert!(matches!(cert.verify(), Err(IdentityError::BadSignature)));
}

#[test]
fn identity_cert_roundtrip_encode_decode() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(
        &op_sk,
        "pir1.example.org",
        id_sk.verifying_key().to_bytes(),
        42,
        1_800_000_000,
    );
    let bytes = cert.encode();
    let parsed = IdentityCert::decode(&bytes).expect("roundtrip decode");
    assert_eq!(cert, parsed);
    parsed.verify().expect("parsed cert verifies");
}

#[test]
fn identity_cert_trailing_bytes_rejected() {
    let op_sk = fake_sk(0x11);
    let cert = sign_identity_cert(
        &op_sk,
        "pir1",
        fake_sk(0x22).verifying_key().to_bytes(),
        0,
        0,
    );
    let mut bytes = cert.encode();
    bytes.push(0xff);
    assert!(matches!(
        IdentityCert::decode(&bytes),
        Err(IdentityError::TrailingBytes(_))
    ));
}

#[test]
fn identity_cert_unknown_version_rejected() {
    let op_sk = fake_sk(0x11);
    let cert = sign_identity_cert(
        &op_sk,
        "pir1",
        fake_sk(0x22).verifying_key().to_bytes(),
        0,
        0,
    );
    let mut bytes = cert.encode();
    bytes[0] = 99; // mangle version
    assert!(matches!(
        IdentityCert::decode(&bytes),
        Err(IdentityError::UnknownVersion { .. })
    ));
}

#[test]
fn identity_cert_validity_window_checks() {
    let op_sk = fake_sk(0x11);
    let cert = sign_identity_cert(
        &op_sk,
        "pir1",
        fake_sk(0x22).verifying_key().to_bytes(),
        100,
        200,
    );
    assert!(cert.check_validity(50).is_err()); // before
    assert!(cert.check_validity(150).is_ok()); // inside
    assert!(cert.check_validity(250).is_err()); // after

    // valid_until == 0 → indefinite upper bound
    let cert2 = sign_identity_cert(
        &op_sk,
        "pir1",
        fake_sk(0x22).verifying_key().to_bytes(),
        100,
        0,
    );
    assert!(cert2.check_validity(50).is_err()); // still has lower bound
    assert!(cert2.check_validity(1_000_000_000).is_ok()); // indefinite up
}

#[test]
fn channel_manifest_sign_then_verify_ok() {
    let id_sk = fake_sk(0x22);
    let manifest = sign_channel_manifest(
        &id_sk,
        "pir1",
        [0xCCu8; 32],
        [0xAAu8; 32],
        "abc1234",
        vec![[0x11u8; 32], [0x22u8; 32]],
        1_700_000_000,
    );
    manifest.verify().expect("honest manifest must verify");
}

#[test]
fn channel_manifest_tampered_channel_pub_fails() {
    let id_sk = fake_sk(0x22);
    let mut m = sign_channel_manifest(&id_sk, "pir1", [0xCCu8; 32], [0xAAu8; 32], "abc", vec![], 0);
    m.channel_pub = [0xDDu8; 32];
    assert!(matches!(m.verify(), Err(IdentityError::BadSignature)));
}

#[test]
fn channel_manifest_tampered_binary_sha_fails() {
    let id_sk = fake_sk(0x22);
    let mut m = sign_channel_manifest(&id_sk, "pir1", [0xCCu8; 32], [0xAAu8; 32], "abc", vec![], 0);
    m.binary_sha256 = [0xBBu8; 32];
    assert!(matches!(m.verify(), Err(IdentityError::BadSignature)));
}

#[test]
fn channel_manifest_roundtrip_with_empty_roots() {
    let id_sk = fake_sk(0x22);
    let m = sign_channel_manifest(
        &id_sk,
        "pir1",
        [0x55u8; 32],
        [0x66u8; 32],
        "deadbeef",
        vec![],
        1_700_000_001,
    );
    let bytes = m.encode();
    let parsed = ChannelManifest::decode(&bytes).unwrap();
    assert_eq!(m, parsed);
    parsed.verify().unwrap();
}

#[test]
fn channel_manifest_roundtrip_with_max_roots() {
    let id_sk = fake_sk(0x22);
    let roots = (0..MAX_MANIFEST_ROOTS).map(|i| [i as u8; 32]).collect();
    let m = sign_channel_manifest(&id_sk, "pir1", [0u8; 32], [0u8; 32], "v1", roots, 0);
    let bytes = m.encode();
    let parsed = ChannelManifest::decode(&bytes).unwrap();
    assert_eq!(m, parsed);
    parsed.verify().unwrap();
}

#[test]
fn channel_manifest_too_many_roots_rejected_on_decode() {
    // Craft a malicious blob claiming 200 roots — must reject.
    let id_sk = fake_sk(0x22);
    let m = sign_channel_manifest(&id_sk, "pir1", [0u8; 32], [0u8; 32], "v1", vec![], 0);
    let mut bytes = m.encode();
    // Find the n_roots byte position: header is 2 + 32 + 2 + |server_id|
    // + 32 + 32 + 2 + |git_rev| = 2 + 32 + 2 + 4 + 32 + 32 + 2 + 2 = 108
    let nroots_offset =
        2 + ED25519_PUBKEY_LEN + 2 + "pir1".len() + X25519_PUBKEY_LEN + HASH_LEN + 2 + "v1".len();
    bytes[nroots_offset] = 200;
    assert!(matches!(
        ChannelManifest::decode(&bytes),
        Err(IdentityError::TooManyManifestRoots(200)) | Err(IdentityError::Truncated(_))
    ));
}

#[test]
fn announcement_bundle_chain_check_ok() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    let manifest = sign_channel_manifest(
        &id_sk,
        "pir1",
        [0xCCu8; 32],
        [0xAAu8; 32],
        "abc",
        vec![],
        1_700_000_000,
    );
    let bundle = AnnouncementBundle { cert, manifest };
    bundle.verify_chain().expect("matching chain must verify");
}

#[test]
fn announcement_bundle_server_id_mismatch_fails() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 0, 0);
    // Attacker takes a valid cert for pir1 but pairs it with a
    // manifest claiming server_id = "pir2". Even though both
    // signatures verify in isolation, the chain cross-check
    // catches the mismatch.
    let manifest = sign_channel_manifest(
        &id_sk,
        "pir2", // ≠ cert.server_id
        [0xCCu8; 32],
        [0xAAu8; 32],
        "abc",
        vec![],
        0,
    );
    let bundle = AnnouncementBundle { cert, manifest };
    assert!(matches!(
        bundle.verify_chain(),
        Err(IdentityError::BadSignature)
    ));
}

#[test]
fn announcement_bundle_identity_pub_mismatch_fails() {
    let op_sk = fake_sk(0x11);
    let id_sk_a = fake_sk(0x22);
    let id_sk_b = fake_sk(0x33);
    // cert endorses id_sk_a, but manifest is signed by id_sk_b.
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk_a.verifying_key().to_bytes(), 0, 0);
    let manifest = sign_channel_manifest(&id_sk_b, "pir1", [0u8; 32], [0u8; 32], "v", vec![], 0);
    let bundle = AnnouncementBundle { cert, manifest };
    assert!(matches!(
        bundle.verify_chain(),
        Err(IdentityError::BadSignature)
    ));
}

#[test]
fn announcement_bundle_encode_decode_roundtrip() {
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(
        &op_sk,
        "pir1",
        id_sk.verifying_key().to_bytes(),
        42,
        1_800_000_000,
    );
    let manifest = sign_channel_manifest(
        &id_sk,
        "pir1",
        [0xCCu8; 32],
        [0xAAu8; 32],
        "abc",
        vec![[0x11u8; 32]],
        1_700_000_000,
    );
    let bundle = AnnouncementBundle { cert, manifest };
    let bytes = bundle.encode();
    let parsed = AnnouncementBundle::decode(&bytes).unwrap();
    assert_eq!(bundle, parsed);
    parsed.verify_chain().unwrap();
}
