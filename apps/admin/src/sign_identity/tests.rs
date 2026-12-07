use super::*;
use crate::keygen;
use ed25519_dalek::SigningKey;
use pir_identity::IdentityCert;
use tempfile::tempdir;

fn write_op_key(dir: &std::path::Path) -> (PathBuf, SigningKey) {
    let path = dir.join("op.key");
    keygen::run(keygen::KeygenArgs {
        out: Some(path.clone()),
        force: false,
    })
    .unwrap();
    let sk = keygen::read_secret_key(&path).unwrap();
    (path, sk)
}

fn id_pubkey_hex(seed: u8) -> ([u8; 32], String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key().to_bytes();
    (pk, hex::encode(pk))
}

#[test]
fn sign_identity_produces_verifiable_cert() {
    let dir = tempdir().unwrap();
    let (op_key_path, op_sk) = write_op_key(dir.path());
    let (_id_pk, id_pk_hex) = id_pubkey_hex(0x42);
    let cert_path = dir.path().join("pir1.cert");

    run(SignIdentityArgs {
        operator_key_path: op_key_path,
        server_id: "pir1".into(),
        identity_pubkey_hex: id_pk_hex,
        valid_from: 0,
        valid_until: 1_900_000_000,
        out: Some(cert_path.clone()),
    })
    .unwrap();

    let bytes = fs::read(&cert_path).unwrap();
    let cert = IdentityCert::decode(&bytes).unwrap();
    cert.verify().unwrap();
    assert_eq!(cert.operator_pubkey, op_sk.verifying_key().to_bytes());
    assert_eq!(cert.server_id, "pir1");
    assert_eq!(cert.valid_until, 1_900_000_000);
}
