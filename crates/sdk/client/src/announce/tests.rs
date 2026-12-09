use super::*;
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use pir_identity::{sign_channel_manifest, sign_identity_cert, AnnouncementBundle};
use std::sync::Mutex;

struct MockTransport {
    reply: Vec<u8>,
    last_request: Mutex<Vec<u8>>,
}

#[async_trait]
impl PirTransport for MockTransport {
    async fn send(&mut self, _data: Vec<u8>) -> PirResult<()> {
        Ok(())
    }
    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        Ok(self.reply.clone())
    }
    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        *self.last_request.lock().unwrap() = request.to_vec();
        Ok(self.reply.clone())
    }
    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }
    fn url(&self) -> &str {
        "mock://test"
    }
}

fn fake_sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn build_resp_announce(bundle: &AnnouncementBundle) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(RESP_ANNOUNCE);
    let b = bundle.encode();
    payload.extend_from_slice(&(b.len() as u32).to_le_bytes());
    payload.extend_from_slice(&b);
    payload
}

fn build_bundle() -> AnnouncementBundle {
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
    AnnouncementBundle { cert, manifest }
}

#[tokio::test]
async fn announce_returns_parsed_bundle_with_chain_verified() {
    let bundle = build_bundle();
    let mut mock = MockTransport {
        reply: build_resp_announce(&bundle),
        last_request: Mutex::new(Vec::new()),
    };
    let v = announce(&mut mock).await.unwrap();
    assert!(v.chain_verified);
    assert!(v.chain_error.is_none());
    assert_eq!(v.bundle.cert.server_id, "pir1");
    assert_eq!(v.bundle.manifest.channel_pub, [0xCCu8; 32]);

    // Wire-sanity: REQ_ANNOUNCE has empty body.
    let req = mock.last_request.lock().unwrap().clone();
    assert_eq!(req.len(), 4 + 1);
    assert_eq!(req[4], REQ_ANNOUNCE);
}

#[tokio::test]
async fn announce_chain_mismatch_surfaces_as_chain_verified_false() {
    // Bundle that decodes fine but whose chain check fails.
    let op_sk = fake_sk(0x11);
    let id_sk_a = fake_sk(0x22);
    let id_sk_b = fake_sk(0x33);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk_a.verifying_key().to_bytes(), 0, 0);
    // Manifest signed by a different identity key than the cert
    // endorses → chain check fails. (Each signature in isolation
    // still verifies, but the cross-check catches it.)
    let manifest = sign_channel_manifest(&id_sk_b, "pir1", [0u8; 32], [0u8; 32], "v", vec![], 0);
    let bundle = AnnouncementBundle { cert, manifest };

    let mut mock = MockTransport {
        reply: build_resp_announce(&bundle),
        last_request: Mutex::new(Vec::new()),
    };
    let v = announce(&mut mock).await.unwrap();
    assert!(!v.chain_verified);
    assert!(v.chain_error.is_some());
}

#[tokio::test]
async fn announce_server_error_envelope_propagates() {
    // Server returns RESP_ERROR (e.g. "announce not configured").
    let mut reply = vec![RESP_ERROR];
    let msg = b"announce not configured";
    reply.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    reply.extend_from_slice(msg);
    let mut mock = MockTransport {
        reply,
        last_request: Mutex::new(Vec::new()),
    };
    let err = announce(&mut mock).await.unwrap_err();
    match err {
        PirError::ServerError(m) => assert!(m.contains("not configured")),
        other => panic!("expected ServerError, got {:?}", other),
    }
}

#[tokio::test]
async fn announce_unknown_response_variant_is_decode_error() {
    let mut mock = MockTransport {
        reply: vec![0x42, 0x00, 0x00, 0x00, 0x00],
        last_request: Mutex::new(Vec::new()),
    };
    let err = announce(&mut mock).await.unwrap_err();
    assert!(matches!(err, PirError::Protocol(_)));
}

#[tokio::test]
async fn announce_with_pinned_operator_happy_path() {
    let bundle = build_bundle();
    let pinned = bundle.cert.operator_pubkey;
    let mut mock = MockTransport {
        reply: build_resp_announce(&bundle),
        last_request: Mutex::new(Vec::new()),
    };
    let v = announce_with_pinned_operator(&mut mock, &pinned, 0)
        .await
        .unwrap();
    assert!(v.chain_verified);
}

#[tokio::test]
async fn announce_with_pinned_operator_rejects_wrong_pin() {
    let bundle = build_bundle();
    let wrong_pin = [0u8; 32];
    let mut mock = MockTransport {
        reply: build_resp_announce(&bundle),
        last_request: Mutex::new(Vec::new()),
    };
    let err = announce_with_pinned_operator(&mut mock, &wrong_pin, 0)
        .await
        .unwrap_err();
    match err {
        PirError::Protocol(m) => assert!(m.contains("does not match pinned operator")),
        other => panic!("expected Protocol, got {:?}", other),
    }
}

#[tokio::test]
async fn announce_with_pinned_operator_rejects_expired_cert() {
    // Cert with a tight validity window — query at a time outside
    // the window must fail.
    let op_sk = fake_sk(0x11);
    let id_sk = fake_sk(0x22);
    let cert = sign_identity_cert(&op_sk, "pir1", id_sk.verifying_key().to_bytes(), 100, 200);
    let manifest = sign_channel_manifest(&id_sk, "pir1", [0u8; 32], [0u8; 32], "v", vec![], 150);
    let bundle = AnnouncementBundle { cert, manifest };
    let pinned = bundle.cert.operator_pubkey;
    let mut mock = MockTransport {
        reply: build_resp_announce(&bundle),
        last_request: Mutex::new(Vec::new()),
    };
    let err = announce_with_pinned_operator(&mut mock, &pinned, 999).await;
    match err {
        Err(PirError::Protocol(m)) => assert!(m.contains("outside validity")),
        other => panic!("expected Protocol(outside validity), got {:?}", other),
    }
}

#[test]
fn check_channel_binding_accepts_matching_key() {
    // build_bundle()'s manifest commits channel_pub = [0xCC; 32].
    let v = AnnounceVerification {
        bundle: build_bundle(),
        chain_verified: true,
        chain_error: None,
    };
    v.check_channel_binding(&[0xCCu8; 32])
        .expect("matching channel_pub must pass");
}

#[test]
fn check_channel_binding_rejects_mismatched_key() {
    let v = AnnounceVerification {
        bundle: build_bundle(),
        chain_verified: true,
        chain_error: None,
    };
    let err = v.check_channel_binding(&[0u8; 32]).unwrap_err();
    match err {
        PirError::Protocol(m) => assert!(m.contains("does not match the handshake key")),
        other => panic!("expected Protocol(channel mismatch), got {:?}", other),
    }
}

#[test]
fn check_pinned_operator_accepts_correct_and_rejects_wrong() {
    let bundle = build_bundle();
    let pinned = bundle.cert.operator_pubkey;
    let v = AnnounceVerification {
        bundle,
        chain_verified: true,
        chain_error: None,
    };
    v.check_pinned_operator(&pinned, 0)
        .expect("correct operator pin must pass");
    let err = v.check_pinned_operator(&[0u8; 32], 0).unwrap_err();
    match err {
        PirError::Protocol(m) => assert!(m.contains("does not match pinned operator")),
        other => panic!("expected Protocol(operator mismatch), got {:?}", other),
    }
}

#[test]
fn check_pinned_operator_requires_chain_verified() {
    // Right operator pin, but the in-bundle chain check failed → reject.
    let bundle = build_bundle();
    let pinned = bundle.cert.operator_pubkey;
    let v = AnnounceVerification {
        bundle,
        chain_verified: false,
        chain_error: None,
    };
    let err = v.check_pinned_operator(&pinned, 0).unwrap_err();
    match err {
        PirError::Protocol(m) => assert!(m.contains("chain check failed")),
        other => panic!("expected Protocol(chain check failed), got {:?}", other),
    }
}

#[test]
fn parse_announce_response_ok_runs_chain_check() {
    // The synchronous core used by the WASM `verifyAnnounceResponse`
    // binding (and thus the standalone TS OnionPirWebClient).
    let wire = build_resp_announce(&build_bundle());
    let v = parse_announce_response(&wire).expect("parse ok");
    assert!(v.chain_verified);
    assert_eq!(v.bundle.cert.server_id, "pir1");
}

#[test]
fn parse_announce_response_error_envelope_is_server_error() {
    let mut reply = vec![RESP_ERROR];
    let msg = b"announce not configured";
    reply.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    reply.extend_from_slice(msg);
    match parse_announce_response(&reply).unwrap_err() {
        PirError::ServerError(m) => assert!(m.contains("not configured")),
        other => panic!("expected ServerError, got {:?}", other),
    }
}

#[test]
fn parse_announce_response_empty_is_protocol_error() {
    assert!(matches!(
        parse_announce_response(&[]).unwrap_err(),
        PirError::Protocol(_)
    ));
}

fn verification_with_issued_at_1_7b() -> AnnounceVerification {
    // build_bundle()'s manifest is signed with issued_at = 1_700_000_000.
    AnnounceVerification {
        bundle: build_bundle(),
        chain_verified: true,
        chain_error: None,
    }
}

#[test]
fn check_freshness_accepts_within_window_and_skip_modes() {
    let v = verification_with_issued_at_1_7b();
    v.check_freshness(1_700_000_100, 3600).expect("recent → ok");
    v.check_freshness(0, 1).expect("now=0 skips entirely");
    v.check_freshness(1_900_000_000, 0)
        .expect("max_age=0 skips staleness");
}

#[test]
fn check_freshness_rejects_stale() {
    let v = verification_with_issued_at_1_7b();
    // now is a day after issue, max age 1h → stale.
    match v.check_freshness(1_700_000_000 + 86_400, 3600).unwrap_err() {
        PirError::Protocol(m) => assert!(m.contains("exceeds max age")),
        other => panic!("expected Protocol(stale), got {:?}", other),
    }
}

#[test]
fn check_freshness_rejects_future_dated() {
    let v = verification_with_issued_at_1_7b();
    // now is 1000s before issue (beyond the 300s skew) → future-dated.
    match v.check_freshness(1_700_000_000 - 1000, 0).unwrap_err() {
        PirError::Protocol(m) => assert!(m.contains("in the future")),
        other => panic!("expected Protocol(future), got {:?}", other),
    }
}

#[tokio::test]
async fn announce_v2_hybrid_roundtrip_pin_and_kem_binding() {
    use pir_identity::hybrid::{
        sign_channel_manifest_v2, sign_identity_cert_v2, HybridSigningKey, HYBRID_SEED_LEN,
    };

    let op_sk = HybridSigningKey::from_seed(&[0x11u8; HYBRID_SEED_LEN]);
    let srv_sk = HybridSigningKey::from_seed(&[0x22u8; HYBRID_SEED_LEN]);
    let cert = sign_identity_cert_v2(&op_sk, "pir-pq", srv_sk.verifying_key(), 0, 0).unwrap();
    let kem_ek = [0x44u8; MLKEM768_EK_LEN];
    let manifest = sign_channel_manifest_v2(
        &srv_sk,
        "pir-pq",
        [0x33u8; 32],
        kem_ek,
        [0x55u8; 32],
        "v2rev",
        vec![[0x66u8; 32]],
        1_750_000_000,
    )
    .unwrap();
    let bundle = AnnouncementBundleV2 { cert, manifest };
    let encoded = bundle.encode();

    let mut reply = vec![RESP_ANNOUNCE];
    reply.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
    reply.extend_from_slice(&encoded);

    let mut mock = MockTransport {
        reply,
        last_request: Mutex::new(Vec::new()),
    };
    let v = announce_v2(&mut mock).await.unwrap();
    assert!(v.chain_verified);
    v.check_pinned_operator(&op_sk.verifying_key(), 1_750_000_100)
        .unwrap();
    v.check_channel_binding(&[0x33u8; 32], &kem_ek).unwrap();

    // Wrong KEM encapsulation key must fail binding.
    let mut bad_kem = kem_ek;
    bad_kem[0] ^= 0x01;
    assert!(v.check_channel_binding(&[0x33u8; 32], &bad_kem).is_err());

    // Wrong pinned operator key must fail.
    let other_op = HybridSigningKey::from_seed(&[0x99u8; HYBRID_SEED_LEN]);
    assert!(v
        .check_pinned_operator(&other_op.verifying_key(), 1_750_000_100)
        .is_err());
}
