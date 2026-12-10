use super::*;
use async_trait::async_trait;
use pir_core::attest::SEV_SNP_REPORT_DATA_OFFSET;
use std::sync::Mutex;

/// Test transport that returns a canned reply and records the request.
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
        // Strip the outer length prefix (server's reply doesn't include it
        // by the time we reach the trait method — see the doc on
        // PirTransport::roundtrip).
        Ok(self.reply.clone())
    }
    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }
    fn url(&self) -> &str {
        "mock://test"
    }
}

/// Build the wire bytes of a RESP_ATTEST message body (after the
/// 4-byte outer length prefix would be stripped by transport.roundtrip).
/// Mirrors `pir_runtime_core::protocol::encode_attest_result` (V3 —
/// V2 layout + trailing ark_pem/ask_pem/vcek_pem extension).
fn build_response_payload(r: &AttestResponse) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(RESP_ATTEST);
    payload.extend_from_slice(&(r.sev_snp_report.len() as u32).to_le_bytes());
    payload.extend_from_slice(&r.sev_snp_report);
    payload.push(r.manifest_roots.len() as u8);
    for root in &r.manifest_roots {
        payload.extend_from_slice(root);
    }
    payload.extend_from_slice(&r.binary_sha256);
    payload.extend_from_slice(&r.server_static_pub);
    let g = r.git_rev.as_bytes();
    payload.extend_from_slice(&(g.len() as u16).to_le_bytes());
    payload.extend_from_slice(g);
    for blob in [&r.ark_pem, &r.ask_pem, &r.vcek_pem] {
        payload.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        payload.extend_from_slice(blob);
    }
    payload
}

#[tokio::test]
async fn no_sev_host_returns_no_sev_status() {
    let nonce = [0x42u8; 32];
    let resp = AttestResponse {
        sev_snp_report: Vec::new(), // empty → NoSevHost
        manifest_roots: vec![[0xAAu8; 32]],
        binary_sha256: [0xBBu8; 32],
        server_static_pub: [0u8; 32],
        git_rev: "abc".into(),
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest(&mut mock, nonce).await.unwrap();
    assert_eq!(v.sev_status, SevStatus::NoSevHost);
    assert_eq!(v.nonce, nonce);
    assert_eq!(v.response.git_rev, "abc");
    // Sanity-check the request is REQ_ATTEST + 32-byte nonce
    let req = mock.last_request.lock().unwrap().clone();
    assert_eq!(req.len(), 4 + 1 + 32);
    assert_eq!(req[4], REQ_ATTEST);
    assert_eq!(&req[5..37], &nonce);
}

#[tokio::test]
async fn matching_sev_report_returns_match() {
    let nonce = [0x10u8; 32];
    let manifest_roots = vec![[0xAAu8; 32], [0xBBu8; 32]];
    let binary_sha256 = [0xCCu8; 32];
    let server_static_pub = [0xEEu8; 32];
    let git_rev = "deadbeef".to_string();

    // Construct a SEV report blob whose REPORT_DATA field at offset 0x50
    // contains the expected V2 preimage hash.
    let expected = build_report_data(
        nonce,
        &manifest_roots,
        binary_sha256,
        server_static_pub,
        &git_rev,
    );
    let mut sev_blob = vec![0xFFu8; 1184];
    sev_blob[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(&expected);

    let resp = AttestResponse {
        sev_snp_report: sev_blob,
        manifest_roots,
        binary_sha256,
        server_static_pub,
        git_rev,
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest(&mut mock, nonce).await.unwrap();
    assert_eq!(v.sev_status, SevStatus::ReportDataMatch);
}

#[tokio::test]
async fn lying_server_returns_mismatch() {
    let nonce = [0x10u8; 32];

    // Report claims binary_sha256 = [0xCCu8; 32] but the embedded
    // REPORT_DATA was computed with a different binary hash — server
    // is lying.
    let claimed_binary = [0xCCu8; 32];
    let actual_binary = [0xDDu8; 32];
    let manifest_roots = vec![[0xAAu8; 32]];
    let server_static_pub = [0u8; 32];
    let git_rev = "v1".to_string();
    let dishonest_preimage = build_report_data(
        nonce,
        &manifest_roots,
        actual_binary,
        server_static_pub,
        &git_rev,
    );

    let mut sev_blob = vec![0u8; 1184];
    sev_blob[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(&dishonest_preimage);

    let resp = AttestResponse {
        sev_snp_report: sev_blob,
        manifest_roots,
        binary_sha256: claimed_binary, // ≠ actual_binary used in REPORT_DATA
        server_static_pub,
        git_rev,
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest(&mut mock, nonce).await.unwrap();
    assert_eq!(v.sev_status, SevStatus::ReportDataMismatch);
}

#[tokio::test]
async fn substituted_pubkey_returns_mismatch() {
    // The whole point of binding server_static_pub: a MITM (e.g.
    // cloudflared) that replaces the pubkey but echoes everything
    // else faithfully must trip the binding check.
    let nonce = [0x10u8; 32];
    let manifest_roots = vec![[0xAAu8; 32]];
    let binary_sha256 = [0xCCu8; 32];
    let real_pubkey = [0x11u8; 32];
    let attacker_pubkey = [0x22u8; 32];
    let git_rev = "v1".to_string();

    // Server's chip-signed REPORT_DATA was computed against the
    // real pubkey (this is the only thing the chip can sign — the
    // server can't lie to the chip about its own boot-time key).
    let real_preimage =
        build_report_data(nonce, &manifest_roots, binary_sha256, real_pubkey, &git_rev);
    let mut sev_blob = vec![0u8; 1184];
    sev_blob[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(&real_preimage);

    // But the wire response carries the attacker's pubkey (e.g.
    // cloudflared swapped it). Recomputed preimage diverges.
    let resp = AttestResponse {
        sev_snp_report: sev_blob,
        manifest_roots,
        binary_sha256,
        server_static_pub: attacker_pubkey,
        git_rev,
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest(&mut mock, nonce).await.unwrap();
    assert_eq!(v.sev_status, SevStatus::ReportDataMismatch);
}

#[tokio::test]
async fn truncated_sev_report_returns_malformed() {
    let nonce = [0x10u8; 32];
    let resp = AttestResponse {
        sev_snp_report: vec![0u8; 50], // < 0x50 + 64
        manifest_roots: vec![],
        binary_sha256: [0u8; 32],
        server_static_pub: [0u8; 32],
        git_rev: "x".into(),
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest(&mut mock, nonce).await.unwrap();
    assert_eq!(v.sev_status, SevStatus::MalformedReport);
}

#[tokio::test]
async fn server_error_envelope_propagates_as_pirerror_server() {
    // Server replied with RESP_ERROR (0xff) + msg
    let mut reply = vec![RESP_ERROR];
    reply.extend_from_slice(b"attest unsupported");
    let mut mock = MockTransport {
        reply,
        last_request: Mutex::new(Vec::new()),
    };
    let err = attest(&mut mock, [0u8; 32]).await.unwrap_err();
    match err {
        PirError::ServerError(msg) => assert!(msg.contains("attest unsupported")),
        _ => panic!("expected PirError::ServerError, got {:?}", err),
    }
}

#[tokio::test]
async fn unknown_response_variant_is_decode_error() {
    let mock_reply = vec![0x99]; // not RESP_ATTEST or RESP_ERROR
    let mut mock = MockTransport {
        reply: mock_reply,
        last_request: Mutex::new(Vec::new()),
    };
    let err = attest(&mut mock, [0u8; 32]).await.unwrap_err();
    assert!(matches!(err, PirError::Protocol(_)), "got {:?}", err);
}

#[tokio::test]
async fn attest_with_eph_binding_sends_bound_nonce_on_the_wire() {
    // The function must derive the nonce from (eph_seed, random_32)
    // and put exactly those bytes into REQ_ATTEST. Recompute the
    // expected nonce independently and compare to the wire bytes.
    let eph_seed = [0x77u8; 32];
    let random_32 = [0x88u8; 32];
    let expected_nonce = bound_nonce_for(eph_seed, random_32);

    let resp = AttestResponse {
        sev_snp_report: Vec::new(),
        manifest_roots: vec![],
        binary_sha256: [0u8; 32],
        server_static_pub: [0u8; 32],
        git_rev: "x".into(),
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest_with_eph_binding(&mut mock, eph_seed, random_32)
        .await
        .unwrap();
    assert_eq!(v.nonce, expected_nonce);

    let req = mock.last_request.lock().unwrap().clone();
    assert_eq!(req.len(), 4 + 1 + 32);
    assert_eq!(req[4], REQ_ATTEST);
    assert_eq!(&req[5..37], &expected_nonce);
}

#[tokio::test]
async fn stale_report_against_different_eph_pub_is_rejected() {
    // Threat model: an attacker captured a real SEV report from a
    // prior session bound to eph_seed_A's nonce. They replay it
    // against a client running eph_seed_B. The client's recomputed
    // REPORT_DATA preimage uses nonce_B (committing to client_eph_pub_B);
    // the captured report's REPORT_DATA was computed from nonce_A
    // (committing to client_eph_pub_A) → mismatch.
    let eph_seed_a = [0xAAu8; 32];
    let eph_seed_b = [0xBBu8; 32];
    let random_32 = [0x99u8; 32]; // same random, different eph_seeds
    let nonce_a = bound_nonce_for(eph_seed_a, random_32);
    let nonce_b = bound_nonce_for(eph_seed_b, random_32);
    assert_ne!(nonce_a, nonce_b);

    let manifest_roots = vec![[0u8; 32]];
    let binary_sha256 = [0u8; 32];
    let server_static_pub = [0xEEu8; 32];
    let git_rev = "v1".to_string();

    // The captured report's REPORT_DATA was computed against nonce_A.
    let captured_preimage = build_report_data(
        nonce_a,
        &manifest_roots,
        binary_sha256,
        server_static_pub,
        &git_rev,
    );
    let mut sev_blob = vec![0u8; 1184];
    sev_blob[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(&captured_preimage);

    // Attacker re-serves the captured report verbatim (same SEV
    // bytes + same self-reported fields) — what changes is which
    // eph_seed the *current* client is using.
    let resp = AttestResponse {
        sev_snp_report: sev_blob,
        manifest_roots,
        binary_sha256,
        server_static_pub,
        git_rev,
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    // Current client runs with eph_seed_B → expects REPORT_DATA
    // bound to nonce_B; gets one bound to nonce_A → mismatch.
    let v = attest_with_eph_binding(&mut mock, eph_seed_b, random_32)
        .await
        .unwrap();
    assert_eq!(v.sev_status, SevStatus::ReportDataMismatch);
}

#[tokio::test]
async fn bound_nonce_matches_against_honest_server() {
    // Sanity: honest server signs against the SAME nonce the client
    // derived → ReportDataMatch.
    let eph_seed = [0x55u8; 32];
    let random_32 = [0x66u8; 32];
    let nonce = bound_nonce_for(eph_seed, random_32);

    let manifest_roots = vec![[0x33u8; 32]];
    let binary_sha256 = [0x44u8; 32];
    let server_static_pub = [0xEEu8; 32];
    let git_rev = "main".to_string();
    let preimage = build_report_data(
        nonce,
        &manifest_roots,
        binary_sha256,
        server_static_pub,
        &git_rev,
    );
    let mut sev_blob = vec![0u8; 1184];
    sev_blob[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(&preimage);

    let resp = AttestResponse {
        sev_snp_report: sev_blob,
        manifest_roots,
        binary_sha256,
        server_static_pub,
        git_rev,
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    };
    let mut mock = MockTransport {
        reply: build_response_payload(&resp),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest_with_eph_binding(&mut mock, eph_seed, random_32)
        .await
        .unwrap();
    assert_eq!(v.sev_status, SevStatus::ReportDataMatch);
}

#[tokio::test]
async fn attest_v3_roundtrip_and_tamper_detection() {
    let x_seed = [0x12u8; 32];
    let kem_seed = [0x34u8; 64];
    let random_32 = [0x56u8; 32];
    let nonce = bound_nonce_v2_for(x_seed, kem_seed, random_32);

    let manifest_roots = vec![[0x78u8; 32]];
    let binary_sha256 = [0x9au8; 32];
    let server_static_pub = [0xbcu8; 32];
    let server_static_kem_ek = Box::new([0xdeu8; MLKEM768_EK_LEN]);
    let git_rev = "v3-pq".to_string();

    let preimage = build_report_data_v3(
        nonce,
        &manifest_roots,
        binary_sha256,
        server_static_pub,
        &server_static_kem_ek,
        &git_rev,
    );
    let mut sev_blob = vec![0u8; 1184];
    sev_blob[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(&preimage);

    let mut payload = vec![RESP_ATTEST_V3];
    payload.extend_from_slice(&(sev_blob.len() as u32).to_le_bytes());
    payload.extend_from_slice(&sev_blob);
    payload.push(manifest_roots.len() as u8);
    payload.extend_from_slice(&manifest_roots[0]);
    payload.extend_from_slice(&binary_sha256);
    payload.extend_from_slice(&server_static_pub);
    payload.extend_from_slice(&*server_static_kem_ek);
    payload.extend_from_slice(&(git_rev.len() as u16).to_le_bytes());
    payload.extend_from_slice(git_rev.as_bytes());
    for _ in 0..3 {
        payload.extend_from_slice(&0u32.to_le_bytes());
    }

    let mut mock = MockTransport {
        reply: payload.clone(),
        last_request: Mutex::new(Vec::new()),
    };
    let v = attest_v3_with_eph_binding(&mut mock, x_seed, kem_seed, random_32)
        .await
        .unwrap();
    assert_eq!(v.sev_status, SevStatus::ReportDataMatch);
    assert_eq!(*v.response.server_static_kem_ek, *server_static_kem_ek);

    // Flipping a byte in server_static_kem_ek breaks REPORT_DATA binding.
    let kem_offset = 1 + 4 + sev_blob.len() + 1 + 32 + 32 + 32;
    payload[kem_offset] ^= 0xff;
    let mut bad_mock = MockTransport {
        reply: payload,
        last_request: Mutex::new(Vec::new()),
    };
    let bad = attest_v3_with_eph_binding(&mut bad_mock, x_seed, kem_seed, random_32)
        .await
        .unwrap();
    assert_eq!(bad.sev_status, SevStatus::ReportDataMismatch);
}
