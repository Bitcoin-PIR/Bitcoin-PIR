use super::*;
use crate::cli::parse_args_from;
use pir_credit::issuer::REDEEM_RESPONSE_SIGNING_DOMAIN_V1;
use tokio::net::TcpListener;

fn args(extra: &[&str]) -> CliArgs {
    let mut argv = vec!["unified_server".to_owned()];
    argv.extend(extra.iter().map(|s| (*s).to_owned()));
    parse_args_from(argv)
}

fn identity() -> (SigningKey, IdentityCert) {
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let cert = IdentityCert {
        version: IdentityCert::CURRENT_VERSION,
        operator_pubkey: [1u8; 32],
        server_id: "pir-test".to_owned(),
        identity_pubkey: key.verifying_key().to_bytes(),
        valid_from: 0,
        valid_until: 0,
        signature: [2u8; 64],
    };
    (key, cert)
}

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn client(url: &str) -> CreditIssuerClientV1 {
    let (key, cert) = identity();
    CreditIssuerClientV1::new(
        IssuerUrl::parse(url).unwrap(),
        "pir-test".to_owned(),
        key,
        &cert,
        vec![issuer_key().verifying_key()],
    )
}

fn signed_answer(
    nonce: &[u8; REDEEM_NONCE_LEN],
    gas_added: u64,
    sat_value: u64,
    items: u32,
) -> String {
    let preimage = RedeemResponseV1::signing_preimage(nonce, gas_added, sat_value, items);
    let signature = issuer_key().sign(&preimage);
    serde_json::to_string(&RedeemResponseV1 {
        gas_added,
        sat_value,
        items_accepted: items,
        issuer_signature_hex: hex::encode(signature.to_bytes()),
    })
    .unwrap()
}

#[test]
fn issuer_keys_load_from_hex_or_raw_files_and_bad_ones_are_named() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = issuer_key().verifying_key();
    let hex_path = dir.path().join("issuer.hex");
    std::fs::write(&hex_path, format!("{}\n", hex::encode(key.to_bytes()))).unwrap();
    let raw_path = dir.path().join("issuer.raw");
    std::fs::write(&raw_path, key.to_bytes()).unwrap();
    assert_eq!(load_issuer_public_key(&hex_path).unwrap(), key);
    assert_eq!(load_issuer_public_key(&raw_path).unwrap(), key);

    let bad_path = dir.path().join("bad.txt");
    std::fs::write(&bad_path, b"not a key").unwrap();
    let error = load_issuer_public_key(&bad_path).unwrap_err();
    assert!(error.starts_with("credit issuer public key"), "{error}");
    assert!(load_issuer_public_key(&dir.path().join("missing.pub")).is_err());
}

#[test]
fn issuer_url_accepts_https_and_loopback_http_only() {
    let url = IssuerUrl::parse("https://issuer.example/").unwrap();
    assert_eq!(url.port, 443);
    assert_eq!(url.prefix, "");
    assert_eq!(url.display(), "https://issuer.example");
    assert_eq!(url.host_header(), "issuer.example");
    let url = IssuerUrl::parse("https://issuer.example:8443/issuer/").unwrap();
    assert_eq!(url.port, 8443);
    assert_eq!(url.prefix, "/issuer");
    assert_eq!(url.display(), "https://issuer.example:8443/issuer");
    assert_eq!(url.host_header(), "issuer.example:8443");
    assert!(IssuerUrl::parse("http://127.0.0.1:8085").is_ok());
    assert!(IssuerUrl::parse("http://issuer.example").is_err());
    assert!(IssuerUrl::parse("ws://issuer.example").is_err());
    assert!(IssuerUrl::parse("https://").is_err());
    assert!(IssuerUrl::parse("https://issuer.example:x").is_err());
    assert!(IssuerUrl::parse("https://issuer.example/v1?x=1").is_err());
}

#[test]
fn presentations_are_checked_structurally() {
    assert!(validate_presentation(CREDIT_PRESENT_KIND_CASHU, b"cashuB").is_ok());
    assert!(validate_presentation(0, &[1]).is_err());
    assert!(validate_presentation(2, &[1]).is_err());
    assert!(validate_presentation(CREDIT_PRESENT_KIND_CASHU, &[]).is_err());
    assert!(validate_presentation(
        CREDIT_PRESENT_KIND_CASHU,
        &vec![0u8; MAX_CREDIT_PRESENT_PAYLOAD_LEN + 1]
    )
    .is_err());
}

#[test]
fn from_cli_needs_url_key_and_identity_together() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("issuer.pub");
    std::fs::write(
        &key_path,
        hex::encode(issuer_key().verifying_key().to_bytes()),
    )
    .unwrap();
    let key_arg = key_path.to_string_lossy().into_owned();
    assert!(CreditsV1::from_cli(&args(&[]), Some(identity()))
        .unwrap()
        .is_none());
    assert!(CreditsV1::from_cli(&args(&["--require-credits"]), Some(identity())).is_err());
    assert!(CreditsV1::from_cli(
        &args(&["--credit-issuer-url", "https://issuer.example"]),
        Some(identity())
    )
    .is_err());
    assert!(CreditsV1::from_cli(
        &args(&[
            "--credit-issuer-url",
            "https://issuer.example",
            "--credit-issuer-pubkey",
            &key_arg
        ]),
        None
    )
    .is_err());
    let credits = CreditsV1::from_cli(
        &args(&[
            "--credit-issuer-url",
            "https://issuer.example",
            "--credit-issuer-pubkey",
            &key_arg,
            "--require-credits",
        ]),
        Some(identity()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        credits.issuer.server_id, "pir-test",
        "defaults to the certificate's server id"
    );
    assert_eq!(
            credits.startup_log_line(),
            "Credits: issuer=https://issuer.example server_id=pir-test (1 issuer key(s) pinned); what each backend charges is the access policy below"
        );
    let credits = CreditsV1::from_cli(
        &args(&[
            "--credit-issuer-url",
            "https://issuer.example",
            "--credit-issuer-pubkey",
            &key_arg,
            "--credit-server-id",
            "pir9",
        ]),
        Some(identity()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(credits.issuer.server_id, "pir9");
}

#[test]
fn redeem_requests_are_signed_by_the_identity_key() {
    let c = client("https://issuer.example");
    let nonce = [4u8; REDEEM_NONCE_LEN];
    let request = c.build_redeem_request(&nonce, 1_800_000_000, &[(2, vec![0xaa, 0xbb])]);
    assert_eq!(request.server_id, "pir-test");
    assert_eq!(request.nonce_hex, hex::encode(nonce));
    assert_eq!(request.items.len(), 1);
    assert_eq!(request.items[0].payload_hex, "aabb");
    assert_eq!(
        hex::decode(&request.identity_cert_hex).unwrap(),
        identity().1.encode()
    );
    let preimage =
        RedeemRequestV1::signing_preimage("pir-test", &nonce, 1_800_000_000, &[(2, &[0xaa, 0xbb])]);
    let signature = Signature::from_slice(&hex::decode(&request.signature_hex).unwrap()).unwrap();
    identity()
        .0
        .verifying_key()
        .verify(&preimage, &signature)
        .unwrap();
}

#[test]
fn redeem_answers_must_carry_a_pinned_signature_over_this_nonce() {
    let c = client("https://issuer.example");
    let nonce = [5u8; REDEEM_NONCE_LEN];
    let ok = HttpResponse {
        status: 200,
        body: signed_answer(&nonce, 72_000, 10, 1).into_bytes(),
    };
    let answer = c.verify_redeem_response(&nonce, &ok).unwrap();
    assert_eq!(
        (answer.gas_added, answer.sat_value, answer.items_accepted),
        (72_000, 10, 1)
    );
    // Another nonce: replayed answer.
    assert!(c
        .verify_redeem_response(&[6u8; REDEEM_NONCE_LEN], &ok)
        .is_err());
    // Tampered gas.
    let mut tampered: RedeemResponseV1 = serde_json::from_slice(&ok.body).unwrap();
    tampered.gas_added = 720_000;
    let tampered = HttpResponse {
        status: 200,
        body: serde_json::to_vec(&tampered).unwrap(),
    };
    assert!(c.verify_redeem_response(&nonce, &tampered).is_err());
    // Signed by an unknown key.
    let preimage = RedeemResponseV1::signing_preimage(&nonce, 72_000, 10, 1);
    let foreign = SigningKey::from_bytes(&[8u8; 32]).sign(&preimage);
    let foreign = HttpResponse {
        status: 200,
        body: serde_json::to_vec(&RedeemResponseV1 {
            gas_added: 72_000,
            sat_value: 10,
            items_accepted: 1,
            issuer_signature_hex: hex::encode(foreign.to_bytes()),
        })
        .unwrap(),
    };
    assert!(c.verify_redeem_response(&nonce, &foreign).is_err());
    // Issuer refusals surface their code and message.
    let refused = HttpResponse {
        status: 402,
        body: br#"{"error":"double_spend","message":"tag already seen"}"#.to_vec(),
    };
    assert_eq!(
        c.verify_redeem_response(&nonce, &refused).unwrap_err(),
        "issuer refused: double_spend: tag already seen"
    );
    let opaque = HttpResponse {
        status: 503,
        body: b"<html>".to_vec(),
    };
    assert_eq!(
        c.verify_redeem_response(&nonce, &opaque).unwrap_err(),
        "issuer error: HTTP 503"
    );
    assert!(REDEEM_RESPONSE_SIGNING_DOMAIN_V1.starts_with(b"BPIR-CREDIT-REDEEM-RESPONSE"));
}

#[test]
fn http_responses_parse_content_length_and_chunked_bodies() {
    let r = parse_http_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\ncontent-length: 5\r\n\r\nhelloEXTRA",
    )
    .unwrap();
    assert_eq!(
        r,
        HttpResponse {
            status: 200,
            body: b"hello".to_vec()
        }
    );
    let r = parse_http_response(b"HTTP/1.1 402 Payment Required\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext\r\nde\r\n0\r\n\r\n").unwrap();
    assert_eq!(
        r,
        HttpResponse {
            status: 402,
            body: b"abcde".to_vec()
        }
    );
    let r = parse_http_response(b"HTTP/1.0 204 No Content\r\n\r\n").unwrap();
    assert_eq!(
        r,
        HttpResponse {
            status: 204,
            body: Vec::new()
        }
    );
    assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
    assert!(parse_http_response(b"garbage").is_err());
    assert!(parse_http_response(b"SPDY 200\r\n\r\n").is_err());
    assert!(
        parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
            .is_err()
    );
}

#[tokio::test]
async fn redeem_round_trips_through_a_fake_issuer_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let identity_pubkey = identity().0.verifying_key();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = socket.read(&mut chunk).await.unwrap();
            raw.extend_from_slice(&chunk[..n]);
            let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&raw[..end]).to_string();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            if raw.len() >= end + 4 + length {
                assert!(head.starts_with("POST /issuer/v2/redeem HTTP/1.1\r\n"));
                assert!(head.contains("Host: 127.0.0.1:"));
                let request: RedeemRequestV1 =
                    serde_json::from_slice(&raw[end + 4..end + 4 + length]).unwrap();
                // The fake issuer checks the server's signature the real one will check.
                let nonce: [u8; REDEEM_NONCE_LEN] =
                    hex::decode(&request.nonce_hex).unwrap().try_into().unwrap();
                let items: Vec<(u8, Vec<u8>)> = request
                    .items
                    .iter()
                    .map(|i| (i.kind, hex::decode(&i.payload_hex).unwrap()))
                    .collect();
                let borrowed: Vec<(u8, &[u8])> =
                    items.iter().map(|(k, p)| (*k, p.as_slice())).collect();
                let preimage = RedeemRequestV1::signing_preimage(
                    &request.server_id,
                    &nonce,
                    request.unix_time,
                    &borrowed,
                );
                let signature =
                    Signature::from_slice(&hex::decode(&request.signature_hex).unwrap()).unwrap();
                identity_pubkey.verify(&preimage, &signature).unwrap();
                assert_eq!(request.server_id, "pir-test");
                assert_eq!(items, vec![(2u8, vec![0xaa, 0xbb, 0xcc])]);
                let body = signed_answer(&nonce, 144_000, 20, 1);
                let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
                return;
            }
        }
    });
    let c = client(&format!("http://127.0.0.1:{port}/issuer"));
    let answer = c.redeem(&[(2, vec![0xaa, 0xbb, 0xcc])]).await.unwrap();
    assert_eq!(answer.gas_added, 144_000);
    assert_eq!(answer.sat_value, 20);
    server.await.unwrap();
}

#[tokio::test]
async fn issuer_refusals_and_dead_issuers_are_reported_not_credited() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut chunk = [0u8; 4096];
        let _ = socket.read(&mut chunk).await.unwrap();
        let body = r#"{"error":"token_rejected","message":"already spent"}"#;
        let response = format!(
                "HTTP/1.1 402 Payment Required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let c = client(&format!("http://127.0.0.1:{port}"));
    assert_eq!(
        c.redeem(&[(1, vec![1])]).await.unwrap_err(),
        "issuer refused: token_rejected: already spent"
    );
    server.await.unwrap();
    // Nothing listens any more: transport failure after the retry.
    let error = c.redeem(&[(1, vec![1])]).await.unwrap_err();
    assert!(
        error.starts_with("issuer unreachable: connect 127.0.0.1:"),
        "{error}"
    );
}
