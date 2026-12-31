//! Integration tests for PIR SDK Client.
//!
//! These tests require running PIR servers. By default they hit the public
//! deployment at `wss://weikeng1.bitcoinpir.org` (the same server the
//! production web client uses).
//!
//! Override via environment variables for local runs against
//! `unified_server`:
//!   - `PIR_ONION_URL` (default: public pir1)
//!
//! Run with:
//!   cargo test -p pir-sdk-client --features onion --test integration_test -- --ignored

use pir_sdk::PirError;
use pir_sdk_client::WsConnection;

#[cfg(feature = "onion")]
const DEFAULT_ONION_URL: &str = "wss://weikeng1.bitcoinpir.org";

#[cfg(feature = "onion")]
fn onion_url() -> String {
    std::env::var("PIR_ONION_URL").unwrap_or_else(|_| DEFAULT_ONION_URL.into())
}

// ─── WsConnection Resilience Tests ───────────────────────────────────────

/// End-to-end test that `WsConnection::reconnect` actually yields a working
/// transport — after reconnecting, we send a fresh `REQ_GET_DB_CATALOG_V2`
/// and verify the response parses. The wire-format constants come from
/// `crate::protocol`, which isn't exposed, so we reconstruct the request
/// inline: `[4B len LE][0x16]`.
#[tokio::test]
#[ignore = "requires running PIR servers"]
async fn test_wsconnection_reconnect_roundtrip() {
    let url =
        std::env::var("PIR_ONION_URL").unwrap_or_else(|_| "wss://weikeng1.bitcoinpir.org".into());
    let mut conn = WsConnection::connect(&url).await.expect("connect failed");

    // Baseline: fetch catalog once.
    let req = {
        let mut buf = Vec::with_capacity(5);
        buf.extend_from_slice(&1u32.to_le_bytes()); // len=1 (just variant byte)
        buf.push(0x16); // REQ_GET_DB_CATALOG_V2
        buf
    };
    let resp1 = conn.roundtrip(&req).await.expect("first roundtrip failed");
    assert!(!resp1.is_empty(), "first response empty");
    assert_eq!(resp1[0], 0x16, "expected RESP_DB_CATALOG_V2");

    // Now force a reconnect — drops the existing TCP + WebSocket state
    // and re-handshakes. The new transport should still work.
    conn.reconnect().await.expect("reconnect failed");

    let resp2 = conn
        .roundtrip(&req)
        .await
        .expect("post-reconnect roundtrip failed");
    assert!(!resp2.is_empty(), "post-reconnect response empty");
    assert_eq!(
        resp2[0], 0x16,
        "expected RESP_DB_CATALOG_V2 after reconnect"
    );

    conn.close().await.unwrap();
}

// ─── OnionPIR Integration Tests (require running servers + `onion` feature) ─

#[cfg(feature = "onion")]
mod onion_tests {
    use super::*;
    use pir_sdk::PirClient;
    use pir_sdk_client::OnionClient;

    #[tokio::test]
    #[ignore = "requires running PIR servers"]
    async fn test_onion_client_connect() {
        let mut client = OnionClient::new(&onion_url());

        let result = client.connect().await;
        assert!(result.is_ok(), "Failed to connect: {:?}", result.err());
        assert!(client.is_connected());

        client.disconnect().await.unwrap();
        assert!(!client.is_connected());
    }

    #[tokio::test]
    #[ignore = "requires running PIR servers"]
    async fn test_onion_client_fetch_catalog() {
        let mut client = OnionClient::new(&onion_url());
        client.connect().await.expect("connect failed");

        let catalog = client.fetch_catalog().await.expect("fetch_catalog failed");

        assert!(
            !catalog.databases.is_empty(),
            "catalog should have at least one database"
        );
        let main_db = &catalog.databases[0];
        assert_eq!(main_db.db_id, 0);
        assert!(main_db.index_bins > 0);
        assert!(main_db.chunk_bins > 0);

        println!("Catalog: {:#?}", catalog);

        client.disconnect().await.unwrap();
    }
}

// ─────────────────────────────────────────────────────────────────────────
// REQ_ANNOUNCE — operator-signed identity, end-to-end through unified_server.
//
// This is the only test that drives the production dispatch arm for
// REQ_ANNOUNCE. It connects, sends
// REQ_ANNOUNCE, parses the bundle, runs the in-bundle chain check, then
// operator-pubkey pinning (accept the right key, reject a wrong one).
//
// Unlike the other integration tests it does NOT default to the public
// deployment — pir1 run without --identity-* flags and answer
// "announce not configured". Point it at a locally-booted server:
//
//   # operator workflow (once):
//   bpir-admin keygen --out /tmp/s.key   # -> SERVER_PUB (stdout)
//   bpir-admin keygen --out /tmp/op.key  # -> OPERATOR_PUB (stdout)
//   bpir-admin sign-identity --operator-key-path /tmp/op.key --server-id pir-test \
//       --identity-pubkey-hex <SERVER_PUB> --valid-until <unix-ts> --out /tmp/s.cert
//   # boot (any local checkpoint works — announce is independent of the DB):
//   unified_server --port 8097 --data-dir <ckpt> --serve-queries \
//       --identity-key-path /tmp/s.key --identity-cert-path /tmp/s.cert \
//       --identity-server-id pir-test
//   # run:
//   PIR_ANNOUNCE_URL=ws://127.0.0.1:8097 \
//   PIR_ANNOUNCE_OPERATOR_PUB=<OPERATOR_PUB hex> \
//     cargo test -p pir-sdk-client --test integration_test \
//       test_announce_operator_identity_end_to_end -- --ignored --nocapture
#[tokio::test]
#[ignore = "requires a unified_server booted with --identity-* flags; see PIR_ANNOUNCE_* env vars"]
async fn test_announce_operator_identity_end_to_end() {
    use pir_sdk_client::announce::{announce, announce_with_pinned_operator};

    // Skip gracefully when unconfigured: unlike the other --ignored tests
    // there is no sensible public default (the public servers don't serve
    // announce), so CI runs this as a no-op unless both env vars are set.
    let (url, operator_pub_hex) = match (
        std::env::var("PIR_ANNOUNCE_URL"),
        std::env::var("PIR_ANNOUNCE_OPERATOR_PUB"),
    ) {
        (Ok(u), Ok(p)) => (u, p),
        _ => {
            eprintln!(
                "skipping test_announce_operator_identity_end_to_end: set PIR_ANNOUNCE_URL \
                     + PIR_ANNOUNCE_OPERATOR_PUB (and optionally PIR_ANNOUNCE_SERVER_ID) to run"
            );
            return;
        }
    };
    let operator_pub = parse_pubkey_hex(&operator_pub_hex);

    // 1. Plain announce: the bundle decodes and the in-bundle chain check
    //    (manifest signature + cert/manifest cross-references) passes.
    let mut conn = WsConnection::connect(&url).await.expect("connect");
    let v = announce(&mut conn).await.expect("announce roundtrip");
    assert!(v.chain_verified, "chain check failed: {:?}", v.chain_error);
    // Expected server_id defaults to the local fixture's "pir-test"; override
    // with PIR_ANNOUNCE_SERVER_ID to verify a real deployment (e.g. "pir1").
    let expected_server_id =
        std::env::var("PIR_ANNOUNCE_SERVER_ID").unwrap_or_else(|_| "pir-test".into());
    assert_eq!(v.bundle.cert.server_id, expected_server_id);
    assert_eq!(
        v.bundle.cert.operator_pubkey, operator_pub,
        "cert's operator_pubkey should match the pinned operator"
    );

    // 2. Pinned to the correct operator pubkey → accepted (cert signature
    //    verifies under the pinned key and the chain check holds).
    let v2 = announce_with_pinned_operator(&mut conn, &operator_pub, 0)
        .await
        .expect("pinned announce with the correct operator must succeed");
    assert!(v2.chain_verified);

    // 3. Pinned to a wrong operator pubkey → rejected before trusting anything.
    let wrong = [0u8; 32];
    let err = announce_with_pinned_operator(&mut conn, &wrong, 0)
        .await
        .expect_err("pinned announce with a wrong operator must fail");
    match err {
        PirError::Protocol(m) => assert!(
            m.contains("does not match pinned operator"),
            "unexpected error: {m}"
        ),
        other => panic!("expected Protocol(does not match pinned operator), got {other:?}"),
    }
}

/// Parse a 64-char hex Ed25519 pubkey into 32 bytes (test helper).
fn parse_pubkey_hex(s: &str) -> [u8; 32] {
    let s = s.trim();
    assert_eq!(
        s.len(),
        64,
        "operator pubkey hex must be 64 chars, got {}",
        s.len()
    );
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("invalid hex in operator pubkey");
    }
    out
}
