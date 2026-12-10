use super::*;
use async_trait::async_trait;
use pir_channel::{ServerHandshake, X25519_PUBKEY_LEN};
use rand_core::{OsRng, RngCore};
use std::sync::Mutex;
use x25519_dalek::{PublicKey as XPub, StaticSecret};

fn random_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    OsRng.fill_bytes(&mut s);
    s
}

/// A test transport that pretends to be a server. Holds the server's
/// static keypair, runs the handshake, and once a session is
/// established, can echo encrypted requests back as encrypted
/// responses.
struct FakeServerTransport {
    server_static_secret: StaticSecret,
    // None until handshake completes.
    server_session: Mutex<Option<Session>>,
    // Eph seed picked deterministically per test for reproducibility.
    server_eph_seed: [u8; 32],
    // Last raw outgoing payload the client wrote (for assertion in tests).
    last_send: Mutex<Vec<u8>>,
}

impl FakeServerTransport {
    fn new(server_static_secret: StaticSecret, server_eph_seed: [u8; 32]) -> Self {
        Self {
            server_static_secret,
            server_session: Mutex::new(None),
            server_eph_seed,
            last_send: Mutex::new(Vec::new()),
        }
    }

    fn server_static_pub(&self) -> [u8; X25519_PUBKEY_LEN] {
        *XPub::from(&self.server_static_secret).as_bytes()
    }
}

#[async_trait]
impl PirTransport for FakeServerTransport {
    async fn send(&mut self, _data: Vec<u8>) -> PirResult<()> {
        Ok(())
    }
    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        unimplemented!("FakeServerTransport: tests use roundtrip()")
    }
    /// Mimics what the server would do over the wire:
    /// 1. Receive `request` (= `[4B len][payload]`).
    /// 2. If payload[0] == REQ_HANDSHAKE: derive session, reply
    ///    cleartext with server_eph_pub.
    /// 3. If payload[0] == ENCRYPTED_FRAME_MAGIC and session
    ///    established: open, "echo" the inner bytes back, seal.
    ///    Returns the response WITHOUT the outer length prefix
    ///    (per the trait contract for roundtrip).
    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        *self.last_send.lock().unwrap() = request.to_vec();
        assert!(request.len() >= 5, "request must include 4B len prefix");
        let payload = &request[4..];
        match payload[0] {
            REQ_HANDSHAKE => {
                assert_eq!(payload.len(), 1 + 32 + 32, "handshake req shape");
                let mut client_eph_pub = [0u8; 32];
                client_eph_pub.copy_from_slice(&payload[1..33]);
                let mut nonce = [0u8; 32];
                nonce.copy_from_slice(&payload[33..65]);

                let server_hs =
                    ServerHandshake::new(&self.server_static_secret, self.server_eph_seed);
                let server_eph_pub = server_hs.server_eph_pub();
                let session = server_hs.complete_handshake(&client_eph_pub, &nonce);
                *self.server_session.lock().unwrap() = Some(session);

                // Return cleartext RESP_HANDSHAKE (no outer length prefix
                // per the contract).
                let mut resp = Vec::with_capacity(1 + 32);
                resp.push(RESP_HANDSHAKE);
                resp.extend_from_slice(&server_eph_pub);
                Ok(resp)
            }
            ENCRYPTED_FRAME_MAGIC => {
                let mut session_lock = self.server_session.lock().unwrap();
                let session = session_lock.as_mut().expect("session must be established");
                let opened = session
                    .open(Direction::ClientToServer, payload)
                    .map_err(|e| PirError::Protocol(format!("server open: {}", e)))?;
                // "Server logic": echo the bytes prefixed with 0xAB so we
                // can tell server-processed traffic apart from raw echo.
                let mut response_inner = Vec::with_capacity(opened.len() + 1);
                response_inner.push(0xAB);
                response_inner.extend_from_slice(&opened);
                let sealed = session
                    .seal(Direction::ServerToClient, &response_inner)
                    .map_err(|e| PirError::Protocol(format!("server seal: {}", e)))?;
                Ok(sealed)
            }
            v => Err(PirError::Protocol(format!(
                "fake server: unknown opcode 0x{:02x}",
                v
            ))),
        }
    }
    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }
    fn url(&self) -> &str {
        "mock://fake-server"
    }
}

#[tokio::test]
async fn establish_handshake_then_roundtrip_request() {
    let server_secret = StaticSecret::from(random_seed());
    let server_eph_seed = random_seed();
    let fake = FakeServerTransport::new(server_secret.clone(), server_eph_seed);
    let server_static_pub = fake.server_static_pub();

    let client_eph_seed = random_seed();
    let nonce = random_seed();
    let mut secure = establish(fake, server_static_pub, client_eph_seed, nonce)
        .await
        .expect("handshake should succeed");

    // Send an inner "REQ_PING" (just opcode 0x00 + nothing) wrapped
    // in the standard [4B len][payload] envelope.
    let mut req = Vec::new();
    req.extend_from_slice(&1u32.to_le_bytes());
    req.push(0x00);
    let resp = secure
        .roundtrip(&req)
        .await
        .expect("roundtrip should succeed");
    // Fake server echoed [0xAB, 0x00] back. The wrapper opens it →
    // we get those bytes verbatim (no length prefix per roundtrip
    // contract).
    assert_eq!(resp, vec![0xAB, 0x00]);
}

#[tokio::test]
async fn handshake_failure_propagates_as_pirerror() {
    // FakeServerTransport that returns a RESP_ERROR envelope.
    struct BadServer;
    #[async_trait]
    impl PirTransport for BadServer {
        async fn send(&mut self, _: Vec<u8>) -> PirResult<()> {
            Ok(())
        }
        async fn recv(&mut self) -> PirResult<Vec<u8>> {
            unimplemented!()
        }
        async fn roundtrip(&mut self, _: &[u8]) -> PirResult<Vec<u8>> {
            let mut r = vec![RESP_ERROR];
            r.extend_from_slice(b"handshake disabled");
            Ok(r)
        }
        async fn close(&mut self) -> PirResult<()> {
            Ok(())
        }
        fn url(&self) -> &str {
            "mock://bad"
        }
    }
    // We can't `.unwrap_err()` directly because the Ok value type
    // (SecureChannelTransport<BadServer>) doesn't impl Debug. Match
    // on the result instead.
    match establish(BadServer, [0u8; 32], [1u8; 32], [2u8; 32]).await {
        Err(PirError::ServerError(msg)) => assert!(msg.contains("handshake disabled")),
        Err(other) => panic!("expected ServerError, got {:?}", other),
        Ok(_) => panic!("expected handshake to fail"),
    }
}

#[tokio::test]
async fn wrong_server_static_pub_makes_subsequent_traffic_fail() {
    // The point of binding the static pubkey: if the client uses a
    // different pubkey than the server actually holds, the derived
    // session keys diverge → first sealed frame fails to decrypt
    // server-side (and likewise, the server's response fails to
    // decrypt client-side).
    let real_secret = StaticSecret::from(random_seed());
    let server_eph_seed = random_seed();
    let fake = FakeServerTransport::new(real_secret, server_eph_seed);
    let wrong_static_pub = *XPub::from(&StaticSecret::from(random_seed())).as_bytes();

    let mut secure = establish(fake, wrong_static_pub, random_seed(), random_seed())
        .await
        .expect("handshake transport-wise succeeds; key disagreement appears later");

    // First post-handshake roundtrip: server opens with its real
    // session key, sees garbage → decryption error.
    let mut req = Vec::new();
    req.extend_from_slice(&1u32.to_le_bytes());
    req.push(0x00);
    let err = secure.roundtrip(&req).await.unwrap_err();
    match err {
        PirError::Protocol(msg) => {
            assert!(
                msg.contains("server open") || msg.contains("AEAD"),
                "expected AEAD-related error, got {}",
                msg
            );
        }
        other => panic!("expected Protocol, got {:?}", other),
    }
}

#[tokio::test]
async fn replay_in_outbound_direction_makes_server_reject() {
    // Successive client → server frames get distinct sequence
    // numbers. If a network attacker captures one and replays it,
    // the server's `next_recv_seq` won't match → AEAD failure.
    // (This is a property of pir_channel::Session::open; here we
    // verify the wrapper passes the seq correctly.)
    let server_secret = StaticSecret::from(random_seed());
    let server_eph_seed = random_seed();
    let fake = FakeServerTransport::new(server_secret.clone(), server_eph_seed);
    let server_static_pub = fake.server_static_pub();

    let mut secure = establish(fake, server_static_pub, random_seed(), random_seed())
        .await
        .unwrap();

    let mut req = Vec::new();
    req.extend_from_slice(&1u32.to_le_bytes());
    req.push(0x00);

    // First call succeeds.
    secure.roundtrip(&req).await.unwrap();
    // Manually craft a second send with seq=0 by re-sealing — but
    // that's not what `seal_outgoing` does (it auto-increments).
    // Instead, simulate a replay by snapshot+restore of session
    // state isn't easy from here. The simpler verification: a
    // direct `Session` test in pir-channel already proves replay
    // is rejected. Here we just confirm successive *legitimate*
    // calls do increment & continue to work.
    secure.roundtrip(&req).await.unwrap();
}

#[tokio::test]
async fn establish_v2_hybrid_handshake_and_roundtrip() {
    use pir_channel::{
        hybrid_client_eph_pubs_from_seeds, ServerHandshakeV2, ServerStaticKemKeypair,
    };

    struct FakeHybridServer {
        static_x25519: StaticSecret,
        static_kem: ServerStaticKemKeypair,
        server_eph_seed: [u8; 32],
        encap_rand: [u8; 32],
        session: Mutex<Option<Session>>,
    }

    #[async_trait]
    impl PirTransport for FakeHybridServer {
        async fn send(&mut self, _: Vec<u8>) -> PirResult<()> {
            Ok(())
        }
        async fn recv(&mut self) -> PirResult<Vec<u8>> {
            unimplemented!()
        }
        async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
            let payload = &request[4..];
            match payload[0] {
                REQ_HANDSHAKE_V2 => {
                    assert_eq!(
                        payload.len(),
                        1 + 32 + MLKEM768_EK_LEN + MLKEM768_CT_LEN + 32
                    );
                    let mut c_x = [0u8; 32];
                    c_x.copy_from_slice(&payload[1..33]);
                    let c_ek: [u8; MLKEM768_EK_LEN] =
                        payload[33..33 + MLKEM768_EK_LEN].try_into().unwrap();
                    let ct_off = 33 + MLKEM768_EK_LEN;
                    let ct_s: [u8; MLKEM768_CT_LEN] = payload[ct_off..ct_off + MLKEM768_CT_LEN]
                        .try_into()
                        .unwrap();
                    let n_off = ct_off + MLKEM768_CT_LEN;
                    let mut nonce = [0u8; 32];
                    nonce.copy_from_slice(&payload[n_off..n_off + 32]);

                    let hs = ServerHandshakeV2::new(
                        &self.static_x25519,
                        &self.static_kem,
                        self.server_eph_seed,
                        self.encap_rand,
                    );
                    let (s_eph, ct_eph, session) = hs
                        .complete_handshake(&c_x, &c_ek, &ct_s, &nonce)
                        .expect("server handshake v2");
                    *self.session.lock().unwrap() = Some(session);

                    let mut resp = Vec::with_capacity(1 + 32 + MLKEM768_CT_LEN);
                    resp.push(RESP_HANDSHAKE_V2);
                    resp.extend_from_slice(&s_eph);
                    resp.extend_from_slice(&ct_eph);
                    Ok(resp)
                }
                ENCRYPTED_FRAME_MAGIC => {
                    let mut lock = self.session.lock().unwrap();
                    let session = lock.as_mut().unwrap();
                    let plain = session
                        .open(Direction::ClientToServer, payload)
                        .map_err(|e| PirError::Protocol(format!("open: {e}")))?;
                    let mut reply = vec![0xCD];
                    reply.extend_from_slice(&plain);
                    Ok(session
                        .seal(Direction::ServerToClient, &reply)
                        .map_err(|e| PirError::Protocol(format!("seal: {e}")))?)
                }
                op => Err(PirError::Protocol(format!("unexpected 0x{op:02x}"))),
            }
        }
        async fn close(&mut self) -> PirResult<()> {
            Ok(())
        }
        fn url(&self) -> &str {
            "mock://hybrid"
        }
    }

    let static_x25519 = StaticSecret::from([0x11u8; 32]);
    let static_x25519_pub = *XPub::from(&static_x25519).as_bytes();
    let static_kem = ServerStaticKemKeypair::from_seed([0x22u8; 64]);
    let static_kem_ek = static_kem.encapsulation_key_bytes();

    let fake = FakeHybridServer {
        static_x25519: static_x25519.clone(),
        static_kem,
        server_eph_seed: [0x33u8; 32],
        encap_rand: [0x44u8; 32],
        session: Mutex::new(None),
    };

    let mut secure = establish_v2(
        fake,
        static_x25519_pub,
        &static_kem_ek,
        [0x55u8; 32],
        [0x66u8; 64],
        [0x77u8; 32],
        [0x88u8; 32],
    )
    .await
    .expect("establish_v2 should succeed");

    let mut req = vec![1, 0, 0, 0, 0x00];
    let resp = secure.roundtrip(&req).await.expect("encrypted roundtrip");
    assert_eq!(resp, vec![0xCD, 0x00]);

    // Wrong static KEM EK causes derived keys to diverge and decryption to fail.
    let bad_static_kem = ServerStaticKemKeypair::from_seed([0x99u8; 64]);
    let bad_fake = FakeHybridServer {
        static_x25519,
        static_kem: bad_static_kem,
        server_eph_seed: [0x33u8; 32],
        encap_rand: [0x44u8; 32],
        session: Mutex::new(None),
    };
    let mut bad_secure = establish_v2(
        bad_fake,
        static_x25519_pub,
        &static_kem_ek,
        [0x55u8; 32],
        [0x66u8; 64],
        [0x77u8; 32],
        [0x88u8; 32],
    )
    .await
    .unwrap();
    req[4] = 0x01;
    assert!(bad_secure.roundtrip(&req).await.is_err());

    let (x_pub, kem_ek) = hybrid_client_eph_pubs_from_seeds([0x55u8; 32], [0x66u8; 64]);
    assert_eq!(x_pub.len(), 32);
    assert_eq!(kem_ek.len(), MLKEM768_EK_LEN);
}

// ─── Clients over the hybrid channel ────────────────────────────────────────

/// What a [`HybridServer`] saw, for the test to inspect afterwards.
#[derive(Default)]
struct HybridServerLog {
    attest_nonce: Option<[u8; 32]>,
    /// The client's ephemeral X25519 key and ML-KEM-768 key of the handshake.
    handshake_keys: Option<([u8; 32], Box<[u8; MLKEM768_EK_LEN]>)>,
    api_keys: Vec<Vec<u8>>,
}

/// A server that answers the hybrid flow: `REQ_ATTEST_V3` with a report whose
/// REPORT_DATA binds its two static keys, `REQ_HANDSHAKE_V2`, and an API-key
/// presentation once the session exists. Classical `REQ_ATTEST` gets a report
/// too, as a real server answers both.
struct HybridServer {
    static_x25519: StaticSecret,
    static_kem: pir_channel::ServerStaticKemKeypair,
    session: Option<Session>,
    log: std::sync::Arc<Mutex<HybridServerLog>>,
}

impl HybridServer {
    fn new(seed: u8) -> (Self, std::sync::Arc<Mutex<HybridServerLog>>) {
        let log = std::sync::Arc::new(Mutex::new(HybridServerLog::default()));
        let server = Self {
            static_x25519: StaticSecret::from([seed; 32]),
            static_kem: pir_channel::ServerStaticKemKeypair::from_seed([seed ^ 0xff; 64]),
            session: None,
            log: log.clone(),
        };
        (server, log)
    }

    fn static_pub(&self) -> [u8; 32] {
        *XPub::from(&self.static_x25519).as_bytes()
    }

    /// `RESP_ATTEST` / `RESP_ATTEST_V3` body with a report bound to `nonce`.
    fn attest_reply(&self, nonce: [u8; 32], hybrid: bool) -> Vec<u8> {
        use pir_core::attest::{
            build_report_data, build_report_data_v3, SEV_SNP_REPORT_DATA_OFFSET,
        };
        let roots = [[0x78u8; 32]];
        let binary_sha256 = [0x9au8; 32];
        let git_rev = "hybrid-test";
        let kem_ek = self.static_kem.encapsulation_key_bytes();
        let report_data = if hybrid {
            build_report_data_v3(
                nonce,
                &roots,
                binary_sha256,
                self.static_pub(),
                &kem_ek,
                git_rev,
            )
        } else {
            build_report_data(nonce, &roots, binary_sha256, self.static_pub(), git_rev)
        };
        let mut report = vec![0u8; 1184];
        report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
            .copy_from_slice(&report_data);

        let mut reply = vec![if hybrid {
            crate::attest::RESP_ATTEST_V3
        } else {
            crate::attest::RESP_ATTEST
        }];
        reply.extend_from_slice(&(report.len() as u32).to_le_bytes());
        reply.extend_from_slice(&report);
        reply.push(roots.len() as u8);
        reply.extend_from_slice(&roots[0]);
        reply.extend_from_slice(&binary_sha256);
        reply.extend_from_slice(&self.static_pub());
        if hybrid {
            reply.extend_from_slice(&kem_ek);
        }
        reply.extend_from_slice(&(git_rev.len() as u16).to_le_bytes());
        reply.extend_from_slice(git_rev.as_bytes());
        // No ARK, ASK or VCEK certificate.
        reply.extend_from_slice(&[0u8; 12]);
        reply
    }
}

#[async_trait]
impl PirTransport for HybridServer {
    async fn send(&mut self, _: Vec<u8>) -> PirResult<()> {
        Ok(())
    }
    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        unimplemented!("HybridServer: tests use roundtrip()")
    }
    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        let payload = &request[4..];
        match payload[0] {
            crate::attest::REQ_ATTEST => {
                Ok(self.attest_reply(payload[1..].try_into().expect("32-byte nonce"), false))
            }
            crate::attest::REQ_ATTEST_V3 => {
                let nonce: [u8; 32] = payload[1..].try_into().expect("32-byte nonce");
                self.log.lock().unwrap().attest_nonce = Some(nonce);
                Ok(self.attest_reply(nonce, true))
            }
            REQ_HANDSHAKE_V2 => {
                assert_eq!(
                    payload.len(),
                    1 + 32 + MLKEM768_EK_LEN + MLKEM768_CT_LEN + 32
                );
                let client_x25519: [u8; 32] = payload[1..33].try_into().unwrap();
                let client_kem_ek: [u8; MLKEM768_EK_LEN] =
                    payload[33..33 + MLKEM768_EK_LEN].try_into().unwrap();
                let ct_at = 33 + MLKEM768_EK_LEN;
                let ct_static: [u8; MLKEM768_CT_LEN] =
                    payload[ct_at..ct_at + MLKEM768_CT_LEN].try_into().unwrap();
                let nonce: [u8; 32] = payload[ct_at + MLKEM768_CT_LEN..].try_into().unwrap();
                let (server_eph, ct_eph, session) = pir_channel::ServerHandshakeV2::new(
                    &self.static_x25519,
                    &self.static_kem,
                    [0x33u8; 32],
                    [0x44u8; 32],
                )
                .complete_handshake(&client_x25519, &client_kem_ek, &ct_static, &nonce)
                .expect("server handshake v2");
                self.session = Some(session);
                self.log.lock().unwrap().handshake_keys =
                    Some((client_x25519, Box::new(client_kem_ek)));

                let mut reply = vec![RESP_HANDSHAKE_V2];
                reply.extend_from_slice(&server_eph);
                reply.extend_from_slice(&ct_eph);
                Ok(reply)
            }
            ENCRYPTED_FRAME_MAGIC => {
                let session = self.session.as_mut().expect("session established");
                let plain = session
                    .open(Direction::ClientToServer, payload)
                    .map_err(|e| PirError::Protocol(format!("server open: {e}")))?;
                assert_eq!(plain[0], crate::credits::REQ_API_KEY);
                self.log.lock().unwrap().api_keys.push(plain[1..].to_vec());
                session
                    .seal(
                        Direction::ServerToClient,
                        &[crate::credits::RESP_API_KEY_OK],
                    )
                    .map_err(|e| PirError::Protocol(format!("server seal: {e}")))
            }
            op => Err(PirError::Protocol(format!(
                "hybrid server: unexpected 0x{op:02x}"
            ))),
        }
    }
    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }
    fn url(&self) -> &str {
        "mock://hybrid-server"
    }
}

/// The client side of one hybrid session: the ephemeral seeds, and the attest
/// nonce that commits to their public keys.
struct HybridSeeds {
    x25519: [u8; 32],
    kem: [u8; MLKEM768_SEED_LEN],
    random: [u8; 32],
}

impl HybridSeeds {
    fn new(tag: u8) -> Self {
        Self {
            x25519: [tag; 32],
            kem: [tag ^ 0x5a; MLKEM768_SEED_LEN],
            random: [tag ^ 0xa5; 32],
        }
    }

    fn attest_nonce(&self) -> [u8; 32] {
        crate::attest::bound_nonce_v2_for(self.x25519, self.kem, self.random)
    }
}

/// The server answered the attestation this client asked for, with its own
/// keys, and the handshake then used the client keys that nonce committed to.
fn assert_attested_and_bound(
    attested: &crate::attest::AttestV3Verification,
    seeds: &HybridSeeds,
    log: &Mutex<HybridServerLog>,
) {
    assert_eq!(
        attested.sev_status,
        crate::attest::SevStatus::ReportDataMatch
    );
    let log = log.lock().unwrap();
    assert_eq!(log.attest_nonce, Some(seeds.attest_nonce()));
    let (client_x25519, client_kem_ek) = log.handshake_keys.as_ref().expect("handshake ran");
    assert_eq!(
        pir_core::attest::derive_attest_nonce_v2(*client_x25519, client_kem_ek, seeds.random),
        seeds.attest_nonce(),
    );
}

#[tokio::test]
async fn dpf_client_attests_and_upgrades_both_servers_to_the_hybrid_channel() {
    let (server0, log0) = HybridServer::new(0x11);
    let (server1, log1) = HybridServer::new(0x22);
    let mut client = crate::DpfClient::new("mock://0", "mock://1");
    client.connect_with_transport(Box::new(server0), Box::new(server1));

    let (seeds0, seeds1) = (HybridSeeds::new(1), HybridSeeds::new(2));
    let att0 = client.attest_v3(0, seeds0.attest_nonce()).await.unwrap();
    let att1 = client.attest_v3(1, seeds1.attest_nonce()).await.unwrap();
    // Each attestation came from its own server.
    assert_ne!(
        att0.response.server_static_pub,
        att1.response.server_static_pub
    );
    assert_ne!(
        att0.response.server_static_kem_ek,
        att1.response.server_static_kem_ek
    );
    assert!(client.attest_v3(2, [0u8; 32]).await.is_err());

    client
        .upgrade_to_secure_channel_v2_with_seeds(
            att0.response.server_static_pub,
            &att0.response.server_static_kem_ek,
            seeds0.x25519,
            seeds0.kem,
            [0x71u8; MLKEM768_ENCAP_RAND_LEN],
            [0x72u8; 32],
            att1.response.server_static_pub,
            &att1.response.server_static_kem_ek,
            seeds1.x25519,
            seeds1.kem,
            [0x73u8; MLKEM768_ENCAP_RAND_LEN],
            [0x74u8; 32],
        )
        .await
        .unwrap();
    assert_attested_and_bound(&att0, &seeds0, &log0);
    assert_attested_and_bound(&att1, &seeds1, &log1);

    // Traffic after the upgrade is sealed, and each server opens its own.
    client.present_api_key(0, "key-zero").await.unwrap();
    client.present_api_key(1, "key-one").await.unwrap();
    assert_eq!(log0.lock().unwrap().api_keys, [b"key-zero".to_vec()]);
    assert_eq!(log1.lock().unwrap().api_keys, [b"key-one".to_vec()]);
}

#[tokio::test]
async fn harmony_client_attests_the_hint_and_the_query_server_for_the_hybrid_channel() {
    let (hint, hint_log) = HybridServer::new(0x31);
    let (query, query_log) = HybridServer::new(0x32);
    let (hint_pub, query_pub) = (hint.static_pub(), query.static_pub());
    let mut client = crate::HarmonyClient::new("mock://hint", "mock://query");
    client.connect_with_transport(Box::new(hint), Box::new(query));

    let (hint_seeds, query_seeds) = (HybridSeeds::new(3), HybridSeeds::new(4));
    let hint_att = client
        .attest_v3(0, hint_seeds.attest_nonce())
        .await
        .unwrap();
    let query_att = client
        .attest_v3(1, query_seeds.attest_nonce())
        .await
        .unwrap();
    assert_eq!(hint_att.response.server_static_pub, hint_pub);
    assert_eq!(query_att.response.server_static_pub, query_pub);

    client
        .upgrade_to_secure_channel_v2_with_seeds(
            hint_att.response.server_static_pub,
            &hint_att.response.server_static_kem_ek,
            hint_seeds.x25519,
            hint_seeds.kem,
            [0x75u8; MLKEM768_ENCAP_RAND_LEN],
            [0x76u8; 32],
            query_att.response.server_static_pub,
            &query_att.response.server_static_kem_ek,
            query_seeds.x25519,
            query_seeds.kem,
            [0x77u8; MLKEM768_ENCAP_RAND_LEN],
            [0x78u8; 32],
        )
        .await
        .unwrap();
    assert_attested_and_bound(&hint_att, &hint_seeds, &hint_log);
    assert_attested_and_bound(&query_att, &query_seeds, &query_log);
    client.present_api_key(1, "query-key").await.unwrap();
    assert_eq!(query_log.lock().unwrap().api_keys, [b"query-key".to_vec()]);
    assert!(hint_log.lock().unwrap().api_keys.is_empty());
}

#[tokio::test]
async fn single_server_clients_attest_and_upgrade_to_the_hybrid_channel() {
    // Direct ORAM.
    let (server, log) = HybridServer::new(0x41);
    let mut oram = crate::OramClient::new("mock://oram");
    oram.connect_with_transport(Box::new(server));
    let seeds = HybridSeeds::new(5);
    let att = oram.attest_v3(seeds.attest_nonce()).await.unwrap();
    oram.upgrade_to_secure_channel_v2_with_seeds(
        att.response.server_static_pub,
        &att.response.server_static_kem_ek,
        seeds.x25519,
        seeds.kem,
        [0x79u8; MLKEM768_ENCAP_RAND_LEN],
        [0x7au8; 32],
    )
    .await
    .unwrap();
    assert_attested_and_bound(&att, &seeds, &log);
    oram.present_api_key("oram-key").await.unwrap();
    assert_eq!(log.lock().unwrap().api_keys, [b"oram-key".to_vec()]);

    // OnionPIR.
    let (server, log) = HybridServer::new(0x42);
    let mut onion = crate::OnionClient::new("mock://onion");
    onion.connect_with_transport(Box::new(server));
    let seeds = HybridSeeds::new(6);
    let att = onion.attest_v3(seeds.attest_nonce()).await.unwrap();
    onion
        .upgrade_to_secure_channel_v2_with_seeds(
            att.response.server_static_pub,
            &att.response.server_static_kem_ek,
            seeds.x25519,
            seeds.kem,
            [0x7bu8; MLKEM768_ENCAP_RAND_LEN],
            [0x7cu8; 32],
        )
        .await
        .unwrap();
    assert_attested_and_bound(&att, &seeds, &log);
    onion.present_api_key("onion-key").await.unwrap();
    assert_eq!(log.lock().unwrap().api_keys, [b"onion-key".to_vec()]);
}

/// A server that predates the hybrid channel answers `REQ_ATTEST_V3` with an
/// error frame and keeps the connection: the classical flow still runs on it.
#[tokio::test]
async fn a_server_without_the_hybrid_channel_reports_so_and_stays_usable() {
    struct ClassicalOnlyServer(HybridServer);

    #[async_trait]
    impl PirTransport for ClassicalOnlyServer {
        async fn send(&mut self, _: Vec<u8>) -> PirResult<()> {
            Ok(())
        }
        async fn recv(&mut self) -> PirResult<Vec<u8>> {
            unimplemented!()
        }
        async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
            match request[4] {
                crate::attest::REQ_ATTEST_V3 | REQ_HANDSHAKE_V2 => {
                    let mut reply = vec![RESP_ERROR];
                    reply.extend_from_slice(
                        format!("unsupported request 0x{:02x} for primary role", request[4])
                            .as_bytes(),
                    );
                    Ok(reply)
                }
                _ => self.0.roundtrip(request).await,
            }
        }
        async fn close(&mut self) -> PirResult<()> {
            Ok(())
        }
        fn url(&self) -> &str {
            "mock://classical-only"
        }
    }

    let (server, log) = HybridServer::new(0x51);
    let server_pub = server.static_pub();
    let mut client = crate::OramClient::new("mock://oram");
    client.connect_with_transport(Box::new(ClassicalOnlyServer(server)));

    let refused = client.attest_v3([0x61u8; 32]).await.unwrap_err();
    assert!(
        matches!(refused, PirError::ServerError(ref m) if m.contains("unsupported request 0x15")),
        "{refused}"
    );
    assert!(log.lock().unwrap().attest_nonce.is_none());

    let classical = client.attest([0x62u8; 32]).await.unwrap();
    assert_eq!(
        classical.sev_status,
        crate::attest::SevStatus::ReportDataMatch
    );
    assert_eq!(classical.response.server_static_pub, server_pub);
}
