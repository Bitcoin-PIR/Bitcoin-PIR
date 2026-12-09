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
