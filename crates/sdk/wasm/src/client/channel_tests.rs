//! The channel glue of the three WASM clients, over injected transports whose
//! other end is the server side of the protocol (`pir-runtime-core`).
//!
//! What is checked for each client: the attest nonce a server receives is the
//! one that commits to the ephemeral keys cached for that server, and the
//! handshake with that server then uses exactly those keys.

use super::*;
use async_trait::async_trait;
use pir_channel::hybrid_client_eph_pubs_from_seeds;
use pir_core::attest::{build_report_data, build_report_data_v3, SEV_SNP_REPORT_DATA_OFFSET};
use pir_runtime_core::channel::{ChannelKeypair, Direction, Session, ENCRYPTED_FRAME_MAGIC};
use pir_runtime_core::protocol::{
    AttestResult, AttestV3Result, HandshakeResult, HandshakeV2Result, Request, Response,
    REQ_API_KEY, RESP_API_KEY_OK,
};
use pir_sdk::{PirError, PirResult};
use pir_sdk_client::PirTransport;
use std::sync::{Arc, Mutex};

const ROOTS: [[u8; 32]; 1] = [[0x78; 32]];
const BINARY: [u8; 32] = [0x9a; 32];
const GIT_REV: &str = "glue-test";

/// What a [`FakeServer`] saw.
#[derive(Default)]
struct ServerLog {
    hybrid_attest_nonce: Option<[u8; 32]>,
    /// The client's X25519 and ML-KEM-768 public keys of the hybrid handshake.
    hybrid_handshake_keys: Option<([u8; 32], Box<[u8; MLKEM768_EK_LEN]>)>,
    classical_handshake_key: Option<[u8; 32]>,
    api_keys: Vec<String>,
}

/// A server with its own channel keys: it answers both attestations, both
/// handshakes and, once a session exists, a sealed API-key presentation.
struct FakeServer {
    keys: ChannelKeypair,
    session: Option<Session>,
    log: Arc<Mutex<ServerLog>>,
}

impl FakeServer {
    fn boxed() -> (Box<dyn PirTransport>, Arc<Mutex<ServerLog>>) {
        let log = Arc::new(Mutex::new(ServerLog::default()));
        let server = Self {
            keys: ChannelKeypair::generate(),
            session: None,
            log: log.clone(),
        };
        (Box::new(server), log)
    }

    /// A report-sized blob whose REPORT_DATA is `report_data`.
    fn report(report_data: [u8; 64]) -> Vec<u8> {
        let mut report = vec![0u8; 1184];
        report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
            .copy_from_slice(&report_data);
        report
    }

    fn answer(&mut self, request: Request) -> Response {
        let static_pub = self.keys.public_bytes();
        match request {
            Request::AttestV3 { nonce } => {
                self.log.lock().unwrap().hybrid_attest_nonce = Some(nonce);
                let kem_ek = self.keys.kem_encapsulation_key_bytes();
                Response::AttestV3(AttestV3Result {
                    sev_snp_report: Self::report(build_report_data_v3(
                        nonce, &ROOTS, BINARY, static_pub, &kem_ek, GIT_REV,
                    )),
                    manifest_roots: ROOTS.to_vec(),
                    binary_sha256: BINARY,
                    server_static_pub: static_pub,
                    server_static_kem_ek: Box::new(kem_ek),
                    git_rev: GIT_REV.into(),
                    ark_pem: Vec::new(),
                    ask_pem: Vec::new(),
                    vcek_pem: Vec::new(),
                })
            }
            Request::Attest { nonce } => Response::Attest(AttestResult {
                sev_snp_report: Self::report(build_report_data(
                    nonce, &ROOTS, BINARY, static_pub, GIT_REV,
                )),
                manifest_roots: ROOTS.to_vec(),
                binary_sha256: BINARY,
                server_static_pub: static_pub,
                git_rev: GIT_REV.into(),
                ark_pem: Vec::new(),
                ask_pem: Vec::new(),
                vcek_pem: Vec::new(),
            }),
            Request::HandshakeV2 {
                client_eph_pub,
                client_eph_kem_ek,
                ct_static,
                nonce,
            } => {
                let (server_eph_pub, ct_eph, session) = self
                    .keys
                    .new_handshake_v2()
                    .complete_handshake(&client_eph_pub, &client_eph_kem_ek, &ct_static, &nonce)
                    .expect("the server completes the hybrid handshake");
                self.session = Some(session);
                self.log.lock().unwrap().hybrid_handshake_keys =
                    Some((client_eph_pub, client_eph_kem_ek));
                Response::HandshakeV2(HandshakeV2Result {
                    server_eph_pub,
                    ct_eph: Box::new(ct_eph),
                })
            }
            Request::Handshake {
                client_eph_pub,
                nonce,
            } => {
                let handshake = self.keys.new_handshake();
                let server_eph_pub = handshake.server_eph_pub();
                self.session = Some(handshake.complete_handshake(&client_eph_pub, &nonce));
                self.log.lock().unwrap().classical_handshake_key = Some(client_eph_pub);
                Response::Handshake(HandshakeResult { server_eph_pub })
            }
            _ => panic!("the fake server got a request it does not serve"),
        }
    }
}

#[async_trait]
impl PirTransport for FakeServer {
    async fn send(&mut self, _: Vec<u8>) -> PirResult<()> {
        Ok(())
    }
    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        unimplemented!("the clients use roundtrip() here")
    }
    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        let payload = &request[4..];
        if payload[0] == ENCRYPTED_FRAME_MAGIC {
            let session = self
                .session
                .as_mut()
                .expect("a session before sealed frames");
            let plain = session
                .open(Direction::ClientToServer, payload)
                .map_err(|e| PirError::Protocol(format!("server open: {e}")))?;
            assert_eq!(plain[0], REQ_API_KEY);
            self.log
                .lock()
                .unwrap()
                .api_keys
                .push(String::from_utf8(plain[1..].to_vec()).unwrap());
            return session
                .seal(Direction::ServerToClient, &[RESP_API_KEY_OK])
                .map_err(|e| PirError::Protocol(format!("server seal: {e}")));
        }
        let request = Request::decode(payload).expect("the server decodes the client's frame");
        Ok(self.answer(request).encode()[4..].to_vec())
    }
    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }
    fn url(&self) -> &str {
        "mock://fake-server"
    }
}

/// The fake transports answer at once, so one poll finishes every future.
// `Waker::noop` is newer than the crate's MSRV; tests build with the workspace toolchain.
#[allow(clippy::incompatible_msrv)]
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

/// The attest nonce and the two public keys a cached hybrid binding stands for.
struct Binding {
    attest_nonce: [u8; 32],
    x25519_pub: [u8; 32],
    kem_ek: [u8; MLKEM768_EK_LEN],
}

impl Binding {
    fn of(seeds: &HybridAttestSeeds) -> Self {
        let (x25519_pub, kem_ek) = hybrid_client_eph_pubs_from_seeds(*seeds.x25519, *seeds.kem);
        Self {
            attest_nonce: seeds.attest_nonce(),
            x25519_pub,
            kem_ek,
        }
    }

    /// The server was attested with this binding's nonce.
    fn assert_attested(&self, log: &Mutex<ServerLog>) {
        assert_eq!(
            log.lock().unwrap().hybrid_attest_nonce,
            Some(self.attest_nonce)
        );
    }

    /// The server's handshake carried this binding's two public keys.
    fn assert_handshake(&self, log: &Mutex<ServerLog>) {
        let log = log.lock().unwrap();
        let (x25519_pub, kem_ek) = log.hybrid_handshake_keys.as_ref().expect("a handshake");
        assert_eq!(*x25519_pub, self.x25519_pub);
        assert_eq!(**kem_ek, self.kem_ek);
    }
}

/// The two keys of a hybrid attestation, as JavaScript would pass them on.
fn server_keys(attested: &WasmAttestVerification) -> ([u8; 32], [u8; MLKEM768_EK_LEN]) {
    (
        attested.inner.response.server_static_pub,
        *attested.kem_ek().expect("a hybrid attestation"),
    )
}

#[test]
fn dpf_client_uses_each_servers_own_binding() {
    let (server0, log0) = FakeServer::boxed();
    let (server1, log1) = FakeServer::boxed();
    let mut client = WasmDpfClient::new("mock://0", "mock://1");
    client.connect_with_transport(server0, server1);

    let (Ok(Some(att0)), Ok(Some(att1))) =
        (block_on(client.attest_v3(0)), block_on(client.attest_v3(1)))
    else {
        panic!("both servers answer the hybrid attestation");
    };
    assert_eq!(att0.sev_status(), "reportDataMatch");
    assert_eq!(att1.sev_status(), "reportDataMatch");
    let binding0 = Binding::of(client.hybrid_binding(0).expect("cached by attestV3(0)"));
    let binding1 = Binding::of(client.hybrid_binding(1).expect("cached by attestV3(1)"));
    assert_ne!(binding0.attest_nonce, binding1.attest_nonce);
    binding0.assert_attested(&log0);
    binding1.assert_attested(&log1);

    let ((pub0, kem_ek_0), (pub1, kem_ek_1)) = (server_keys(&att0), server_keys(&att1));
    assert!(
        block_on(client.upgrade_to_secure_channel_v2(&pub0, &kem_ek_0, &pub1, &kem_ek_1)).is_ok()
    );
    binding0.assert_handshake(&log0);
    binding1.assert_handshake(&log1);
    // One attestation, one handshake.
    assert!(client.hybrid_binding(0).is_none() && client.hybrid_binding(1).is_none());

    // Sealed frames reach the server they are meant for.
    assert!(block_on(client.present_api_key(0, "zero".into())).is_ok());
    assert!(block_on(client.present_api_key(1, "one".into())).is_ok());
    assert_eq!(log0.lock().unwrap().api_keys, ["zero"]);
    assert_eq!(log1.lock().unwrap().api_keys, ["one"]);
}

#[test]
fn harmony_client_uses_each_servers_own_binding() {
    let (hint, hint_log) = FakeServer::boxed();
    let (query, query_log) = FakeServer::boxed();
    let mut client = WasmHarmonyClient::new("mock://hint", "mock://query");
    client.connect_with_transport(hint, query);

    let (Ok(Some(hint_att)), Ok(Some(query_att))) =
        (block_on(client.attest_v3(0)), block_on(client.attest_v3(1)))
    else {
        panic!("both servers answer the hybrid attestation");
    };
    let hint_binding = Binding::of(client.hybrid_binding(0).expect("cached by attestV3(0)"));
    let query_binding = Binding::of(client.hybrid_binding(1).expect("cached by attestV3(1)"));
    hint_binding.assert_attested(&hint_log);
    query_binding.assert_attested(&query_log);

    let ((hint_pub, hint_kem_ek), (query_pub, query_kem_ek)) =
        (server_keys(&hint_att), server_keys(&query_att));
    assert!(block_on(client.upgrade_to_secure_channel_v2(
        &hint_pub,
        &hint_kem_ek,
        &query_pub,
        &query_kem_ek
    ))
    .is_ok());
    hint_binding.assert_handshake(&hint_log);
    query_binding.assert_handshake(&query_log);
    assert!(client.hybrid_binding(0).is_none() && client.hybrid_binding(1).is_none());

    assert!(block_on(client.present_api_key(1, "query".into())).is_ok());
    assert_eq!(query_log.lock().unwrap().api_keys, ["query"]);
    assert!(hint_log.lock().unwrap().api_keys.is_empty());
}

#[test]
fn oram_client_uses_the_binding_of_its_attestation() {
    let (server, log) = FakeServer::boxed();
    let mut client = WasmOramClient::new("mock://oram");
    client.connect_with_transport(server);

    let Ok(Some(attested)) = block_on(client.attest_v3()) else {
        panic!("the server answers the hybrid attestation");
    };
    let binding = Binding::of(client.hybrid_binding().expect("cached by attestV3"));
    binding.assert_attested(&log);

    let (server_pub, kem_ek) = server_keys(&attested);
    assert!(block_on(client.upgrade_to_secure_channel_v2(&server_pub, &kem_ek)).is_ok());
    binding.assert_handshake(&log);
    assert!(client.hybrid_binding().is_none());

    assert!(block_on(client.present_api_key("oram".into())).is_ok());
    assert_eq!(log.lock().unwrap().api_keys, ["oram"]);
}

/// A classical attestation after a hybrid one drops the hybrid binding of
/// that server: the classical upgrade is the one that can run.
#[test]
fn a_classical_attestation_replaces_the_hybrid_binding() {
    let (server0, log0) = FakeServer::boxed();
    let (server1, log1) = FakeServer::boxed();
    let mut client = WasmDpfClient::new("mock://0", "mock://1");
    client.connect_with_transport(server0, server1);

    assert!(matches!(block_on(client.attest_v3(0)), Ok(Some(_))));
    assert!(matches!(block_on(client.attest_v3(1)), Ok(Some(_))));
    let (Ok(att0), Ok(att1)) = (block_on(client.attest(0)), block_on(client.attest(1))) else {
        panic!("both servers answer the classical attestation");
    };
    assert!(att0.kem_ek().is_none());
    assert!(client.hybrid_binding(0).is_none() && client.hybrid_binding(1).is_none());

    let (pub0, pub1) = (
        att0.inner.response.server_static_pub,
        att1.inner.response.server_static_pub,
    );
    assert!(block_on(client.upgrade_to_secure_channel(&pub0, &pub1)).is_ok());
    for log in [&log0, &log1] {
        let log = log.lock().unwrap();
        assert!(log.classical_handshake_key.is_some());
        assert!(log.hybrid_handshake_keys.is_none());
    }
    assert!(block_on(client.present_api_key(1, "classical".into())).is_ok());
    assert_eq!(log1.lock().unwrap().api_keys, ["classical"]);
}
