//! The same-socket bridges against the server side of the protocol:
//! `pir-runtime-core` decodes what a bridge sends, encodes what it receives,
//! and holds the server's channel keys.

use super::*;
use pir_core::attest::{
    build_report_data, build_report_data_v3, derive_attest_nonce_v2, SEV_SNP_REPORT_DATA_OFFSET,
};
use pir_runtime_core::channel::ChannelKeypair;
use pir_runtime_core::protocol::{
    AttestResult, AttestV3Result, HandshakeResult, HandshakeV2Result, Request, Response,
};

const ROOTS: [[u8; 32]; 1] = [[0x78; 32]];
const BINARY: [u8; 32] = [0x9a; 32];
const GIT_REV: &str = "bridge-test";
const MEASUREMENT: [u8; 48] = [0x4d; 48];

/// A report-sized blob carrying `report_data` and [`MEASUREMENT`].
fn report(report_data: [u8; 64]) -> Vec<u8> {
    let mut report = vec![0u8; 1184];
    report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(&report_data);
    report[0x90..0x90 + 48].copy_from_slice(&MEASUREMENT);
    report
}

/// The request the server decodes from a frame a bridge produced.
fn request(frame: &[u8]) -> Request {
    Request::decode(&frame[4..]).expect("the server decodes the bridge's frame")
}

fn hybrid_attest_reply(server: &ChannelKeypair, nonce: [u8; 32]) -> Vec<u8> {
    let kem_ek = server.kem_encapsulation_key_bytes();
    Response::AttestV3(AttestV3Result {
        sev_snp_report: report(build_report_data_v3(
            nonce,
            &ROOTS,
            BINARY,
            server.public_bytes(),
            &kem_ek,
            GIT_REV,
        )),
        manifest_roots: ROOTS.to_vec(),
        binary_sha256: BINARY,
        server_static_pub: server.public_bytes(),
        server_static_kem_ek: Box::new(kem_ek),
        git_rev: GIT_REV.into(),
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    })
    .encode()
}

#[test]
fn the_hybrid_bridge_runs_against_the_server_side_handshake() {
    let server = ChannelKeypair::generate();
    let kem_ek = server.kem_encapsulation_key_bytes();
    let attest_random = [0x21u8; 32];
    let mut channel = WasmStandaloneSecureChannelV2::from_randomness(
        HybridSeeds {
            x25519_eph_seed: Zeroizing::new([0x11u8; 32]),
            kem_eph_seed: Zeroizing::new([0x12u8; MLKEM768_SEED_LEN]),
            static_encap_rand: Zeroizing::new([0x13u8; MLKEM768_ENCAP_RAND_LEN]),
            handshake_nonce: [0x14u8; 32],
        },
        attest_random,
    );

    let Request::AttestV3 {
        nonce: attest_nonce,
    } = request(&channel.attest_request())
    else {
        panic!("the bridge asks for a hybrid attestation");
    };
    let Ok(Some(attested)) =
        channel.verify_attestation(&hybrid_attest_reply(&server, attest_nonce))
    else {
        panic!("a hybrid attestation verifies");
    };
    // The handle of the classical flow, with the ML-KEM key on top.
    assert_eq!(attested.sev_status(), "reportDataMatch");
    assert_eq!(attested.launch_measurement_hex(), hex::encode(MEASUREMENT));
    assert_eq!(attested.binary_sha256_hex(), hex::encode(BINARY));
    assert_eq!(attested.git_rev(), GIT_REV);
    assert_eq!(
        attested.server_static_pub_hex(),
        hex::encode(server.public_bytes())
    );
    assert_eq!(attested.kem_ek(), Some(&kem_ek));

    let Ok(handshake) = channel.handshake_request(&server.public_bytes(), &kem_ek) else {
        panic!("the bridge builds a handshake");
    };
    let Request::HandshakeV2 {
        client_eph_pub,
        client_eph_kem_ek,
        ct_static,
        nonce,
    } = request(&handshake)
    else {
        panic!("the bridge sends a hybrid handshake");
    };
    // The handshake uses the two keys the attestation nonce committed to.
    assert_eq!(
        derive_attest_nonce_v2(client_eph_pub, &client_eph_kem_ek, attest_random),
        attest_nonce
    );

    let (server_eph_pub, ct_eph, mut session) = server
        .new_handshake_v2()
        .complete_handshake(&client_eph_pub, &client_eph_kem_ek, &ct_static, &nonce)
        .expect("the server completes the handshake");
    let reply = Response::HandshakeV2(HandshakeV2Result {
        server_eph_pub,
        ct_eph: Box::new(ct_eph),
    })
    .encode();
    assert!(channel.complete_handshake(&reply).is_ok());

    // Both directions open under the session the server derived.
    let ping = Request::Ping.encode();
    let Ok(sealed) = channel.seal_frame(&ping) else {
        panic!("the bridge seals");
    };
    assert_ne!(sealed, ping);
    assert_eq!(
        session
            .open(Direction::ClientToServer, &sealed[4..])
            .unwrap(),
        ping[4..]
    );
    let pong = Response::Pong.encode();
    let sealed = session.seal(Direction::ServerToClient, &pong[4..]).unwrap();
    let Ok(opened) = channel.open_frame(&prefix_payload(&sealed)) else {
        panic!("the bridge opens");
    };
    assert_eq!(opened, pong);
}

/// A report that binds another ML-KEM key than the one in the response does
/// not match, as with the X25519 key.
#[test]
fn the_hybrid_attestation_binds_the_kem_key() {
    let server = ChannelKeypair::generate();
    let Ok(channel) = WasmStandaloneSecureChannelV2::new() else {
        panic!("entropy");
    };
    let Request::AttestV3 { nonce } = request(&channel.attest_request()) else {
        panic!("the bridge asks for a hybrid attestation");
    };
    let mut reply = hybrid_attest_reply(&server, nonce);
    // The frame ends: KEM key, git_rev (u16 length + bytes), three empty PEMs.
    let kem_ek_end = reply.len() - 12 - GIT_REV.len() - 2;
    reply[kem_ek_end - 1] ^= 1;
    let Ok(Some(attested)) = channel.verify_attestation(&reply) else {
        panic!("the response still parses");
    };
    assert_eq!(attested.sev_status(), "reportDataMismatch");
}

#[test]
fn the_classical_bridge_takes_over_on_a_server_without_the_hybrid_channel() {
    let server = ChannelKeypair::generate();
    let Ok(hybrid) = WasmStandaloneSecureChannelV2::new() else {
        panic!("entropy");
    };
    // What a server that predates `REQ_ATTEST_V3` answers.
    let refusal = Response::Error("unsupported request 0x15 for primary role".into()).encode();
    assert!(matches!(hybrid.verify_attestation(&refusal), Ok(None)));

    // The classical bridge then runs on the same socket.
    let Ok(mut classical) = WasmStandaloneSecureChannelV1::new() else {
        panic!("entropy");
    };
    let Request::Attest { nonce } = request(&classical.attest_request()) else {
        panic!("the bridge asks for a classical attestation");
    };
    let reply = Response::Attest(AttestResult {
        sev_snp_report: report(build_report_data(
            nonce,
            &ROOTS,
            BINARY,
            server.public_bytes(),
            GIT_REV,
        )),
        manifest_roots: ROOTS.to_vec(),
        binary_sha256: BINARY,
        server_static_pub: server.public_bytes(),
        git_rev: GIT_REV.into(),
        ark_pem: Vec::new(),
        ask_pem: Vec::new(),
        vcek_pem: Vec::new(),
    })
    .encode();
    let Ok(attested) = classical.verify_attestation(&reply) else {
        panic!("a classical attestation verifies");
    };
    assert_eq!(attested.sev_status(), "reportDataMatch");
    assert!(attested.kem_ek().is_none());

    let Ok(handshake) = classical.handshake_request() else {
        panic!("the bridge builds a handshake");
    };
    let Request::Handshake {
        client_eph_pub,
        nonce,
    } = request(&handshake)
    else {
        panic!("the bridge sends a classical handshake");
    };
    let server_handshake = server.new_handshake();
    let reply = Response::Handshake(HandshakeResult {
        server_eph_pub: server_handshake.server_eph_pub(),
    })
    .encode();
    let mut session = server_handshake.complete_handshake(&client_eph_pub, &nonce);
    assert!(classical
        .complete_handshake(&reply, &server.public_bytes())
        .is_ok());

    let ping = Request::Ping.encode();
    let Ok(sealed) = classical.seal_frame(&ping) else {
        panic!("the bridge seals");
    };
    assert_eq!(
        session
            .open(Direction::ClientToServer, &sealed[4..])
            .unwrap(),
        ping[4..]
    );
}
