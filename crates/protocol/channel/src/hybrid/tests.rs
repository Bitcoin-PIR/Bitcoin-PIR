use super::*;
use crate::Direction;
use rand_core::{OsRng, RngCore};

fn rand_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

fn rand_64() -> [u8; 64] {
    let mut b = [0u8; 64];
    OsRng.fill_bytes(&mut b);
    b
}

fn server_static_keys() -> (StaticSecret, [u8; 32], ServerStaticKemKeypair, [u8; 1184]) {
    let x_sk = StaticSecret::from(rand_32());
    let x_pk = *PublicKey::from(&x_sk).as_bytes();
    let kem = ServerStaticKemKeypair::from_seed(rand_64());
    let kem_ek = kem.encapsulation_key_bytes();
    (x_sk, x_pk, kem, kem_ek)
}

#[test]
fn hybrid_client_eph_pubs_from_seeds_matches_handshake() {
    let x_seed = rand_32();
    let k_seed = rand_64();
    let (_, server_x_pub, _, server_kem_ek) = server_static_keys();

    let (x_pub, kem_ek) = hybrid_client_eph_pubs_from_seeds(x_seed, k_seed);
    let hs = ClientHandshakeV2::new(
        x_seed,
        k_seed,
        rand_32(),
        rand_32(),
        &server_x_pub,
        &server_kem_ek,
    )
    .unwrap();

    assert_eq!(x_pub, hs.client_eph_x25519_pub());
    assert_eq!(&kem_ek, hs.client_eph_kem_ek());
}

#[test]
fn hybrid_handshake_roundtrip_and_bidirectional_traffic() {
    let (server_x_sk, server_x_pk, server_kem, server_kem_ek) = server_static_keys();
    let nonce = rand_32();

    let client_hs = ClientHandshakeV2::new(
        rand_32(),
        rand_64(),
        rand_32(),
        nonce,
        &server_x_pk,
        &server_kem_ek,
    )
    .unwrap();
    let c_x_pub = client_hs.client_eph_x25519_pub();
    let c_kem_ek = *client_hs.client_eph_kem_ek();
    let ct_static = *client_hs.ct_static();

    let server_hs = ServerHandshakeV2::new(&server_x_sk, &server_kem, rand_32(), rand_32());
    let (s_x_pub, ct_eph, mut server_sess) = server_hs
        .complete_handshake(&c_x_pub, &c_kem_ek, &ct_static, &nonce)
        .unwrap();

    let mut client_sess = client_hs.complete_handshake(&s_x_pub, &ct_eph).unwrap();
    assert_eq!(client_sess.key_bytes(), server_sess.key_bytes());

    let req = b"BPIR-HYBRID-PING";
    let sealed_req = client_sess.seal(Direction::ClientToServer, req).unwrap();
    assert_eq!(
        server_sess
            .open(Direction::ClientToServer, &sealed_req)
            .unwrap(),
        req
    );

    let resp = b"BPIR-HYBRID-PONG";
    let sealed_resp = server_sess.seal(Direction::ServerToClient, resp).unwrap();
    assert_eq!(
        client_sess
            .open(Direction::ServerToClient, &sealed_resp)
            .unwrap(),
        resp
    );
}

#[test]
fn wrong_server_static_kem_key_causes_key_mismatch() {
    let (server_x_sk, server_x_pk, _real_kem, real_kem_ek) = server_static_keys();
    let wrong_kem = ServerStaticKemKeypair::from_seed(rand_64());
    assert_ne!(real_kem_ek, wrong_kem.encapsulation_key_bytes());

    let nonce = rand_32();
    let client_hs = ClientHandshakeV2::new(
        rand_32(),
        rand_64(),
        rand_32(),
        nonce,
        &server_x_pk,
        &real_kem_ek,
    )
    .unwrap();
    let c_x_pub = client_hs.client_eph_x25519_pub();
    let c_kem_ek = *client_hs.client_eph_kem_ek();
    let ct_static = *client_hs.ct_static();

    let server_hs = ServerHandshakeV2::new(&server_x_sk, &wrong_kem, rand_32(), rand_32());
    let (s_x_pub, ct_eph, mut server_sess) = server_hs
        .complete_handshake(&c_x_pub, &c_kem_ek, &ct_static, &nonce)
        .unwrap();
    let mut client_sess = client_hs.complete_handshake(&s_x_pub, &ct_eph).unwrap();

    assert_ne!(client_sess.key_bytes(), server_sess.key_bytes());
    let sealed = client_sess
        .seal(Direction::ClientToServer, b"secret")
        .unwrap();
    assert!(matches!(
        server_sess.open(Direction::ClientToServer, &sealed),
        Err(ChannelError::AeadFailure)
    ));
}

#[test]
fn tampered_ct_static_or_ct_eph_or_nonce_diverges() {
    let (server_x_sk, server_x_pk, server_kem, server_kem_ek) = server_static_keys();
    let nonce = rand_32();

    let client_hs = ClientHandshakeV2::new(
        rand_32(),
        rand_64(),
        rand_32(),
        nonce,
        &server_x_pk,
        &server_kem_ek,
    )
    .unwrap();
    let c_x_pub = client_hs.client_eph_x25519_pub();
    let c_kem_ek = *client_hs.client_eph_kem_ek();
    let mut bad_ct_static = *client_hs.ct_static();
    bad_ct_static[0] ^= 0x01;

    let server_hs = ServerHandshakeV2::new(&server_x_sk, &server_kem, rand_32(), rand_32());
    let (s_x_pub, mut bad_ct_eph, server_sess) = server_hs
        .complete_handshake(&c_x_pub, &c_kem_ek, &bad_ct_static, &nonce)
        .unwrap();
    bad_ct_eph[0] ^= 0x80;
    let client_sess = client_hs.complete_handshake(&s_x_pub, &bad_ct_eph).unwrap();
    assert_ne!(client_sess.key_bytes(), server_sess.key_bytes());
}

#[test]
fn malformed_kem_encapsulation_key_is_rejected() {
    let (server_x_sk, server_x_pk, server_kem, _) = server_static_keys();
    // All 0xFF gives 12-bit polynomial coefficients = 4095 >= q (3329).
    let bad_ek = [0xFFu8; MLKEM768_EK_LEN];

    let err = ClientHandshakeV2::new(
        rand_32(),
        rand_64(),
        rand_32(),
        rand_32(),
        &server_x_pk,
        &bad_ek,
    )
    .err()
    .expect("must reject invalid ML-KEM EK");
    assert!(matches!(err, ChannelError::InvalidKemKey));

    let server_hs = ServerHandshakeV2::new(&server_x_sk, &server_kem, rand_32(), rand_32());
    let err = server_hs
        .complete_handshake(&[1u8; 32], &bad_ek, &[0u8; MLKEM768_CT_LEN], &rand_32())
        .err()
        .expect("server must reject invalid client ML-KEM EK");
    assert!(matches!(err, ChannelError::InvalidKemKey));
}

#[test]
fn all_zero_x25519_peer_key_is_rejected() {
    let (server_x_sk, server_x_pk, server_kem, server_kem_ek) = server_static_keys();
    let err = ClientHandshakeV2::new(
        rand_32(),
        rand_64(),
        rand_32(),
        rand_32(),
        &[0u8; 32],
        &server_kem_ek,
    )
    .err()
    .expect("must reject zero static X25519 pubkey");
    assert!(matches!(err, ChannelError::InvalidPeerKey));

    let client_hs = ClientHandshakeV2::new(
        rand_32(),
        rand_64(),
        rand_32(),
        rand_32(),
        &server_x_pk,
        &server_kem_ek,
    )
    .unwrap();
    let err = client_hs
        .complete_handshake(&[0u8; 32], &[0u8; MLKEM768_CT_LEN])
        .err()
        .expect("must reject zero ephemeral X25519 pubkey");
    assert!(matches!(err, ChannelError::InvalidPeerKey));

    let (_, client_ek) = hybrid_client_eph_pubs_from_seeds(rand_32(), rand_64());
    let server_hs = ServerHandshakeV2::new(&server_x_sk, &server_kem, rand_32(), rand_32());
    let err = server_hs
        .complete_handshake(&[0u8; 32], &client_ek, &[0u8; MLKEM768_CT_LEN], &rand_32())
        .err()
        .expect("server must reject zero client X25519 pubkey");
    assert!(matches!(err, ChannelError::InvalidPeerKey));
}

#[test]
fn ephemeral_forward_secrecy_produces_distinct_keys() {
    let (server_x_sk, server_x_pk, server_kem, server_kem_ek) = server_static_keys();

    let run = || {
        let nonce = rand_32();
        let chs = ClientHandshakeV2::new(
            rand_32(),
            rand_64(),
            rand_32(),
            nonce,
            &server_x_pk,
            &server_kem_ek,
        )
        .unwrap();
        let shs = ServerHandshakeV2::new(&server_x_sk, &server_kem, rand_32(), rand_32());
        let (s_pub, ct_eph, _) = shs
            .complete_handshake(
                &chs.client_eph_x25519_pub(),
                chs.client_eph_kem_ek(),
                chs.ct_static(),
                &nonce,
            )
            .unwrap();
        *chs.complete_handshake(&s_pub, &ct_eph).unwrap().key_bytes()
    };

    assert_ne!(run(), run());
}
