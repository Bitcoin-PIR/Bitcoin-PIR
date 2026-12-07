use super::*;
use rand_core::{OsRng, RngCore};

fn random_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    OsRng.fill_bytes(&mut s);
    s
}

fn server_static() -> (StaticSecret, [u8; 32]) {
    let seed = random_seed();
    let secret = StaticSecret::from(seed);
    let pub_bytes = *PublicKey::from(&secret).as_bytes();
    (secret, pub_bytes)
}

#[test]
fn eph_pub_from_seed_matches_client_handshake_pub() {
    // The standalone helper and the ClientHandshake constructor
    // must agree on the eph_pub for the same seed, so a caller
    // can pre-compute the pubkey for nonce binding and trust that
    // the subsequent handshake will send the same bytes.
    let seed = random_seed();
    let helper_pub = eph_pub_from_seed(seed);
    let hs = ClientHandshake::new(seed, [0u8; 32]);
    assert_eq!(helper_pub, hs.client_eph_pub());
}

#[test]
fn eph_pub_from_seed_is_deterministic() {
    let seed = [0x42u8; 32];
    assert_eq!(eph_pub_from_seed(seed), eph_pub_from_seed(seed));
}

#[test]
fn handshake_derives_same_key_on_both_sides() {
    let (server_static_secret, server_static_pub) = server_static();

    // Client side
    let client_eph_seed = random_seed();
    let nonce = random_seed();
    let client_hs = ClientHandshake::new(client_eph_seed, nonce);
    let client_eph_pub = client_hs.client_eph_pub();

    // Server side
    let server_eph_seed = random_seed();
    let server_hs = ServerHandshake::new(&server_static_secret, server_eph_seed);
    let server_eph_pub = server_hs.server_eph_pub();

    // Cross-derivation
    let server_session = server_hs.complete_handshake(&client_eph_pub, &nonce);
    let client_session = client_hs.complete_handshake(&server_static_pub, &server_eph_pub);

    // Both sides agree on the session key.
    assert_eq!(client_session.key_bytes(), server_session.key_bytes());
}

#[test]
fn session_keys_differ_per_handshake() {
    // Same long-lived server keys, two sessions, fresh ephemerals
    // each time → fresh session keys (forward secrecy property).
    let (server_static_secret, server_static_pub) = server_static();

    let session_a = {
        let nonce = random_seed();
        let client = ClientHandshake::new(random_seed(), nonce);
        let server = ServerHandshake::new(&server_static_secret, random_seed());
        let server_eph_pub = server.server_eph_pub();
        let _ = server.complete_handshake(&client.client_eph_pub(), &nonce);
        client.complete_handshake(&server_static_pub, &server_eph_pub)
    };
    let session_b = {
        let nonce = random_seed();
        let client = ClientHandshake::new(random_seed(), nonce);
        let server = ServerHandshake::new(&server_static_secret, random_seed());
        let server_eph_pub = server.server_eph_pub();
        let _ = server.complete_handshake(&client.client_eph_pub(), &nonce);
        client.complete_handshake(&server_static_pub, &server_eph_pub)
    };
    assert_ne!(session_a.key_bytes(), session_b.key_bytes());
}

#[test]
fn mitm_with_wrong_static_cannot_agree_on_session_key() {
    // The point of binding the static pubkey via attestation: a
    // MITM standing in for the real server can offer its own
    // ephemeral pubkey, but cannot make ECDH agree on the static
    // half — because the static half depends on a secret only the
    // real server holds. The client, having verified the real
    // server's static_pub via SEV-SNP attestation, will derive a
    // different session key than the MITM derives. No data flows.
    let (_real_server_secret, real_server_pub) = server_static();
    let (mitm_server_secret, mitm_server_pub) = server_static();
    assert_ne!(real_server_pub, mitm_server_pub);

    let nonce = random_seed();
    let client_eph_seed = random_seed();
    let server_eph_seed = random_seed();

    // Server side: MITM holds mitm_server_secret. Runs its own
    // ServerHandshake (it has no choice; the real_server_secret
    // is inside the SEV-SNP guest where the MITM cannot reach it).
    let server_mitm = ServerHandshake::new(&mitm_server_secret, server_eph_seed);
    let mitm_eph_pub = server_mitm.server_eph_pub();

    // Client side: knows real_server_pub from attestation. Sends
    // its REQ_HANDSHAKE; MITM forwards it; MITM responds with its
    // own ephemeral pubkey.
    let client_hs = ClientHandshake::new(client_eph_seed, nonce);
    let client_eph_pub = client_hs.client_eph_pub();
    let client_session = client_hs.complete_handshake(&real_server_pub, &mitm_eph_pub);

    // MITM completes its server-side handshake using the client's
    // eph pub + nonce.
    let mitm_session = server_mitm.complete_handshake(&client_eph_pub, &nonce);

    // Client computed a key against real_server_pub; MITM's server-
    // side derivation used mitm_server_secret. The two key streams
    // are uncorrelated → MITM cannot decrypt anything the client
    // sends and vice versa.
    assert_ne!(client_session.key_bytes(), mitm_session.key_bytes());
}

#[test]
fn seal_open_roundtrip() {
    let key = [0xABu8; 32];
    let mut sender = Session::new(key);
    let mut receiver = Session::new(key);
    let plaintext = b"hello PIR world";

    let frame = sender.seal(Direction::ClientToServer, plaintext).unwrap();
    let recovered = receiver.open(Direction::ClientToServer, &frame).unwrap();
    assert_eq!(recovered, plaintext);
}

#[test]
fn frame_layout_starts_with_magic_then_seq() {
    let mut sender = Session::new([0u8; 32]);
    let frame = sender.seal(Direction::ClientToServer, b"x").unwrap();
    assert_eq!(frame[0], ENCRYPTED_FRAME_MAGIC);
    assert_eq!(&frame[1..9], &0u64.to_le_bytes());
    // ciphertext is 1 byte + 16-byte tag = 17 bytes after magic+seq
    assert_eq!(frame.len(), 1 + 8 + 1 + AEAD_TAG_LEN);
}

#[test]
fn seq_increments_per_send() {
    let mut sender = Session::new([0u8; 32]);
    let f0 = sender.seal(Direction::ClientToServer, b"a").unwrap();
    let f1 = sender.seal(Direction::ClientToServer, b"b").unwrap();
    assert_eq!(&f0[1..9], &0u64.to_le_bytes());
    assert_eq!(&f1[1..9], &1u64.to_le_bytes());
}

#[test]
fn replay_is_rejected() {
    let key = [0u8; 32];
    let mut sender = Session::new(key);
    let mut receiver = Session::new(key);
    let f0 = sender.seal(Direction::ClientToServer, b"first").unwrap();
    let _ = sender.seal(Direction::ClientToServer, b"second").unwrap();

    // Receive frame 0 → ok
    receiver.open(Direction::ClientToServer, &f0).unwrap();
    // Receive frame 0 again → replay rejected (next_recv_seq is now 1)
    let err = receiver.open(Direction::ClientToServer, &f0).unwrap_err();
    assert!(matches!(err, ChannelError::AeadFailure));
}

#[test]
fn reorder_is_rejected() {
    let key = [0u8; 32];
    let mut sender = Session::new(key);
    let mut receiver = Session::new(key);
    let _f0 = sender.seal(Direction::ClientToServer, b"first").unwrap();
    let f1 = sender.seal(Direction::ClientToServer, b"second").unwrap();

    // Receive f1 before f0 → rejected (out of order; expected seq=0)
    let err = receiver.open(Direction::ClientToServer, &f1).unwrap_err();
    assert!(matches!(err, ChannelError::AeadFailure));
}

#[test]
fn direction_mismatch_is_rejected() {
    let key = [0u8; 32];
    let mut sender = Session::new(key);
    let mut receiver = Session::new(key);
    let frame = sender.seal(Direction::ClientToServer, b"x").unwrap();

    // Receiver tries to open as if it were a server-to-client
    // frame: nonce mismatch → AEAD failure (after the seq check
    // passes with seq=0).
    let err = receiver
        .open(Direction::ServerToClient, &frame)
        .unwrap_err();
    assert!(matches!(err, ChannelError::AeadFailure));
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let key = [0u8; 32];
    let mut sender = Session::new(key);
    let mut receiver = Session::new(key);
    let mut frame = sender
        .seal(Direction::ClientToServer, b"original payload")
        .unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 0x01;
    let err = receiver
        .open(Direction::ClientToServer, &frame)
        .unwrap_err();
    assert!(matches!(err, ChannelError::AeadFailure));
}

#[test]
fn bad_magic_is_rejected() {
    let key = [0u8; 32];
    let mut sender = Session::new(key);
    let mut receiver = Session::new(key);
    let mut frame = sender.seal(Direction::ClientToServer, b"x").unwrap();
    frame[0] = 0x00;
    let err = receiver
        .open(Direction::ClientToServer, &frame)
        .unwrap_err();
    assert!(matches!(err, ChannelError::BadFrameMagic));
}

#[test]
fn frame_too_short_is_rejected() {
    let mut receiver = Session::new([0u8; 32]);
    // Only 8 bytes total; less than magic(1) + seq(8) + tag(16) = 25.
    let frame = vec![ENCRYPTED_FRAME_MAGIC, 0, 0, 0, 0, 0, 0, 0];
    let err = receiver
        .open(Direction::ClientToServer, &frame)
        .unwrap_err();
    assert!(matches!(err, ChannelError::FrameTooShort));
}

#[test]
fn nonce_for_distinguishes_directions() {
    let n_c2s = nonce_for(Direction::ClientToServer, 42);
    let n_s2c = nonce_for(Direction::ServerToClient, 42);
    assert_ne!(n_c2s, n_s2c);
}

#[test]
fn nonce_for_distinguishes_sequence() {
    let n_a = nonce_for(Direction::ClientToServer, 0);
    let n_b = nonce_for(Direction::ClientToServer, 1);
    assert_ne!(n_a, n_b);
}

#[test]
fn end_to_end_handshake_then_bidirectional_traffic() {
    // Full integration: handshake → client sends → server responds → client receives.
    let (server_static_secret, server_static_pub) = server_static();
    let nonce = random_seed();

    // Client kicks off the handshake.
    let client_hs = ClientHandshake::new(random_seed(), nonce);
    let client_eph_pub = client_hs.client_eph_pub();

    // Server completes its half.
    let server_hs = ServerHandshake::new(&server_static_secret, random_seed());
    let server_eph_pub = server_hs.server_eph_pub();
    let mut server_session = server_hs.complete_handshake(&client_eph_pub, &nonce);

    // Client completes its half.
    let mut client_session = client_hs.complete_handshake(&server_static_pub, &server_eph_pub);

    // Bi-directional ping/pong: client → server → client.
    let req = b"REQ_PING";
    let req_frame = client_session.seal(Direction::ClientToServer, req).unwrap();
    let req_recovered = server_session
        .open(Direction::ClientToServer, &req_frame)
        .unwrap();
    assert_eq!(req_recovered, req);

    let resp = b"PONG";
    let resp_frame = server_session
        .seal(Direction::ServerToClient, resp)
        .unwrap();
    let resp_recovered = client_session
        .open(Direction::ServerToClient, &resp_frame)
        .unwrap();
    assert_eq!(resp_recovered, resp);

    // Second roundtrip: sequence numbers should advance independently.
    let req2 = b"REQ_GET_INFO";
    let req2_frame = client_session
        .seal(Direction::ClientToServer, req2)
        .unwrap();
    // The seq should be 1 now (independent counter on this side).
    assert_eq!(&req2_frame[1..9], &1u64.to_le_bytes());
    server_session
        .open(Direction::ClientToServer, &req2_frame)
        .unwrap();
}
