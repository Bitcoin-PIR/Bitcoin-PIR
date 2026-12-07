use super::*;

#[test]
fn keypair_pubkey_is_32_bytes() {
    let kp = ChannelKeypair::generate();
    // Just ensure the type produces a non-trivial 32-byte pubkey
    // (X25519 effectively never produces all-zero on real entropy,
    // but assert the length contract — that's what the wire format
    // counts on).
    let pub_bytes = kp.public_bytes();
    assert_eq!(pub_bytes.len(), 32);
}

#[test]
fn two_keypairs_have_different_pubkeys() {
    // Birthday paradox is astronomical for 32 fresh bytes, so this
    // doubles as a smoke test that we're actually pulling from OsRng
    // each time and not returning a constant.
    let a = ChannelKeypair::generate();
    let b = ChannelKeypair::generate();
    assert_ne!(a.public_bytes(), b.public_bytes());
}

#[test]
fn pubkey_matches_secret_via_diffie_hellman_self_test() {
    // Sanity: the public half of the keypair really is X25519(secret, BASE)
    // — i.e. an out-of-band recipient using PublicKey::from(secret) gets
    // the same bytes. Catches a hypothetical wiring bug where the struct's
    // pubkey is divorced from its secret.
    let kp = ChannelKeypair::generate();
    let derived = PublicKey::from(kp.secret());
    assert_eq!(*derived.as_bytes(), kp.public_bytes());
}
