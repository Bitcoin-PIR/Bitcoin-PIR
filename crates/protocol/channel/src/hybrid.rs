//! Hybrid post-quantum handshake (X25519 + ML-KEM-768, FIPS 203).
//!
//! Combines classical X25519 ECDH (both server static and per-session
//! ephemeral) with post-quantum ML-KEM-768 (server static encapsulation key
//! bound in V3 SEV-SNP attestation + client ephemeral encapsulation key) in a
//! single 1-RTT handshake, binding all public keys, ciphertexts, and nonce into
//! the HKDF-SHA256 transcript context.

use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, KeyExport},
    ml_kem_768::Ciphertext as Ciphertext768,
    DecapsulationKey768, EncapsulationKey768, Seed, B32,
};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{ChannelError, Session, SESSION_KEY_LEN, X25519_PUBKEY_LEN};

/// Length of an ML-KEM-768 encapsulation (public) key in bytes (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext in bytes (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;
/// Length of an ML-KEM-768 shared secret in bytes (FIPS 203).
pub const MLKEM768_SS_LEN: usize = 32;
/// Length of an ML-KEM-768 key-generation seed `(d || z)` in bytes (FIPS 203).
pub const MLKEM768_SEED_LEN: usize = 64;
/// Length of encapsulation randomness `m` in bytes (FIPS 203).
pub const MLKEM768_ENCAP_RAND_LEN: usize = 32;

/// HKDF info domain prefix for V2 hybrid sessions.
pub const HKDF_INFO_V2: &[u8] = b"BPIR-CHANNEL-V2";
/// Transcript hash domain prefix for V2 hybrid sessions.
pub const TRANSCRIPT_DOMAIN_V2: &[u8] = b"BPIR-CHANNEL-V2-TRANSCRIPT";

/// Public identity tuple advertised by a V3-attested server for the hybrid channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridServerStaticPub {
    pub x25519: [u8; X25519_PUBKEY_LEN],
    pub mlkem768_ek: Box<[u8; MLKEM768_EK_LEN]>,
}

/// Long-lived per-boot ML-KEM-768 static decapsulation key held by the server.
pub struct ServerStaticKemKeypair {
    dk: DecapsulationKey768,
    ek_bytes: [u8; MLKEM768_EK_LEN],
}

impl ServerStaticKemKeypair {
    /// Construct from a 64-byte `(d || z)` FIPS 203 seed.
    pub fn from_seed(seed: [u8; MLKEM768_SEED_LEN]) -> Self {
        let dk = DecapsulationKey768::from_seed(Seed::from(seed));
        let ek_bytes: [u8; MLKEM768_EK_LEN] = dk
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 encapsulation key is 1184 bytes");
        Self { dk, ek_bytes }
    }

    /// Raw FIPS 203 encapsulation key bytes (1184 bytes).
    pub fn encapsulation_key_bytes(&self) -> [u8; MLKEM768_EK_LEN] {
        self.ek_bytes
    }

    /// FIPS 203 implicit-rejection decapsulation of a client ciphertext.
    pub fn decapsulate(&self, ct: &[u8; MLKEM768_CT_LEN]) -> [u8; MLKEM768_SS_LEN] {
        let ss = self.dk.decapsulate(&Ciphertext768::from(*ct));
        ss.as_slice()
            .try_into()
            .expect("ML-KEM-768 shared secret is 32 bytes")
    }
}

/// Derive both client ephemeral public keys ahead of handshake construction so
/// they can be bound into an attestation nonce before sending `REQ_ATTEST_V3`.
pub fn hybrid_client_eph_pubs_from_seeds(
    x25519_seed: [u8; 32],
    kem_seed: [u8; MLKEM768_SEED_LEN],
) -> ([u8; X25519_PUBKEY_LEN], [u8; MLKEM768_EK_LEN]) {
    let x_pub = crate::eph_pub_from_seed(x25519_seed);
    let dk = DecapsulationKey768::from_seed(Seed::from(kem_seed));
    let ek_bytes: [u8; MLKEM768_EK_LEN] = dk
        .encapsulation_key()
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("ML-KEM-768 encapsulation key is 1184 bytes");
    (x_pub, ek_bytes)
}

/// Client side of a 1-RTT hybrid X25519 + ML-KEM-768 channel handshake.
pub struct ClientHandshakeV2 {
    client_eph_x25519_secret: StaticSecret,
    client_eph_x25519_pub: PublicKey,
    client_eph_kem_dk: DecapsulationKey768,
    client_eph_kem_ek: [u8; MLKEM768_EK_LEN],
    ct_static: [u8; MLKEM768_CT_LEN],
    ss_kem_static: Zeroizing<[u8; MLKEM768_SS_LEN]>,
    nonce: [u8; 32],
    server_static_x25519: [u8; X25519_PUBKEY_LEN],
    server_static_kem_ek: [u8; MLKEM768_EK_LEN],
}

impl ClientHandshakeV2 {
    /// Start a client hybrid handshake, validating the server's attested
    /// static public keys and encapsulating a shared secret to its ML-KEM-768 key.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        x25519_eph_seed: [u8; 32],
        kem_eph_seed: [u8; MLKEM768_SEED_LEN],
        static_encap_rand: [u8; MLKEM768_ENCAP_RAND_LEN],
        nonce: [u8; 32],
        server_static_x25519: &[u8; X25519_PUBKEY_LEN],
        server_static_kem_ek: &[u8; MLKEM768_EK_LEN],
    ) -> Result<Self, ChannelError> {
        if is_all_zero(server_static_x25519) {
            return Err(ChannelError::InvalidPeerKey);
        }
        let server_ek = EncapsulationKey768::new(server_static_kem_ek.into())
            .map_err(|_| ChannelError::InvalidKemKey)?;
        let (ct_static_arr, ss_static_arr) =
            server_ek.encapsulate_deterministic(&B32::from(static_encap_rand));
        let ct_static: [u8; MLKEM768_CT_LEN] = ct_static_arr
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 ciphertext is 1088 bytes");
        let ss_static: [u8; MLKEM768_SS_LEN] = ss_static_arr
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 shared secret is 32 bytes");

        let client_eph_x25519_secret = StaticSecret::from(x25519_eph_seed);
        let client_eph_x25519_pub = PublicKey::from(&client_eph_x25519_secret);
        let client_eph_kem_dk = DecapsulationKey768::from_seed(Seed::from(kem_eph_seed));
        let client_eph_kem_ek: [u8; MLKEM768_EK_LEN] = client_eph_kem_dk
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 encapsulation key is 1184 bytes");

        Ok(Self {
            client_eph_x25519_secret,
            client_eph_x25519_pub,
            client_eph_kem_dk,
            client_eph_kem_ek,
            ct_static,
            ss_kem_static: Zeroizing::new(ss_static),
            nonce,
            server_static_x25519: *server_static_x25519,
            server_static_kem_ek: *server_static_kem_ek,
        })
    }

    pub fn client_eph_x25519_pub(&self) -> [u8; X25519_PUBKEY_LEN] {
        *self.client_eph_x25519_pub.as_bytes()
    }

    pub fn client_eph_kem_ek(&self) -> &[u8; MLKEM768_EK_LEN] {
        &self.client_eph_kem_ek
    }

    pub fn ct_static(&self) -> &[u8; MLKEM768_CT_LEN] {
        &self.ct_static
    }

    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    /// Complete the handshake using the server's ephemeral X25519 pubkey and
    /// ML-KEM-768 ciphertext `ct_eph` received in `RESP_HANDSHAKE_V2`.
    pub fn complete_handshake(
        self,
        server_eph_x25519: &[u8; X25519_PUBKEY_LEN],
        ct_eph: &[u8; MLKEM768_CT_LEN],
    ) -> Result<Session, ChannelError> {
        if is_all_zero(server_eph_x25519) {
            return Err(ChannelError::InvalidPeerKey);
        }
        let server_static = PublicKey::from(self.server_static_x25519);
        let server_eph = PublicKey::from(*server_eph_x25519);
        let ecdh_static = Zeroizing::new(
            self.client_eph_x25519_secret
                .diffie_hellman(&server_static)
                .to_bytes(),
        );
        let ecdh_eph = Zeroizing::new(
            self.client_eph_x25519_secret
                .diffie_hellman(&server_eph)
                .to_bytes(),
        );
        if is_all_zero(&*ecdh_static) || is_all_zero(&*ecdh_eph) {
            return Err(ChannelError::InvalidPeerKey);
        }
        let ss_eph_arr = self
            .client_eph_kem_dk
            .decapsulate(&Ciphertext768::from(*ct_eph));
        let ss_eph: Zeroizing<[u8; MLKEM768_SS_LEN]> = Zeroizing::new(
            ss_eph_arr
                .as_slice()
                .try_into()
                .expect("ML-KEM-768 shared secret is 32 bytes"),
        );

        let key = derive_hybrid_session_key(
            &self.server_static_x25519,
            &self.server_static_kem_ek,
            self.client_eph_x25519_pub.as_bytes(),
            &self.client_eph_kem_ek,
            &self.ct_static,
            server_eph_x25519,
            ct_eph,
            &self.nonce,
            &self.ss_kem_static,
            &ss_eph,
            &ecdh_static,
            &ecdh_eph,
        );
        Ok(Session::new(key))
    }
}

/// Server side of a 1-RTT hybrid X25519 + ML-KEM-768 channel handshake.
pub struct ServerHandshakeV2<'a> {
    server_static_x25519: &'a StaticSecret,
    server_static_kem: &'a ServerStaticKemKeypair,
    server_eph_x25519_secret: StaticSecret,
    server_eph_x25519_pub: PublicKey,
    server_eph_encap_rand: Zeroizing<[u8; MLKEM768_ENCAP_RAND_LEN]>,
}

impl<'a> ServerHandshakeV2<'a> {
    pub fn new(
        server_static_x25519: &'a StaticSecret,
        server_static_kem: &'a ServerStaticKemKeypair,
        server_eph_x25519_seed: [u8; 32],
        server_eph_encap_rand: [u8; MLKEM768_ENCAP_RAND_LEN],
    ) -> Self {
        let server_eph_x25519_secret = StaticSecret::from(server_eph_x25519_seed);
        let server_eph_x25519_pub = PublicKey::from(&server_eph_x25519_secret);
        Self {
            server_static_x25519,
            server_static_kem,
            server_eph_x25519_secret,
            server_eph_x25519_pub,
            server_eph_encap_rand: Zeroizing::new(server_eph_encap_rand),
        }
    }

    /// Process a client's `REQ_HANDSHAKE_V2`, returning
    /// `(server_eph_x25519, ct_eph, session)`.
    pub fn complete_handshake(
        self,
        client_eph_x25519: &[u8; X25519_PUBKEY_LEN],
        client_eph_kem_ek: &[u8; MLKEM768_EK_LEN],
        ct_static: &[u8; MLKEM768_CT_LEN],
        nonce: &[u8; 32],
    ) -> Result<([u8; X25519_PUBKEY_LEN], [u8; MLKEM768_CT_LEN], Session), ChannelError> {
        if is_all_zero(client_eph_x25519) {
            return Err(ChannelError::InvalidPeerKey);
        }
        let client_ek = EncapsulationKey768::new(client_eph_kem_ek.into())
            .map_err(|_| ChannelError::InvalidKemKey)?;
        let client_x25519 = PublicKey::from(*client_eph_x25519);

        let ecdh_static = Zeroizing::new(
            self.server_static_x25519
                .diffie_hellman(&client_x25519)
                .to_bytes(),
        );
        let ecdh_eph = Zeroizing::new(
            self.server_eph_x25519_secret
                .diffie_hellman(&client_x25519)
                .to_bytes(),
        );
        if is_all_zero(&*ecdh_static) || is_all_zero(&*ecdh_eph) {
            return Err(ChannelError::InvalidPeerKey);
        }

        let ss_static = Zeroizing::new(self.server_static_kem.decapsulate(ct_static));
        let (ct_eph_arr, ss_eph_arr) =
            client_ek.encapsulate_deterministic(&B32::from(*self.server_eph_encap_rand));
        let ct_eph: [u8; MLKEM768_CT_LEN] = ct_eph_arr
            .as_slice()
            .try_into()
            .expect("ML-KEM-768 ciphertext is 1088 bytes");
        let ss_eph: Zeroizing<[u8; MLKEM768_SS_LEN]> = Zeroizing::new(
            ss_eph_arr
                .as_slice()
                .try_into()
                .expect("ML-KEM-768 shared secret is 32 bytes"),
        );

        let server_static_x25519 = *PublicKey::from(self.server_static_x25519).as_bytes();
        let server_eph_pub = *self.server_eph_x25519_pub.as_bytes();
        let key = derive_hybrid_session_key(
            &server_static_x25519,
            &self.server_static_kem.ek_bytes,
            client_eph_x25519,
            client_eph_kem_ek,
            ct_static,
            &server_eph_pub,
            &ct_eph,
            nonce,
            &ss_static,
            &ss_eph,
            &ecdh_static,
            &ecdh_eph,
        );

        Ok((server_eph_pub, ct_eph, Session::new(key)))
    }
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

#[allow(clippy::too_many_arguments)]
fn derive_hybrid_session_key(
    server_static_x25519: &[u8; X25519_PUBKEY_LEN],
    server_static_kem_ek: &[u8; MLKEM768_EK_LEN],
    client_eph_x25519: &[u8; X25519_PUBKEY_LEN],
    client_eph_kem_ek: &[u8; MLKEM768_EK_LEN],
    ct_static: &[u8; MLKEM768_CT_LEN],
    server_eph_x25519: &[u8; X25519_PUBKEY_LEN],
    ct_eph: &[u8; MLKEM768_CT_LEN],
    nonce: &[u8; 32],
    ss_kem_static: &[u8; MLKEM768_SS_LEN],
    ss_kem_eph: &[u8; MLKEM768_SS_LEN],
    ecdh_static: &[u8; 32],
    ecdh_eph: &[u8; 32],
) -> [u8; SESSION_KEY_LEN] {
    let mut th = Sha256::new();
    th.update(TRANSCRIPT_DOMAIN_V2);
    th.update(server_static_x25519);
    th.update(server_static_kem_ek);
    th.update(client_eph_x25519);
    th.update(client_eph_kem_ek);
    th.update(ct_static);
    th.update(server_eph_x25519);
    th.update(ct_eph);
    th.update(nonce);
    let transcript_hash: [u8; 32] = th.finalize().into();

    let mut ikm = Zeroizing::new([0u8; 128]);
    ikm[..32].copy_from_slice(ss_kem_static);
    ikm[32..64].copy_from_slice(ss_kem_eph);
    ikm[64..96].copy_from_slice(ecdh_static);
    ikm[96..128].copy_from_slice(ecdh_eph);

    let mut info = Vec::with_capacity(HKDF_INFO_V2.len() + 32);
    info.extend_from_slice(HKDF_INFO_V2);
    info.extend_from_slice(&transcript_hash);

    let hk = Hkdf::<Sha256>::new(Some(nonce), &*ikm);
    let mut out = [0u8; SESSION_KEY_LEN];
    hk.expand(&info, &mut out)
        .expect("HKDF-SHA256 32-byte expand cannot fail");
    out
}

#[cfg(test)]
mod tests;
