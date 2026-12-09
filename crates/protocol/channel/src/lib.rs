//! Bitcoin PIR end-to-end encrypted channel primitives.
//!
//! This crate provides the *pure-crypto* pieces of the BPIR encrypted
//! channel: handshake-key derivation, AEAD frame wrap/unwrap, and the
//! tiny set of constants both sides need to agree on. It is callable
//! from native Rust (server: `pir-runtime-core::channel`) and from
//! wasm32 Rust (client: `pir-sdk-client::channel`) without
//! divergence.
//!
//! ## Why this exists
//!
//! The PIR property hides *which* scripthash a client queries from
//! the *server*. It does NOT hide the query bytes from anything in
//! between — the production deployment has cloudflared terminating
//! TLS at the tunnel edge and seeing every PIR frame in plaintext.
//! This crate's primitives let the browser and `unified_server`
//! establish an inner encrypted+authenticated channel keyed off
//! something cloudflared cannot influence: the server's long-lived
//! X25519 pubkey, which is bound into the SEV-SNP attestation report
//! via [`pir_core::attest`] (V2 layout).
//!
//! ## Handshake protocol
//!
//! Single round trip, after the client has fetched + verified the
//! server's V2 attestation:
//!
//! ```text
//! client → server:  REQ_HANDSHAKE { client_eph_pub: [u8;32], nonce: [u8;32] }
//! server → client:  RESP_HANDSHAKE { server_eph_pub: [u8;32] }
//!
//! both compute:
//!   ecdh_static = X25519(client_eph_priv, server_static_pub)   // identity
//!   ecdh_eph    = X25519(client_eph_priv, server_eph_pub)      // forward secrecy
//!   session_key = HKDF-SHA256(
//!       salt = nonce,
//!       ikm  = ecdh_static || ecdh_eph,
//!       info = "BPIR-CHANNEL-V1",
//!   )                                                          // 32 bytes
//! ```
//!
//! The server uses its long-lived `server_static_pub` (whose secret
//! never leaves the SEV-SNP guest) as the identity key, plus a fresh
//! per-session `server_eph_pub` for forward secrecy. A passive observer
//! who later compromises the static secret cannot retroactively
//! decrypt past sessions.
//!
//! ## Frame format
//!
//! After the handshake completes, every WebSocket frame is wrapped:
//!
//! ```text
//! [u8 magic = 0xfe]
//! [u64 sequence number, little-endian]
//! [chacha20poly1305 ciphertext+tag of inner_payload]
//! ```
//!
//! `magic` distinguishes encrypted frames from cleartext (for
//! pre-handshake / no-handshake compatibility on the same opcode
//! space). `sequence number` is the AEAD nonce input — see
//! [`Aead::nonce_for`]. Each side maintains independent send/recv
//! counters; reuse or skip is a decryption error (replay protection).

#![forbid(unsafe_code)]

use chacha20poly1305::{
    aead::{Aead as RustCryptoAead, KeyInit},
    ChaCha20Poly1305,
};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub mod hybrid;
pub use hybrid::{
    hybrid_client_eph_pubs_from_seeds, ClientHandshakeV2, HybridServerStaticPub, ServerHandshakeV2,
    ServerStaticKemKeypair, HKDF_INFO_V2, MLKEM768_CT_LEN, MLKEM768_EK_LEN,
    MLKEM768_ENCAP_RAND_LEN, MLKEM768_SEED_LEN, MLKEM768_SS_LEN,
};
#[cfg(feature = "rustls-pq")]
pub mod tls_pq;

/// Length of an X25519 public key (RFC 7748 §6.1, 32 bytes).
pub const X25519_PUBKEY_LEN: usize = 32;

/// Length of the symmetric session key derived from the handshake.
pub const SESSION_KEY_LEN: usize = 32;

/// Size of the per-frame AEAD nonce (ChaCha20-Poly1305: 96 bits).
pub const AEAD_NONCE_LEN: usize = 12;

/// Size of the AEAD authentication tag (Poly1305: 128 bits).
pub const AEAD_TAG_LEN: usize = 16;

/// Magic byte at the start of every encrypted frame after handshake.
/// Distinguishes encrypted frames from cleartext (for the pre-handshake
/// compat window). Chosen to not collide with any existing opcode.
pub const ENCRYPTED_FRAME_MAGIC: u8 = 0xfe;

/// HKDF `info` string — domain-separates the BPIR-channel KDF from any
/// other use of the same handshake primitives.
pub const HKDF_INFO: &[u8] = b"BPIR-CHANNEL-V1";

/// Direction byte mixed into the per-frame AEAD nonce. The two sides
/// of the connection each derive their own nonce stream from the same
/// session key + their direction byte; that prevents reflection (a
/// frame the server sent is not decryptable as a frame from the
/// client at the same sequence number).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Client → server frames. Bound into nonce position 0.
    ClientToServer = 0,
    /// Server → client frames. Bound into nonce position 0.
    ServerToClient = 1,
}

/// Errors from handshake or AEAD operations.
#[derive(Debug)]
pub enum ChannelError {
    /// The chacha20poly1305 backend rejected the ciphertext (tag
    /// mismatch — tampering, wrong key, wrong nonce, or wrong AAD).
    AeadFailure,
    /// The `next_recv_seq` counter rolled over u64::MAX. Should be
    /// unreachable in practice (2⁶⁴ frames at PIR rates is centuries),
    /// but explicit so callers don't have to think about it.
    SequenceExhausted,
    /// Encrypted frame too short to contain magic + seq + tag.
    FrameTooShort,
    /// Wire framing error: missing or wrong magic byte.
    BadFrameMagic,
    /// ML-KEM encapsulation key failed FIPS 203 validation.
    InvalidKemKey,
    /// Peer X25519 public key is all-zero or non-contributory.
    InvalidPeerKey,
}

impl core::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AeadFailure => write!(f, "AEAD authentication failed"),
            Self::SequenceExhausted => write!(f, "sequence number exhausted"),
            Self::FrameTooShort => write!(f, "encrypted frame too short"),
            Self::BadFrameMagic => write!(f, "encrypted frame has wrong magic byte"),
            Self::InvalidKemKey => write!(f, "invalid ML-KEM-768 encapsulation key"),
            Self::InvalidPeerKey => write!(f, "invalid or non-contributory X25519 peer key"),
        }
    }
}

impl std::error::Error for ChannelError {}

// ─── Handshake derivation ────────────────────────────────────────────

/// Compute the X25519 public key corresponding to a 32-byte seed,
/// without minting a [`ClientHandshake`]. Useful when the caller needs
/// the pubkey ahead of time — e.g. to bind it into an attestation
/// nonce via [`pir_core::attest::derive_attest_nonce`] BEFORE running
/// REQ_ATTEST / REQ_HANDSHAKE.
///
/// The seed must remain stable between this call and the subsequent
/// [`ClientHandshake::new`] call so the eph pubkey committed-to in
/// REPORT_DATA matches the eph pubkey sent in REQ_HANDSHAKE. In
/// practice: generate `eph_seed` once, derive `client_eph_pub` here,
/// derive the attest nonce, run REQ_ATTEST, then pass the same
/// `eph_seed` into [`ClientHandshake::new`].
pub fn eph_pub_from_seed(seed: [u8; 32]) -> [u8; X25519_PUBKEY_LEN] {
    let secret = StaticSecret::from(seed);
    *PublicKey::from(&secret).as_bytes()
}

fn derive_from_dh(
    ecdh_static: &[u8; 32],
    ecdh_eph: &[u8; 32],
    nonce: &[u8; 32],
) -> [u8; SESSION_KEY_LEN] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ecdh_static);
    ikm[32..].copy_from_slice(ecdh_eph);

    let hk = Hkdf::<Sha256>::new(Some(nonce), &ikm);
    let mut out = [0u8; SESSION_KEY_LEN];
    hk.expand(HKDF_INFO, &mut out)
        .expect("HKDF-SHA256 32-byte expand cannot fail");
    out
}

// ─── Per-side session state ──────────────────────────────────────────

/// Client-side handshake + session state.
///
/// Lifecycle:
/// 1. [`Self::new`] — creates a fresh ephemeral keypair to send to the
///    server.
/// 2. Send `client_eph_pub()` + a fresh `nonce` over the wire.
/// 3. Receive `server_eph_pub` + know `server_static_pub` (from prior
///    attestation).
/// 4. [`Self::complete_handshake`] — derives the session key,
///    consuming the ephemeral secret. After this returns, an `Aead`
///    is ready for sealing/opening frames.
pub struct ClientHandshake {
    /// Held as StaticSecret (Clone) so we can use it for both ECDH
    /// derivations. The wire still treats it as an "ephemeral" key:
    /// it's freshly minted per session and dropped when the session
    /// ends.
    client_eph_secret: StaticSecret,
    client_eph_pub: PublicKey,
    nonce: [u8; 32],
}

impl ClientHandshake {
    /// Mint a fresh ephemeral keypair from the supplied 32-byte seed.
    /// Production callers should pass cryptographically random bytes
    /// (e.g., from `rand_core::OsRng`); tests can pass a fixed seed
    /// for reproducibility.
    pub fn new(eph_secret_seed: [u8; 32], nonce: [u8; 32]) -> Self {
        let client_eph_secret = StaticSecret::from(eph_secret_seed);
        let client_eph_pub = PublicKey::from(&client_eph_secret);
        Self {
            client_eph_secret,
            client_eph_pub,
            nonce,
        }
    }

    /// Public half of the client's ephemeral key — send this to the
    /// server in REQ_HANDSHAKE.
    pub fn client_eph_pub(&self) -> [u8; X25519_PUBKEY_LEN] {
        *self.client_eph_pub.as_bytes()
    }

    /// Nonce the client picked for HKDF salting — send this to the
    /// server in REQ_HANDSHAKE.
    pub fn nonce(&self) -> [u8; 32] {
        self.nonce
    }

    /// Complete the handshake using the server's two pubkeys: the
    /// long-lived `server_static_pub` (known from attestation) and
    /// the ephemeral `server_eph_pub` (received in RESP_HANDSHAKE).
    ///
    /// Returns the established session ready for AEAD wrapping.
    pub fn complete_handshake(
        self,
        server_static_pub: &[u8; X25519_PUBKEY_LEN],
        server_eph_pub: &[u8; X25519_PUBKEY_LEN],
    ) -> Session {
        let server_static = PublicKey::from(*server_static_pub);
        let server_eph = PublicKey::from(*server_eph_pub);
        let ecdh_static = self.client_eph_secret.diffie_hellman(&server_static);
        let ecdh_eph = self.client_eph_secret.diffie_hellman(&server_eph);
        let key = derive_from_dh(ecdh_static.as_bytes(), ecdh_eph.as_bytes(), &self.nonce);
        Session::new(key)
    }
}

/// Server-side handshake + session state.
///
/// Lifecycle:
/// 1. [`Self::new`] — wraps the server's long-lived static secret +
///    mints a per-session ephemeral keypair.
/// 2. Server sends `server_eph_pub()` over the wire in RESP_HANDSHAKE.
/// 3. [`Self::complete_handshake`] — given the client's ephemeral
///    pubkey + nonce from REQ_HANDSHAKE, derives the session key.
pub struct ServerHandshake<'a> {
    server_static_secret: &'a StaticSecret,
    server_eph_secret: StaticSecret,
    server_eph_pub: PublicKey,
}

impl<'a> ServerHandshake<'a> {
    pub fn new(server_static_secret: &'a StaticSecret, eph_secret_seed: [u8; 32]) -> Self {
        let server_eph_secret = StaticSecret::from(eph_secret_seed);
        let server_eph_pub = PublicKey::from(&server_eph_secret);
        Self {
            server_static_secret,
            server_eph_secret,
            server_eph_pub,
        }
    }

    /// Public half of the server's ephemeral key — send in
    /// RESP_HANDSHAKE.
    pub fn server_eph_pub(&self) -> [u8; X25519_PUBKEY_LEN] {
        *self.server_eph_pub.as_bytes()
    }

    /// Complete the handshake using the client's ephemeral pubkey +
    /// nonce from REQ_HANDSHAKE.
    pub fn complete_handshake(
        self,
        client_eph_pub: &[u8; X25519_PUBKEY_LEN],
        nonce: &[u8; 32],
    ) -> Session {
        let client_eph = PublicKey::from(*client_eph_pub);
        let ecdh_static = self.server_static_secret.diffie_hellman(&client_eph);
        let ecdh_eph = self.server_eph_secret.diffie_hellman(&client_eph);
        let key = derive_from_dh(ecdh_static.as_bytes(), ecdh_eph.as_bytes(), nonce);
        Session::new(key)
    }
}

// ─── Session: AEAD wrap/unwrap with replay protection ────────────────

/// An established encrypted session. Holds the symmetric key + per-
/// direction sequence counters. Both sides drive their own `Session`
/// independently; they agree on the derived key but not on the
/// counters (which start at 0 on each side).
pub struct Session {
    key: [u8; SESSION_KEY_LEN],
    /// Next sequence number to use when sealing an outgoing frame.
    next_send_seq: u64,
    /// Next sequence number expected on an incoming frame.
    next_recv_seq: u64,
}

impl Session {
    pub(crate) fn new(key: [u8; SESSION_KEY_LEN]) -> Self {
        Self {
            key,
            next_send_seq: 0,
            next_recv_seq: 0,
        }
    }

    /// Seal `plaintext` for delivery in direction `dir`. Returns the
    /// wire bytes: `[magic][seq:u64 LE][ciphertext+tag]`.
    pub fn seal(&mut self, dir: Direction, plaintext: &[u8]) -> Result<Vec<u8>, ChannelError> {
        let seq = self.next_send_seq;
        self.next_send_seq = self
            .next_send_seq
            .checked_add(1)
            .ok_or(ChannelError::SequenceExhausted)?;
        let nonce_bytes = nonce_for(dir, seq);
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let ct = cipher
            .encrypt((&nonce_bytes).into(), plaintext)
            .map_err(|_| ChannelError::AeadFailure)?;
        let mut out = Vec::with_capacity(1 + 8 + ct.len());
        out.push(ENCRYPTED_FRAME_MAGIC);
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open a sealed frame received in direction `dir`. Verifies the
    /// magic, parses the sequence number, checks it matches
    /// `next_recv_seq` (no skip / no replay), then AEAD-decrypts.
    pub fn open(&mut self, dir: Direction, frame: &[u8]) -> Result<Vec<u8>, ChannelError> {
        // Frame layout: [magic:1][seq:8][ct+tag:N]. Minimum N=16 (the
        // Poly1305 tag of an empty plaintext).
        if frame.len() < 1 + 8 + AEAD_TAG_LEN {
            return Err(ChannelError::FrameTooShort);
        }
        if frame[0] != ENCRYPTED_FRAME_MAGIC {
            return Err(ChannelError::BadFrameMagic);
        }
        let seq = u64::from_le_bytes(frame[1..9].try_into().unwrap());
        if seq != self.next_recv_seq {
            // Strict in-order delivery: any reorder, replay, or skip is
            // an AEAD failure. The decryption would also fail because
            // the nonce is derived from seq, but failing fast here gives
            // a clearer error.
            return Err(ChannelError::AeadFailure);
        }
        self.next_recv_seq = self
            .next_recv_seq
            .checked_add(1)
            .ok_or(ChannelError::SequenceExhausted)?;
        let nonce_bytes = nonce_for(dir, seq);
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        cipher
            .decrypt((&nonce_bytes).into(), &frame[9..])
            .map_err(|_| ChannelError::AeadFailure)
    }

    #[cfg(test)]
    pub(crate) fn key_bytes(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.key
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Compute the 12-byte AEAD nonce for a given direction + sequence
/// number. Layout: `[direction:u32 LE][seq:u64 LE]`. Two sides whose
/// frames are at the same `seq` get distinct nonces because their
/// directions differ.
pub fn nonce_for(dir: Direction, seq: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut out = [0u8; AEAD_NONCE_LEN];
    out[..4].copy_from_slice(&(dir as u32).to_le_bytes());
    out[4..].copy_from_slice(&seq.to_le_bytes());
    out
}

#[cfg(test)]
mod tests;
