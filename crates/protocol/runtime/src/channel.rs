//! Long-lived X25519 channel keypair for end-to-end encrypted client
//! sessions.
//!
//! The pure-crypto handshake / AEAD primitives live in `pir-channel`
//! (so the same code is callable from the wasm32 client). This module
//! adds the server-side pieces that pir-channel doesn't deal with:
//! generating + holding the long-lived static keypair, and bridging
//! to `pir_channel::ServerHandshake` for the per-connection handshake.
//!
//! Re-exports `pir_channel::ServerHandshake` and `pir_channel::Session`
//! for callers that want to drive the handshake from this crate.
//!
//! ## Why this exists
//!
//! cloudflared sits between the browser and `unified_server` and
//! terminates TLS at the tunnel edge — meaning the cloudflared process
//! (and Cloudflare's infrastructure) sees plaintext PIR query/response
//! frames today. The PIR property hides *which* scripthash the client
//! is querying from the server; it does NOT hide query bytes from any
//! party between the browser and the server. Closing that gap requires
//! an inner encrypted channel keyed off something cloudflared cannot
//! influence.
//!
//! ## How
//!
//! `unified_server` generates a [`ChannelKeypair`] inside its SEV-SNP
//! guest at startup. The public half is committed to REPORT_DATA via
//! `pir_core::attest::build_report_data` (V2 layout), so the chip-
//! signed attestation report binds *this exact pubkey* to *this
//! attested boot*. Clients that verify the report know subsequent
//! ECDH handshakes terminate inside the attested guest, not inside
//! cloudflared or anywhere upstream.
//!
//! The secret half stays in process memory inside the guest; SEV-SNP
//! memory encryption keeps it from any host-side observer. It is
//! never written to disk and is regenerated on every boot — so a
//! single binary update + UKI re-bake forces key rotation
//! organically.
//!
//! ## Slice scope
//!
//! Slice A (this module): keypair generation + pubkey accessor.
//! Slice B (next): per-session ECDH + AEAD frame wrapping.

use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

// Re-export the handshake types + frame magic so server code can drive
// a per-connection handshake without depending on pir-channel directly.
pub use pir_channel::{
    Direction, ServerHandshake, ServerHandshakeV2, ServerStaticKemKeypair, Session,
    ENCRYPTED_FRAME_MAGIC, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_ENCAP_RAND_LEN,
    MLKEM768_SEED_LEN,
};

/// Hybrid channel keypair (X25519 + ML-KEM-768) the server uses for the inner
/// encrypted channel.
///
/// Generate one with [`Self::generate`] at process start and stash it in your
/// server state. The X25519 public half goes into
/// [`crate::table::ServerState::server_static_pub`] (and from there into
/// REPORT_DATA + AttestResult); the ML-KEM-768 encapsulation key goes into
/// [`crate::table::ServerState::server_static_kem_ek`] (bound into V3
/// REPORT_DATA + AttestV3Result).
pub struct ChannelKeypair {
    secret: StaticSecret,
    public: PublicKey,
    mlkem_static: ServerStaticKemKeypair,
}

impl ChannelKeypair {
    /// Generate a fresh keypair using OS randomness.
    ///
    /// Inside a SEV-SNP guest the OS RNG is seeded from `RDRAND` /
    /// `RDSEED` (the kernel uses those as entropy sources for
    /// `getrandom(2)`), and the in-memory state is encrypted by the
    /// chip — so a host-side observer can't recover the secret.
    pub fn generate() -> Self {
        // x25519-dalek 2.x uses rand_core 0.6; pull entropy from OsRng
        // (which on Linux ultimately reads /dev/urandom → getrandom(2)).
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let secret = StaticSecret::from(seed);
        seed.zeroize();
        let public = PublicKey::from(&secret);

        let mut kem_seed = [0u8; MLKEM768_SEED_LEN];
        OsRng.fill_bytes(&mut kem_seed);
        let mlkem_static = ServerStaticKemKeypair::from_seed(kem_seed);
        kem_seed.zeroize();

        Self {
            secret,
            public,
            mlkem_static,
        }
    }

    /// Raw bytes of the X25519 public key (RFC 7748 §6.1, 32 bytes).
    pub fn public_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    /// Raw bytes of the ML-KEM-768 encapsulation key (FIPS 203, 1184 bytes).
    pub fn kem_encapsulation_key_bytes(&self) -> [u8; MLKEM768_EK_LEN] {
        self.mlkem_static.encapsulation_key_bytes()
    }

    /// Borrow the secret half. The server uses this to construct a
    /// per-connection [`ServerHandshake`] when a client sends
    /// REQ_HANDSHAKE; the handshake then derives the session key
    /// against the client's ephemeral pubkey.
    pub fn secret(&self) -> &StaticSecret {
        &self.secret
    }

    /// Convenience: build a per-connection [`ServerHandshake`] using
    /// this server's long-lived static secret + a freshly-minted
    /// ephemeral seed (pulled from `OsRng`). Each call mints a new
    /// ephemeral keypair — every session has its own forward-secret
    /// half.
    pub fn new_handshake(&self) -> ServerHandshake<'_> {
        let mut eph_seed = [0u8; 32];
        OsRng.fill_bytes(&mut eph_seed);
        let hs = ServerHandshake::new(&self.secret, eph_seed);
        eph_seed.zeroize();
        hs
    }

    /// Build a per-connection 1-RTT hybrid [`ServerHandshakeV2`] using both the
    /// server's static X25519 + ML-KEM-768 keys and freshly minted ephemeral
    /// X25519 + encapsulation randomness from `OsRng`.
    pub fn new_handshake_v2(&self) -> ServerHandshakeV2<'_> {
        let mut eph_seed = [0u8; 32];
        let mut encap_rand = [0u8; MLKEM768_ENCAP_RAND_LEN];
        OsRng.fill_bytes(&mut eph_seed);
        OsRng.fill_bytes(&mut encap_rand);
        let hs = ServerHandshakeV2::new(&self.secret, &self.mlkem_static, eph_seed, encap_rand);
        eph_seed.zeroize();
        encap_rand.zeroize();
        hs
    }
}

#[cfg(test)]
mod tests;
