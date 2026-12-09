//! Client-side encrypted channel — handshake + transport wrapper.
//!
//! ## What this module does
//!
//! - [`establish`] — runs the X25519 handshake against an inner
//!   [`PirTransport`] and returns a [`SecureChannelTransport`] that
//!   wraps it. The wrapper is itself a `PirTransport` so it slots in
//!   anywhere the existing native / wasm32 transports do.
//! - [`SecureChannelTransport`] — wraps any `PirTransport`. Each
//!   outgoing frame's payload (the bytes after the outer 4-byte
//!   length prefix) is sealed via `pir_channel::Session::seal` with
//!   the magic byte `0xfe` prepended; each incoming frame is opened.
//!
//! ## What this module does NOT do
//!
//! - **Verify the server's attestation.** The caller must obtain
//!   `server_static_pub` from a verified `bpir-admin attest` /
//!   `pir_sdk_client::attest::attest` call BEFORE invoking
//!   [`establish`]. Without that verification, the channel is still
//!   confidential against passive cloudflared but a MITM with its own
//!   X25519 pair could substitute. The full picture is: attest first
//!   (proves the server is the attested guest with this exact
//!   pubkey), then handshake using that pubkey.
//! - **Detect downgrade attacks.** The server still accepts cleartext
//!   frames on the same connection (for legacy clients). A network
//!   attacker that intercepts the client's REQ_HANDSHAKE and forwards
//!   only the cleartext follow-up frames to the server would see
//!   plaintext. Production clients should treat any handshake failure
//!   as fatal — never fall back to cleartext.

use async_trait::async_trait;
use pir_channel::{
    ClientHandshake, ClientHandshakeV2, Direction, Session, ENCRYPTED_FRAME_MAGIC, SESSION_KEY_LEN,
};
use pir_sdk::{PirError, PirResult};
use zeroize::Zeroizing;

use crate::transport::PirTransport;

/// Re-export so callers don't need a direct `pir_channel` dep.
pub use pir_channel::{
    ChannelError, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_ENCAP_RAND_LEN, MLKEM768_SEED_LEN,
};

/// Opcode for `REQ_HANDSHAKE` (mirrors `pir_runtime_core::protocol::REQ_HANDSHAKE`).
const REQ_HANDSHAKE: u8 = 0x06;
/// Opcode for `REQ_HANDSHAKE_V2` (1-RTT X25519 + ML-KEM-768 hybrid handshake).
const REQ_HANDSHAKE_V2: u8 = 0x14;
/// Opcode for `RESP_HANDSHAKE`.
const RESP_HANDSHAKE: u8 = 0x06;
/// Opcode for `RESP_HANDSHAKE_V2`.
const RESP_HANDSHAKE_V2: u8 = 0x14;
/// Generic server-side error envelope opcode.
const RESP_ERROR: u8 = 0xff;

/// Run the handshake against `transport` and return a wrapped
/// transport ready for encrypted PIR traffic.
///
/// `server_static_pub` is the X25519 public key the caller has
/// already obtained via attestation (`pir_sdk_client::attest::attest`
/// returns it in `AttestVerification::response.server_static_pub`,
/// and a sound caller verifies the SEV-SNP report binds it before
/// calling here).
///
/// `eph_seed` and `nonce` MUST be cryptographically random (32 bytes
/// each from a CSPRNG). Tests can pass deterministic seeds for
/// reproducibility; production code must never reuse them.
pub async fn establish<T: PirTransport>(
    mut transport: T,
    server_static_pub: [u8; 32],
    eph_seed: [u8; 32],
    nonce: [u8; 32],
) -> PirResult<SecureChannelTransport<T>> {
    let hs = ClientHandshake::new(eph_seed, nonce);

    // Build REQ_HANDSHAKE: [u32 len LE][REQ_HANDSHAKE][client_eph_pub:32][nonce:32]
    let mut req = Vec::with_capacity(4 + 1 + 32 + 32);
    let payload_len: u32 = 1 + 32 + 32;
    req.extend_from_slice(&payload_len.to_le_bytes());
    req.push(REQ_HANDSHAKE);
    req.extend_from_slice(&hs.client_eph_pub());
    req.extend_from_slice(&hs.nonce());

    // The handshake itself is sent in cleartext (the session key isn't
    // derived yet). The server's reply (also cleartext, by definition
    // — the client doesn't have a key to decrypt with) carries the
    // server's ephemeral pubkey.
    let resp = transport.roundtrip(&req).await?;
    if resp.is_empty() {
        return Err(PirError::Protocol(
            "empty handshake response from server".into(),
        ));
    }
    match resp[0] {
        RESP_HANDSHAKE => {}
        RESP_ERROR => {
            let msg = String::from_utf8_lossy(&resp[1..]).to_string();
            return Err(PirError::ServerError(format!(
                "handshake rejected: {}",
                msg
            )));
        }
        v => {
            return Err(PirError::Protocol(format!(
                "unexpected response variant 0x{:02x} for handshake",
                v
            )));
        }
    }
    if resp.len() < 1 + 32 {
        return Err(PirError::Protocol(
            "handshake response missing 32-byte server_eph_pub".into(),
        ));
    }
    let mut server_eph_pub = [0u8; 32];
    server_eph_pub.copy_from_slice(&resp[1..33]);

    let session = hs.complete_handshake(&server_static_pub, &server_eph_pub);
    Ok(SecureChannelTransport::new(transport, session))
}

/// Run a 1-RTT hybrid X25519 + ML-KEM-768 handshake (`REQ_HANDSHAKE_V2`)
/// against `transport` and return the AEAD-wrapped transport.
#[allow(clippy::too_many_arguments)]
pub async fn establish_v2<T: PirTransport>(
    mut transport: T,
    server_static_pub: [u8; 32],
    server_static_kem_ek: &[u8; MLKEM768_EK_LEN],
    x25519_eph_seed: [u8; 32],
    kem_eph_seed: [u8; MLKEM768_SEED_LEN],
    static_encap_rand: [u8; MLKEM768_ENCAP_RAND_LEN],
    nonce: [u8; 32],
) -> PirResult<SecureChannelTransport<T>> {
    let hs = ClientHandshakeV2::new(
        x25519_eph_seed,
        kem_eph_seed,
        static_encap_rand,
        nonce,
        &server_static_pub,
        server_static_kem_ek,
    )
    .map_err(channel_err_to_pir)?;

    let body_len = 1 + 32 + MLKEM768_EK_LEN + MLKEM768_CT_LEN + 32;
    let mut req = Vec::with_capacity(4 + body_len);
    req.extend_from_slice(&(body_len as u32).to_le_bytes());
    req.push(REQ_HANDSHAKE_V2);
    req.extend_from_slice(&hs.client_eph_x25519_pub());
    req.extend_from_slice(hs.client_eph_kem_ek());
    req.extend_from_slice(hs.ct_static());
    req.extend_from_slice(&hs.nonce());

    let resp = transport.roundtrip(&req).await?;
    if resp.is_empty() {
        return Err(PirError::Protocol(
            "empty handshake v2 response from server".into(),
        ));
    }
    match resp[0] {
        RESP_HANDSHAKE_V2 => {}
        RESP_ERROR => {
            let msg = String::from_utf8_lossy(&resp[1..]).to_string();
            return Err(PirError::ServerError(format!(
                "handshake v2 rejected: {}",
                msg
            )));
        }
        v => {
            return Err(PirError::Protocol(format!(
                "unexpected response variant 0x{:02x} for handshake v2",
                v
            )));
        }
    }
    if resp.len() != 1 + 32 + MLKEM768_CT_LEN {
        return Err(PirError::Protocol(
            "handshake v2 response has invalid length".into(),
        ));
    }
    let server_eph_pub: [u8; 32] = resp[1..33].try_into().expect("checked 32B");
    let ct_eph: [u8; MLKEM768_CT_LEN] = resp[33..33 + MLKEM768_CT_LEN]
        .try_into()
        .expect("checked CT len");

    let session = hs
        .complete_handshake(&server_eph_pub, &ct_eph)
        .map_err(channel_err_to_pir)?;
    Ok(SecureChannelTransport::new(transport, session))
}

/// A `PirTransport` that wraps another transport with AEAD frame
/// encryption + replay protection. After [`establish`] runs the
/// handshake, return one of these to drive subsequent encrypted
/// PIR traffic.
pub struct SecureChannelTransport<T: PirTransport> {
    inner: T,
    session: Session,
}

impl<T: PirTransport> SecureChannelTransport<T> {
    /// Construct directly from an established session. Most callers
    /// should use [`establish`] which runs the handshake for them.
    /// Useful for tests or for re-attaching to an inherited session.
    pub fn new(inner: T, session: Session) -> Self {
        Self { inner, session }
    }

    /// Borrow the inner transport. Useful for accessing transport-
    /// specific state (e.g., `WsConnection::set_metrics_recorder`)
    /// without unwrapping.
    pub fn inner(&self) -> &T {
        &self.inner
    }

    /// Mutably borrow the inner transport.
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Unwrap, returning the inner transport + session. For tests.
    #[cfg(test)]
    pub fn into_parts(self) -> (T, Session) {
        (self.inner, self.session)
    }

    /// Seal an outgoing request: takes `[4B len][payload]` (the wire
    /// format `WsConnection::send` expects), seals just the `payload`
    /// portion, and rebuilds the outer length prefix around the
    /// sealed bytes. Result: `[4B sealed_len][0xfe][seq:u64][ct+tag]`.
    fn seal_outgoing(&mut self, encoded: &[u8]) -> PirResult<Vec<u8>> {
        if encoded.len() < 4 {
            return Err(PirError::Protocol(
                "secure channel: outgoing frame missing 4-byte length prefix".into(),
            ));
        }
        let inner = &encoded[4..];
        let sealed = self
            .session
            .seal(Direction::ClientToServer, inner)
            .map_err(channel_err_to_pir)?;
        let mut out = Vec::with_capacity(4 + sealed.len());
        out.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Open an incoming response payload (the bytes AFTER the outer
    /// 4-byte length prefix). Returns the inner cleartext payload.
    fn open_incoming(&mut self, payload: &[u8]) -> PirResult<Vec<u8>> {
        if payload.is_empty() {
            return Err(PirError::Protocol(
                "secure channel: empty incoming payload".into(),
            ));
        }
        if payload[0] != ENCRYPTED_FRAME_MAGIC {
            return Err(PirError::Protocol(format!(
                "secure channel: incoming frame missing 0x{:02x} magic (got 0x{:02x})",
                ENCRYPTED_FRAME_MAGIC, payload[0]
            )));
        }
        self.session
            .open(Direction::ServerToClient, payload)
            .map_err(channel_err_to_pir)
    }
}

#[async_trait]
impl<T: PirTransport> PirTransport for SecureChannelTransport<T> {
    async fn send(&mut self, data: Vec<u8>) -> PirResult<()> {
        let sealed = self.seal_outgoing(&data)?;
        self.inner.send(sealed).await
    }

    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        // recv contract: returns the FULL frame including the outer
        // 4-byte length prefix. We open the inner payload then
        // re-prepend a fresh length prefix so callers see the same
        // shape they'd get from a cleartext `recv`.
        let raw = self.inner.recv().await?;
        if raw.len() < 4 {
            return Err(PirError::Protocol(
                "secure channel: inner recv returned <4 bytes".into(),
            ));
        }
        let opened = Zeroizing::new(self.open_incoming(&raw[4..])?);
        let mut out = Vec::with_capacity(4 + opened.len());
        out.extend_from_slice(&(opened.len() as u32).to_le_bytes());
        out.extend_from_slice(&opened);
        Ok(out)
    }

    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        // roundtrip contract: returns the response WITHOUT the outer
        // 4-byte length prefix. We open the response and return the
        // decrypted payload directly (no length prefix to add or
        // strip).
        let sealed = self.seal_outgoing(request)?;
        let resp = self.inner.roundtrip(&sealed).await?;
        // resp is already without the 4B length prefix per inner's
        // roundtrip contract. So resp[0] should be our magic byte.
        self.open_incoming(&resp)
    }

    async fn close(&mut self) -> PirResult<()> {
        self.inner.close().await
    }

    fn url(&self) -> &str {
        self.inner.url()
    }
}

fn channel_err_to_pir(e: ChannelError) -> PirError {
    PirError::Protocol(format!("secure channel: {}", e))
}

/// Length of the symmetric session key — re-export so downstream
/// callers don't need a direct `pir_channel` dep just for the constant.
pub const _SESSION_KEY_LEN: usize = SESSION_KEY_LEN;

#[cfg(test)]
mod tests;
