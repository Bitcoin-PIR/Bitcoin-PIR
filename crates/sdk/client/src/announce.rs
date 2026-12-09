//! Client-side REQ_ANNOUNCE caller — fetches the operator-signed
//! identity bundle from a connected server.
//!
//! ## What this does
//!
//! - Sends REQ_ANNOUNCE (opcode 0x07, empty body) over any
//!   [`PirTransport`].
//! - Decodes RESP_ANNOUNCE → a `pir_identity::AnnouncementBundle`.
//! - Runs the [chain check](pir_identity::AnnouncementBundle::verify_chain):
//!   the `ChannelManifest`'s signature must verify against the
//!   `IdentityCert`'s `identity_pubkey`, and the `server_id` /
//!   `identity_pubkey` cross-references must match.
//!
//! ## What this does NOT do
//!
//! - **Verify the IdentityCert against a pinned operator pubkey.**
//!   Here `cert.operator_pubkey` is just what the server claims; clients
//!   must NOT rely on it for trust. Callers that pin an operator key (the
//!   web client's `production-providers.ts`, or one published in the Nostr
//!   service directory, `docs/DIRECTORY_PROTOCOL.md`) pass it to
//!   [`announce_with_pinned_operator`], which runs that check.
//! - **Know the expected channel key on its own.** This crate doesn't
//!   track handshake state, so the caller must supply the X25519 key
//!   the channel actually handshook against (the attested
//!   `AttestVerification::response.server_static_pub`). Given that key,
//!   [`AnnounceVerification::check_channel_binding`] performs the
//!   cross-check against `bundle.manifest.channel_pub`.
//! - **Validate `cert.valid_from` / `cert.valid_until`.** That's a
//!   caller wall-clock policy. See
//!   [`IdentityCert::check_validity`](pir_identity::IdentityCert::check_validity).
//! - **Bound replay via `manifest.issued_at`.** Caller policy.

use crate::protocol::encode_request;
use crate::transport::PirTransport;
use pir_identity::{
    hybrid::{AnnouncementBundleV2, HybridVerifyingKey, MLKEM768_EK_LEN},
    AnnouncementBundle, IdentityError,
};
use pir_sdk::{PirError, PirResult};

/// REQ_ANNOUNCE opcode (mirrors `pir_runtime_core::protocol::REQ_ANNOUNCE`).
pub(crate) const REQ_ANNOUNCE: u8 = 0x07;
/// RESP_ANNOUNCE opcode.
pub(crate) const RESP_ANNOUNCE: u8 = 0x07;
/// Generic server-side error envelope.
const RESP_ERROR: u8 = 0xff;

/// Clock-skew tolerance for the `issued_at` freshness check: a manifest
/// timestamped up to this far in the future is accepted (covers modest
/// client/server clock drift); beyond it is rejected as future-dated.
pub const FRESHNESS_SKEW_SECS: i64 = 300;

/// What [`announce`] returns: the parsed bundle plus its chain-check
/// verdict. The bundle is always returned (decode succeeded), but
/// callers should consult `chain_verified` before trusting any of its
/// fields. A `false` value here means the server returned a
/// well-formed but inconsistent bundle — almost certainly a deploy
/// bug, but also the shape a MITM with a misconfigured rig would
/// produce.
#[derive(Clone, Debug)]
pub struct AnnounceVerification {
    pub bundle: AnnouncementBundle,
    /// Result of the in-bundle cross-check: manifest signature valid,
    /// `cert.identity_pubkey == manifest.identity_pubkey`, and
    /// `cert.server_id == manifest.server_id`. Operator-pubkey pinning
    /// is a separate, caller-driven step.
    pub chain_verified: bool,
    /// `Some(e)` if `chain_verified` is `false`, for diagnostics.
    pub chain_error: Option<IdentityError>,
}

impl AnnounceVerification {
    /// Verify the already-fetched bundle is fully trustworthy under a
    /// pinned operator pubkey. This is the synchronous core of
    /// [`announce_with_pinned_operator`] (which is just `announce()` +
    /// this), exposed so callers that already hold an
    /// `AnnounceVerification` — e.g. the WASM client after
    /// `WasmDpfClient.announce()` — can run the same check without a
    /// second round-trip. Fails unless ALL hold:
    /// - `cert.operator_pubkey == pinned_operator_pubkey`,
    /// - the cert's operator signature verifies (`cert.verify()`) —
    ///   note neither [`Self::chain_verified`] nor
    ///   [`Self::check_channel_binding`] covers this, so a bare
    ///   pubkey-equality compare would miss a forged cert signature,
    /// - the cert is inside its validity window (skipped when
    ///   `now_unix_seconds == 0`),
    /// - the in-bundle chain check passed.
    pub fn check_pinned_operator(
        &self,
        pinned_operator_pubkey: &[u8; 32],
        now_unix_seconds: i64,
    ) -> PirResult<()> {
        if &self.bundle.cert.operator_pubkey != pinned_operator_pubkey {
            return Err(PirError::Protocol(format!(
                "announce: cert.operator_pubkey ({}) does not match pinned operator ({})",
                short_hex(&self.bundle.cert.operator_pubkey),
                short_hex(pinned_operator_pubkey),
            )));
        }
        self.bundle
            .cert
            .verify()
            .map_err(|e| PirError::Protocol(format!("announce: cert.verify failed: {}", e)))?;
        if now_unix_seconds != 0 {
            self.bundle
                .cert
                .check_validity(now_unix_seconds)
                .map_err(|e| {
                    PirError::Protocol(format!("announce: cert outside validity: {}", e))
                })?;
        }
        if !self.chain_verified {
            return Err(PirError::Protocol(format!(
                "announce: chain check failed: {}",
                self.chain_error
                    .as_ref()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown".into())
            )));
        }
        Ok(())
    }

    /// Bind the bundle to the encrypted session: check that the
    /// operator-signed `manifest.channel_pub` equals the X25519 public
    /// key the channel actually handshook against.
    ///
    /// Pass the *attested* `server_static_pub` — i.e. the value the
    /// client verified via the SEV-SNP report / VCEK chain (V2 layout
    /// commits the channel key to `REPORT_DATA`) and then ran
    /// `REQ_HANDSHAKE` against. Equality closes the loop: the chip
    /// vouches for the channel key, the operator vouches for the same
    /// key, and the client confirms they agree. A mismatch means the
    /// bundle describes a *different* channel than the one in use —
    /// either a deploy bug or a relay splicing one server's bundle onto
    /// another server's session — so trust nothing in the bundle.
    ///
    /// This is orthogonal to operator-pubkey pinning ([`announce_with_pinned_operator`])
    /// and the in-bundle chain check ([`AnnounceVerification::chain_verified`]).
    pub fn check_channel_binding(&self, expected_channel_pub: &[u8; 32]) -> PirResult<()> {
        if &self.bundle.manifest.channel_pub != expected_channel_pub {
            return Err(PirError::Protocol(format!(
                "announce: bundle channel_pub ({}) does not match the handshake key ({})",
                short_hex(&self.bundle.manifest.channel_pub),
                short_hex(expected_channel_pub),
            )));
        }
        Ok(())
    }

    /// Replay / staleness guard on `manifest.issued_at` (caller policy).
    /// Rejects a bundle issued more than `max_age_seconds` before `now`
    /// (stale), or more than [`FRESHNESS_SKEW_SECS`] *after* `now`
    /// (future-dated — clock skew or forgery).
    ///
    /// **`issued_at` is the server's boot time**, not a per-request
    /// nonce: the bundle is built once at startup and served unchanged
    /// for the server's whole uptime. So pick `max_age_seconds`
    /// generously (≥ expected max uptime) or you'll reject a
    /// legitimately long-running server. For DPF / HarmonyPIR the
    /// per-boot `channel_pub` + [`Self::check_channel_binding`] already
    /// reject a replayed old bundle; this check mainly hardens the
    /// standalone OnionPIR path, which has no channel binding.
    ///
    /// Pass `max_age_seconds == 0` to skip the staleness arm (the
    /// future-dated arm still runs whenever `now_unix_seconds != 0`).
    /// Pass `now_unix_seconds == 0` to skip the check entirely.
    pub fn check_freshness(&self, now_unix_seconds: i64, max_age_seconds: i64) -> PirResult<()> {
        if now_unix_seconds == 0 {
            return Ok(());
        }
        let issued = self.bundle.manifest.issued_at;
        if issued > now_unix_seconds + FRESHNESS_SKEW_SECS {
            return Err(PirError::Protocol(format!(
                "announce: manifest issued_at ({}) is in the future vs now ({}, skew {}s)",
                issued, now_unix_seconds, FRESHNESS_SKEW_SECS
            )));
        }
        if max_age_seconds != 0 {
            let age = now_unix_seconds - issued;
            if age > max_age_seconds {
                return Err(PirError::Protocol(format!(
                    "announce: manifest issued_at ({}) is {}s old, exceeds max age {}s",
                    issued, age, max_age_seconds
                )));
            }
        }
        Ok(())
    }
}

/// Send REQ_ANNOUNCE and parse the response.
///
/// Returns:
/// - `Ok(v)` — the server returned a well-formed bundle. `v.chain_verified`
///   indicates whether the manifest-vs-cert chain check passed. Either
///   way, the caller still owes (a) operator-pubkey pinning and
///   (b) cross-check of `bundle.manifest.channel_pub` against the
///   handshake pubkey.
/// - `Err(PirError::ServerError(_))` — the server explicitly returned
///   `RESP_ERROR`, typically meaning "announce is not configured on
///   this server" (no `--identity-key-path` / `--identity-cert-path`).
///   Production clients should treat this as a soft state — the
///   server's other endpoints (attest, handshake, query) are still
///   usable; just no operator-signed identity is available.
/// - `Err(PirError::Protocol(_))` — wire-format violation.
pub async fn announce<T: PirTransport + ?Sized>(
    transport: &mut T,
) -> PirResult<AnnounceVerification> {
    let request = encode_request(REQ_ANNOUNCE, &[]);
    let response = transport.roundtrip(&request).await?;
    parse_announce_response(&response)
}

/// Parse a raw RESP_ANNOUNCE wire payload (the response frame starting
/// at the variant byte) into an [`AnnounceVerification`], running the
/// in-bundle chain check. Operator-pubkey pinning
/// ([`AnnounceVerification::check_pinned_operator`]) and channel binding
/// ([`AnnounceVerification::check_channel_binding`]) are SEPARATE steps.
///
/// This is the synchronous core of [`announce`] (which is just a
/// `roundtrip` + this). It's exposed so transports that aren't a
/// [`PirTransport`] — e.g. the standalone TS `OnionPirWebClient`, via
/// the WASM `verifyAnnounceResponse` binding — can reuse the exact same
/// parsing + chain verification instead of reimplementing it.
///
/// A `RESP_ERROR` envelope surfaces as [`PirError::ServerError`] (e.g.
/// "announce not configured"); a wire-format violation as
/// [`PirError::Protocol`].
fn extract_announce_bundle_bytes(response: &[u8]) -> PirResult<&[u8]> {
    if response.is_empty() {
        return Err(PirError::Protocol("empty announce response".into()));
    }
    match response[0] {
        RESP_ANNOUNCE => {}
        RESP_ERROR => {
            let msg = if response.len() >= 5 {
                let len = u32::from_le_bytes(response[1..5].try_into().unwrap()) as usize;
                if 5 + len <= response.len() {
                    String::from_utf8_lossy(&response[5..5 + len]).to_string()
                } else {
                    "<truncated error message>".into()
                }
            } else {
                String::from_utf8_lossy(&response[1..]).to_string()
            };
            return Err(PirError::ServerError(msg));
        }
        v => {
            return Err(PirError::Protocol(format!(
                "unexpected response variant 0x{:02x} for announce",
                v
            )));
        }
    }
    if response.len() < 1 + 4 {
        return Err(PirError::Protocol(
            "announce response missing 4-byte bundle length".into(),
        ));
    }
    let blen = u32::from_le_bytes(response[1..5].try_into().unwrap()) as usize;
    if 5 + blen > response.len() {
        return Err(PirError::Protocol(
            "announce response: declared bundle length exceeds payload".into(),
        ));
    }
    Ok(&response[5..5 + blen])
}

pub fn parse_announce_response(response: &[u8]) -> PirResult<AnnounceVerification> {
    let bundle_bytes = extract_announce_bundle_bytes(response)?;
    let bundle = AnnouncementBundle::decode(bundle_bytes)
        .map_err(|e| PirError::Protocol(format!("decode AnnouncementBundle: {}", e)))?;

    let chain_result = bundle.verify_chain();
    let (chain_verified, chain_error) = match chain_result {
        Ok(()) => (true, None),
        Err(e) => (false, Some(e)),
    };

    Ok(AnnounceVerification {
        bundle,
        chain_verified,
        chain_error,
    })
}

/// Verification result for a hybrid Ed25519 + ML-DSA-65 V2 announcement bundle.
#[derive(Clone, Debug)]
pub struct AnnounceV2Verification {
    pub bundle: AnnouncementBundleV2,
    pub chain_verified: bool,
    pub chain_error: Option<IdentityError>,
}

impl AnnounceV2Verification {
    pub fn check_pinned_operator(
        &self,
        pinned_operator: &HybridVerifyingKey,
        now_unix_seconds: i64,
    ) -> PirResult<()> {
        if &self.bundle.cert.operator_pubkey != pinned_operator {
            return Err(PirError::Protocol(format!(
                "announce v2: operator_pubkey ({}) does not match pinned operator ({})",
                short_hex(&self.bundle.cert.operator_pubkey.ed25519),
                short_hex(&pinned_operator.ed25519),
            )));
        }
        self.bundle
            .cert
            .verify()
            .map_err(|e| PirError::Protocol(format!("announce v2: cert.verify failed: {}", e)))?;
        if now_unix_seconds != 0 {
            self.bundle
                .cert
                .check_validity(now_unix_seconds)
                .map_err(|e| {
                    PirError::Protocol(format!("announce v2: cert outside validity: {}", e))
                })?;
        }
        if !self.chain_verified {
            return Err(PirError::Protocol(format!(
                "announce v2: chain check failed: {}",
                self.chain_error
                    .as_ref()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown".into())
            )));
        }
        Ok(())
    }

    pub fn check_channel_binding(
        &self,
        expected_channel_pub: &[u8; 32],
        expected_channel_kem_ek: &[u8; MLKEM768_EK_LEN],
    ) -> PirResult<()> {
        if &self.bundle.manifest.channel_pub != expected_channel_pub {
            return Err(PirError::Protocol(format!(
                "announce v2: bundle channel_pub ({}) does not match handshake key ({})",
                short_hex(&self.bundle.manifest.channel_pub),
                short_hex(expected_channel_pub),
            )));
        }
        if &*self.bundle.manifest.channel_kem_ek != expected_channel_kem_ek {
            return Err(PirError::Protocol(
                "announce v2: bundle channel_kem_ek does not match attested ML-KEM-768 key".into(),
            ));
        }
        Ok(())
    }
}

pub fn parse_announce_v2_response(response: &[u8]) -> PirResult<AnnounceV2Verification> {
    let bundle_bytes = extract_announce_bundle_bytes(response)?;
    let bundle = AnnouncementBundleV2::decode(bundle_bytes)
        .map_err(|e| PirError::Protocol(format!("decode AnnouncementBundleV2: {}", e)))?;
    let (chain_verified, chain_error) = match bundle.verify_chain() {
        Ok(()) => (true, None),
        Err(e) => (false, Some(e)),
    };
    Ok(AnnounceV2Verification {
        bundle,
        chain_verified,
        chain_error,
    })
}

pub async fn announce_v2<T: PirTransport + ?Sized>(
    transport: &mut T,
) -> PirResult<AnnounceV2Verification> {
    let request = encode_request(REQ_ANNOUNCE, &[]);
    let response = transport.roundtrip(&request).await?;
    parse_announce_v2_response(&response)
}

pub async fn announce_v2_with_pinned_operator<T: PirTransport + ?Sized>(
    transport: &mut T,
    pinned_operator: &HybridVerifyingKey,
    now_unix_seconds: i64,
) -> PirResult<AnnounceV2Verification> {
    let v = announce_v2(transport).await?;
    v.check_pinned_operator(pinned_operator, now_unix_seconds)?;
    Ok(v)
}

/// Same as [`announce`] but ALSO verifies the IdentityCert against a
/// pinned operator pubkey. Use this once you have a trustworthy way
/// to know the operator's pubkey (build-time pin, DNSSEC TXT, Nostr,
/// etc.). Fails if the cert's signature doesn't validate under
/// `pinned_operator_pubkey`, OR if the cert was signed by a different
/// operator key than expected.
///
/// `now_unix_seconds` is the wall clock the caller wants to apply for
/// the `valid_from` / `valid_until` window check. Pass `0` to skip
/// the time check.
pub async fn announce_with_pinned_operator<T: PirTransport + ?Sized>(
    transport: &mut T,
    pinned_operator_pubkey: &[u8; 32],
    now_unix_seconds: i64,
) -> PirResult<AnnounceVerification> {
    let v = announce(transport).await?;
    v.check_pinned_operator(pinned_operator_pubkey, now_unix_seconds)?;
    Ok(v)
}

fn short_hex(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(18);
    for b in &bytes[..8] {
        s.push_str(&format!("{:02x}", b));
    }
    s.push('…');
    s
}

#[cfg(test)]
mod tests;
