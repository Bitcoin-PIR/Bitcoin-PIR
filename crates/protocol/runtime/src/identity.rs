//! Server-side identity-key + operator-cert loader, plus the per-boot
//! [`ChannelManifest`] builder that REQ_ANNOUNCE serves.
//!
//! ## Two-tier signing recap
//!
//! - **Operator key** (Tier 1) lives OFFLINE on the operator's
//!   workstation. It signs an [`IdentityCert`] for each server once per
//!   identity rotation. The operator publishes the operator pubkey
//!   out-of-band (eventually via Nostr).
//! - **Identity key** (Tier 2) is held on the server's filesystem
//!   (`--identity-key-path`). At boot, the server signs a per-boot
//!   [`ChannelManifest`] that commits the current `channel_pub` plus
//!   build metadata.
//!
//! Either file missing at startup is non-fatal: the server simply runs
//! in "unannounced" mode — REQ_ANNOUNCE returns a RESP_ERROR. The
//! existing attest / handshake / query paths are unaffected. This
//! matches the project's [HUMAN-decided] boot policy: "Serve without
//! announce, log warning."
//!
//! ## Filesystem layout (operator policy, not protocol)
//!
//! The server takes paths for the key + cert via CLI flags;
//! contents are byte-blobs only (no JSON / TOML wrapping). The
//! identity-key file holds the raw 32-byte Ed25519 seed; the cert file
//! holds the bytes of [`IdentityCert::encode`]. Both files SHOULD be
//! mode `0600` and owned by the unified_server user.
//!
//! ## Threat model
//!
//! - **Cloudflared / passive middlebox**: can't forge the bundle
//!   (operator key is offline). Can drop/delay/replay — for replay,
//!   the per-boot ChannelManifest's `issued_at` lets clients apply a
//!   freshness policy.
//! - **Compromise of the on-disk identity key**: attacker can sign
//!   forged ChannelManifests with that server's identity_pubkey, but
//!   they can't move to a different `server_id` or substitute the
//!   `identity_pubkey` (those are bound in the IdentityCert signed by
//!   the offline operator key). Mitigation: operator re-signs an
//!   IdentityCert with a new identity_pubkey (rotation).
//! - **Compromise of the offline operator key**: attacker can mint
//!   IdentityCerts for any server_id, including ones the operator
//!   never set up. Mitigation: operator publishes a new operator
//!   pubkey via the out-of-band channel; clients pin the new one.

use ed25519_dalek::SigningKey;
use pir_core::merkle::Hash256;
use pir_identity::{
    hybrid::{
        sign_channel_manifest_v2, AnnouncementBundleV2, ChannelManifestV2, HybridSigningKey,
        IdentityCertV2, MLKEM768_EK_LEN,
    },
    sign_channel_manifest, AnnouncementBundle, ChannelManifest, IdentityCert, IdentityError,
};
use std::fs;
use std::io;
use std::path::Path;

/// Errors loading identity material at server startup.
#[derive(Debug)]
pub enum IdentityLoadError {
    /// File read failed (missing, no permission, etc.).
    Io { path: String, source: io::Error },
    /// Cert file failed to parse as an [`IdentityCert`].
    CertParse { path: String, source: IdentityError },
    /// Cert's `identity_pubkey` doesn't match the loaded identity key's
    /// public half. Almost certainly a deploy-time mismatch (operator
    /// signed against a different identity key than the one on disk).
    PubkeyMismatch {
        expected_from_key_file: [u8; 32],
        cert_says: [u8; 32],
    },
    /// Cert's signature failed verification (operator's own key
    /// disagrees with the signature). Indicates a corrupt cert file
    /// or a deploy mishap.
    CertSignatureInvalid(IdentityError),
}

impl std::fmt::Display for IdentityLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to read {}: {}", path, source)
            }
            Self::CertParse { path, source } => {
                write!(f, "failed to parse {}: {}", path, source)
            }
            Self::PubkeyMismatch {
                expected_from_key_file,
                cert_says,
            } => write!(
                f,
                "cert.identity_pubkey ({}) ≠ pubkey derived from key file ({})",
                hex_8(cert_says),
                hex_8(expected_from_key_file)
            ),
            Self::CertSignatureInvalid(e) => {
                write!(f, "cert signature does not verify: {}", e)
            }
        }
    }
}

impl std::error::Error for IdentityLoadError {}

fn hex_8(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(18);
    for b in &bytes[..8] {
        s.push_str(&format!("{:02x}", b));
    }
    s.push('…');
    s
}

/// In-memory bundle the unified_server holds for the duration of its
/// boot. Built once at startup from the on-disk key + cert plus the
/// boot-fresh `channel_pub`, and served verbatim on REQ_ANNOUNCE.
#[derive(Debug)]
pub struct ServerIdentity {
    /// Pre-encoded `AnnouncementBundle::encode()` bytes. Cached so
    /// REQ_ANNOUNCE is a zero-cost copy.
    pub encoded_bundle: Vec<u8>,
    /// Decoded cert — used internally for diagnostics / logging.
    pub cert: IdentityCert,
    /// Decoded manifest — same. Includes the issued_at timestamp.
    pub manifest: ChannelManifest,
}

/// Load the operator-signed [`IdentityCert`] from disk. Verifies the
/// signature against `cert.operator_pubkey`. Does NOT compare
/// `cert.operator_pubkey` against any pinned operator pubkey — that's
/// a client-side check (the server has no policy on which operator
/// signed it; it just serves what the operator deployed).
pub fn load_identity_cert(path: &Path) -> Result<IdentityCert, IdentityLoadError> {
    let bytes = fs::read(path).map_err(|e| IdentityLoadError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let cert = IdentityCert::decode(&bytes).map_err(|e| IdentityLoadError::CertParse {
        path: path.display().to_string(),
        source: e,
    })?;
    cert.verify()
        .map_err(IdentityLoadError::CertSignatureInvalid)?;
    Ok(cert)
}

/// Build the per-boot announcement bundle.
///
/// Cross-checks that `identity_key`'s public half matches
/// `cert.identity_pubkey` — a mismatch means the deploy is broken
/// (operator signed against a key the server doesn't hold) and we
/// MUST refuse to ship the bundle rather than silently produce one
/// the client will reject. Per the project's boot policy, the caller
/// (unified_server startup) downgrades this error to "log warning,
/// serve without announce".
///
/// `binary_sha256` and `git_rev` are the same values that go into
/// REPORT_DATA; passing them in (rather than recomputing) keeps the
/// announcement bundle in sync with the chip-signed attestation on
/// SEV hosts.
///
/// `issued_at` is unix-seconds. Production callers pass
/// `SystemTime::now()`'s unix epoch; tests can pin it for
/// reproducibility.
#[allow(clippy::too_many_arguments)]
pub fn build_announcement_bundle(
    identity_key: &SigningKey,
    cert: IdentityCert,
    server_id: &str,
    channel_pub: [u8; 32],
    binary_sha256: Hash256,
    git_rev: &str,
    manifest_roots: Vec<Hash256>,
    issued_at: i64,
) -> Result<ServerIdentity, IdentityLoadError> {
    let identity_pubkey = identity_key.verifying_key().to_bytes();
    if identity_pubkey != cert.identity_pubkey {
        return Err(IdentityLoadError::PubkeyMismatch {
            expected_from_key_file: identity_pubkey,
            cert_says: cert.identity_pubkey,
        });
    }
    // server_id consistency: the manifest commits to the same server_id
    // that the cert was issued for. If the operator changes the cert's
    // server_id but the unified_server is started with a different
    // identity, the bundle would be incoherent — fail loudly.
    if cert.server_id != server_id {
        return Err(IdentityLoadError::PubkeyMismatch {
            // Re-use the variant — we don't have a dedicated one and the
            // payload still tells the operator what went wrong. Encode
            // the server_id mismatch as two distinct "pubkeys" so the
            // Display impl is still useful.
            expected_from_key_file: blake_from_str(server_id),
            cert_says: blake_from_str(&cert.server_id),
        });
    }
    let manifest = sign_channel_manifest(
        identity_key,
        server_id,
        channel_pub,
        binary_sha256,
        git_rev,
        manifest_roots,
        issued_at,
    );
    let bundle = AnnouncementBundle {
        cert: cert.clone(),
        manifest: manifest.clone(),
    };
    let encoded_bundle = bundle.encode();
    Ok(ServerIdentity {
        encoded_bundle,
        cert,
        manifest,
    })
}

/// Derive a hex prefix from a string for server_id mismatch diagnostics.
fn blake_from_str(s: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    h.finalize().into()
}

/// Hybrid V2 identity bundle held in memory at boot.
#[derive(Debug)]
pub struct ServerIdentityV2 {
    pub encoded_bundle: Vec<u8>,
    pub cert: IdentityCertV2,
    pub manifest: ChannelManifestV2,
}

/// Load and verify an [`IdentityCertV2`] from disk.
pub fn load_identity_cert_v2(path: &Path) -> Result<IdentityCertV2, IdentityLoadError> {
    let bytes = fs::read(path).map_err(|e| IdentityLoadError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let cert = IdentityCertV2::decode(&bytes).map_err(|e| IdentityLoadError::CertParse {
        path: path.display().to_string(),
        source: e,
    })?;
    cert.verify()
        .map_err(IdentityLoadError::CertSignatureInvalid)?;
    Ok(cert)
}

/// Build and sign a per-boot hybrid V2 [`AnnouncementBundleV2`] binding both
/// `channel_pub` (X25519) and `channel_kem_ek` (ML-KEM-768).
#[allow(clippy::too_many_arguments)]
pub fn build_announcement_bundle_v2(
    identity_key: &HybridSigningKey,
    cert: IdentityCertV2,
    server_id: &str,
    channel_pub: [u8; 32],
    channel_kem_ek: [u8; MLKEM768_EK_LEN],
    binary_sha256: Hash256,
    git_rev: &str,
    manifest_roots: Vec<Hash256>,
    issued_at: i64,
) -> Result<ServerIdentityV2, IdentityLoadError> {
    let vk = identity_key.verifying_key();
    if vk != cert.identity_pubkey {
        return Err(IdentityLoadError::PubkeyMismatch {
            expected_from_key_file: vk.ed25519,
            cert_says: cert.identity_pubkey.ed25519,
        });
    }
    if cert.server_id != server_id {
        return Err(IdentityLoadError::PubkeyMismatch {
            expected_from_key_file: blake_from_str(server_id),
            cert_says: blake_from_str(&cert.server_id),
        });
    }
    let manifest = sign_channel_manifest_v2(
        identity_key,
        server_id,
        channel_pub,
        channel_kem_ek,
        binary_sha256,
        git_rev,
        manifest_roots,
        issued_at,
    )
    .map_err(IdentityLoadError::CertSignatureInvalid)?;
    let bundle = AnnouncementBundleV2 {
        cert: cert.clone(),
        manifest: manifest.clone(),
    };
    let encoded_bundle = bundle.encode();
    Ok(ServerIdentityV2 {
        encoded_bundle,
        cert,
        manifest,
    })
}

#[cfg(test)]
mod tests;
