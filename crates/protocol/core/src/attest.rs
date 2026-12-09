//! Attestation helpers shared by server and client.
//!
//! The pure-crypto pieces of the BPIR attestation flow live here so both
//! the server (which fetches the SEV-SNP report) and the client (which
//! verifies it) compute the same canonical REPORT_DATA preimage. Anything
//! platform-specific (the `/dev/sev-guest` ioctl, AMD VCEK chain
//! verification) lives in the consuming crates.
//!
//! ## REPORT_DATA layout (V2)
//!
//! SEV-SNP attestation reports include 64 bytes of attester-supplied
//! "user data". BPIR uses the first 32 bytes for a SHA-256 commitment,
//! leaving the trailing 32 bytes zero so the layout can be extended
//! later without re-keying the verifier:
//!
//! ```text
//! report_data[ 0..32] = sha256(BPIR-ATTEST-V2
//!                              || nonce                (32 B)
//!                              || combined_root        (32 B)  // sha256(root_0 || root_1 || ...)
//!                              || binary_sha256        (32 B)
//!                              || server_static_pub    (32 B)  // X25519 channel pubkey
//!                              || git_rev_utf8)
//! report_data[32..64] = 0x00 * 32
//! ```
//!
//! The domain tag `BPIR-ATTEST-V2` ensures collisions with V1 (or any
//! unrelated protocol that may want its own REPORT_DATA derivation)
//! cannot be confused for valid attestations.
//!
//! ## Why server_static_pub is in the preimage
//!
//! The V2 layout binds a long-lived X25519 public key — generated
//! inside the SEV-SNP guest at boot — into the chip-signed report.
//! That lets browser clients establish an encrypted+authenticated
//! channel directly to `unified_server` without trusting cloudflared
//! (which sits between the browser and the guest, terminating TLS at
//! the tunnel edge and seeing plaintext PIR traffic today).
//!
//! Concretely: client sends an ephemeral X25519 pubkey + nonce,
//! server's ECDH peer is its long-lived `server_static_pub` (so the
//! handshake derives a key that depends on the attested-once static
//! key + a fresh per-session ephemeral pair → forward secrecy + chip-
//! attested identity).
//!
//! ## V1 → V2 migration
//!
//! V1 (no pubkey, tag `BPIR-ATTEST-V1`) is gone. There is no
//! coexistence path: a V1 verifier checking a V2 report's
//! REPORT_DATA fails loudly (mismatch), which is the correct
//! behaviour — silently mis-validating an unbound pubkey would let
//! cloudflared substitute its own key.

use crate::merkle::{sha256, Hash256};

/// Length of an X25519 public key (RFC 7748 §6.1).
pub const X25519_PUBKEY_LEN: usize = 32;

/// Length of an ML-KEM-768 encapsulation key (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;

/// Domain-separation tag prefixed to the REPORT_DATA preimage.
///
/// Bumped from `V1` to `V2` when `server_static_pub` was added to the
/// preimage — see module docs for the migration story.
pub const REPORT_DATA_DOMAIN_TAG: &[u8] = b"BPIR-ATTEST-V2";

/// Domain-separation tag for V3 hybrid attestation (`X25519 + ML-KEM-768`).
pub const REPORT_DATA_V3_DOMAIN_TAG: &[u8] = b"BPIR-ATTEST-V3";

/// Domain-separation tag for the *attest nonce* derivation that binds
/// the client's handshake ephemeral pubkey into the chip-signed
/// REPORT_DATA. Distinct from [`REPORT_DATA_DOMAIN_TAG`] so a verifier
/// cannot confuse a nonce preimage with a REPORT_DATA preimage.
pub const ATTEST_NONCE_DOMAIN_TAG: &[u8] = b"BPIR-ATTEST-NONCE-V1";

/// Domain-separation tag for V2 hybrid attest nonce binding both the client
/// X25519 ephemeral public key and its ML-KEM-768 encapsulation key digest.
pub const ATTEST_NONCE_V2_DOMAIN_TAG: &[u8] = b"BPIR-ATTEST-NONCE-V2";

/// Derive the 32-byte attest nonce so the SEV-SNP report's REPORT_DATA
/// commits to *this specific* client handshake ephemeral pubkey:
///
/// ```text
/// attest_nonce = sha256(BPIR-ATTEST-NONCE-V1 || client_eph_pub || random_32)
/// ```
///
/// The bound nonce is what gets passed to [`build_report_data`] as the
/// `nonce` argument (and ultimately to the server's REQ_ATTEST). On the
/// verifier side, the client recomputes this value from the same
/// `client_eph_pub` (which it controls — it's the public half of the
/// X25519 ephemeral the client will use in REQ_HANDSHAKE) plus the
/// `random_32` it generated; if the chip-signed REPORT_DATA matches the
/// reconstructed preimage, the attestation provably covers this
/// handshake — not a stale or replayed one.
///
/// `random_32` MUST come from a CSPRNG. Production callers feed it
/// from `OsRng` / `getrandom`. Tests can pass a fixed value for
/// reproducibility.
pub fn derive_attest_nonce(
    client_eph_pub: [u8; X25519_PUBKEY_LEN],
    random_32: [u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(ATTEST_NONCE_DOMAIN_TAG.len() + X25519_PUBKEY_LEN + 32);
    preimage.extend_from_slice(ATTEST_NONCE_DOMAIN_TAG);
    preimage.extend_from_slice(&client_eph_pub);
    preimage.extend_from_slice(&random_32);
    sha256(&preimage)
}

/// Derive the 32-byte hybrid attest nonce binding both the client's X25519
/// ephemeral pubkey and its ML-KEM-768 encapsulation key digest.
pub fn derive_attest_nonce_v2(
    client_eph_x25519: [u8; X25519_PUBKEY_LEN],
    client_eph_kem_ek: &[u8; MLKEM768_EK_LEN],
    random_32: [u8; 32],
) -> [u8; 32] {
    let kem_digest = sha256(client_eph_kem_ek);
    let mut preimage =
        Vec::with_capacity(ATTEST_NONCE_V2_DOMAIN_TAG.len() + X25519_PUBKEY_LEN + 32 + 32);
    preimage.extend_from_slice(ATTEST_NONCE_V2_DOMAIN_TAG);
    preimage.extend_from_slice(&client_eph_x25519);
    preimage.extend_from_slice(&kem_digest);
    preimage.extend_from_slice(&random_32);
    sha256(&preimage)
}

/// Concatenate per-DB manifest roots and hash, producing the single
/// "combined manifest root" that goes into REPORT_DATA. Empty input
/// returns the all-zero hash so a server with no manifests still has
/// a deterministic value.
///
/// Order matters: this hashes `roots[0] || roots[1] || ...`. Callers
/// must agree on iteration order (BPIR uses db_id order).
pub fn combine_manifest_roots(roots: &[Hash256]) -> Hash256 {
    if roots.is_empty() {
        return [0u8; 32];
    }
    let mut concat = Vec::with_capacity(roots.len() * 32);
    for r in roots {
        concat.extend_from_slice(r);
    }
    sha256(&concat)
}

/// Domain-separation tag for the per-database root a Direct-ORAM-only server
/// (`oram_server`) attests (see [`oram_only_manifest_root`]).
pub const ORAM_ONLY_ROOT_DOMAIN_TAG: &[u8] = b"BPIR-ORAM-ONLY-ROOT-V1";

/// The per-database root an ORAM-only server attests in place of the
/// manifest root: `sha256(BPIR-ORAM-ONLY-ROOT-V1 || manifest_root)`.
///
/// Such a server holds none of the PIR table files the manifest lists. It
/// checks the manifest's exact bytes against the attested build evidence and
/// serves only Direct ORAM built from the manifest's `[direct_oram]` inputs.
/// Attesting the bare manifest root would claim the listed files, so it
/// attests this derived value: an ORAM client recomputes it from the proof's
/// manifest root, while a DPF or HarmonyPIR client never matches it.
pub fn oram_only_manifest_root(manifest_root: &Hash256) -> Hash256 {
    let mut preimage = Vec::with_capacity(ORAM_ONLY_ROOT_DOMAIN_TAG.len() + manifest_root.len());
    preimage.extend_from_slice(ORAM_ONLY_ROOT_DOMAIN_TAG);
    preimage.extend_from_slice(manifest_root);
    sha256(&preimage)
}

/// Build the 64-byte REPORT_DATA payload that gets passed into
/// `/dev/sev-guest`'s SNP_GET_REPORT ioctl.
///
/// See module docs for the exact V2 layout. The high 32 bytes are zero
/// today; clients verify the low 32 bytes match a fresh recomputation.
///
/// `server_static_pub` is the X25519 public half of the long-lived
/// channel key the server generates inside the SEV-SNP guest at boot.
/// Binding it here means a verifier with the chip-signed report can
/// trust that subsequent encrypted-channel handshakes terminate inside
/// the same attested guest (cloudflared can't substitute its own key).
/// Pass `[0u8; 32]` if the server has no channel key yet (transitional;
/// any production server should have one).
pub fn build_report_data(
    nonce: [u8; 32],
    manifest_roots: &[Hash256],
    binary_sha256: Hash256,
    server_static_pub: [u8; X25519_PUBKEY_LEN],
    git_rev: &str,
) -> [u8; 64] {
    let combined_root = combine_manifest_roots(manifest_roots);

    let mut preimage =
        Vec::with_capacity(REPORT_DATA_DOMAIN_TAG.len() + 32 + 32 + 32 + 32 + git_rev.len());
    preimage.extend_from_slice(REPORT_DATA_DOMAIN_TAG);
    preimage.extend_from_slice(&nonce);
    preimage.extend_from_slice(&combined_root);
    preimage.extend_from_slice(&binary_sha256);
    preimage.extend_from_slice(&server_static_pub);
    preimage.extend_from_slice(git_rev.as_bytes());

    let h = sha256(&preimage);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&h);
    out
}

/// Build the V3 hybrid 64-byte REPORT_DATA payload binding both the server's
/// X25519 static pubkey and its ML-KEM-768 encapsulation key digest.
pub fn build_report_data_v3(
    nonce: [u8; 32],
    manifest_roots: &[Hash256],
    binary_sha256: Hash256,
    server_static_pub: [u8; X25519_PUBKEY_LEN],
    server_static_kem_ek: &[u8; MLKEM768_EK_LEN],
    git_rev: &str,
) -> [u8; 64] {
    let combined_root = combine_manifest_roots(manifest_roots);
    let kem_digest = sha256(server_static_kem_ek);

    let mut preimage = Vec::with_capacity(
        REPORT_DATA_V3_DOMAIN_TAG.len() + 32 + 32 + 32 + 32 + 32 + git_rev.len(),
    );
    preimage.extend_from_slice(REPORT_DATA_V3_DOMAIN_TAG);
    preimage.extend_from_slice(&nonce);
    preimage.extend_from_slice(&combined_root);
    preimage.extend_from_slice(&binary_sha256);
    preimage.extend_from_slice(&server_static_pub);
    preimage.extend_from_slice(&kem_digest);
    preimage.extend_from_slice(git_rev.as_bytes());

    let h = sha256(&preimage);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&h);
    out
}

/// Offset of the REPORT_DATA field inside an SEV-SNP attestation
/// report (version 2 / version 5; the field's position is stable
/// across both). Use this to extract the 64-byte field from a raw
/// report blob for verification.
pub const SEV_SNP_REPORT_DATA_OFFSET: usize = 0x50;

/// Length of REPORT_DATA in the SEV-SNP report.
pub const SEV_SNP_REPORT_DATA_LEN: usize = 64;

/// Extract the REPORT_DATA field from a raw SEV-SNP report.
/// Returns `None` if the report is too short to contain the field.
pub fn extract_report_data(report: &[u8]) -> Option<&[u8]> {
    let end = SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN;
    if report.len() < end {
        return None;
    }
    Some(&report[SEV_SNP_REPORT_DATA_OFFSET..end])
}

#[cfg(test)]
mod tests;
