//! Client-side attestation: send REQ_ATTEST, decode RESP_ATTEST, and
//! recompute the REPORT_DATA preimage to verify the server's response.
//!
//! ## What this module does
//!
//! - Frames a 32-byte client nonce as a REQ_ATTEST message and sends it
//!   over any [`PirTransport`].
//! - Decodes the response into a typed [`AttestResponse`] (the wire
//!   format mirrors `pir_runtime_core::protocol::AttestResult`).
//! - Recomputes `sha256("BPIR-ATTEST-V2" || nonce || combined_root ||
//!   binary_sha256 || server_static_pub || git_rev)` and checks that
//!   the SEV-SNP report's REPORT_DATA field (if present) carries that
//!   value.
//!
//! The V2 preimage adds `server_static_pub` — the long-lived X25519
//! public key the server generated inside its SEV-SNP guest at boot.
//! Binding the pubkey here is the foundation of the
//! browser↔unified_server encrypted channel: with this check passing,
//! the client knows the X25519 key it'll handshake against was
//! generated inside the same attested guest cloudflared can't see into.
//!
//! ## What this module does NOT do
//!
//! - **AMD VCEK chain verification.** The cert chain (ARK → ASK → VCEK
//!   → report) needs the AMD KDS endpoint and a TLS-validated PEM chain;
//!   the `bpir-admin attest` CLI tool (Slice 4) is the right place for
//!   that since it can shell out to `snpguest verify` or use the `sev`
//!   crate. This module returns the raw SEV bytes; callers are
//!   responsible for cert-chain validation.
//! - **Cross-checking binary_sha256 / git_rev / manifest_roots against
//!   operator-published expected values.** That comparison is operator-
//!   policy, not a wire-protocol concern.

use crate::protocol::encode_request;
use crate::transport::PirTransport;
use pir_core::attest::{
    build_report_data, build_report_data_v3, derive_attest_nonce, derive_attest_nonce_v2,
    extract_report_data, MLKEM768_EK_LEN,
};
use pir_core::merkle::Hash256;
use pir_sdk::{PirError, PirResult};

/// REQ_ATTEST opcode (mirrors `pir_runtime_core::protocol::REQ_ATTEST`).
pub(crate) const REQ_ATTEST: u8 = 0x05;
/// REQ_ATTEST_V3 opcode (mirrors `pir_runtime_core::protocol::REQ_ATTEST_V3`).
pub(crate) const REQ_ATTEST_V3: u8 = 0x15;
/// RESP_ATTEST opcode.
pub(crate) const RESP_ATTEST: u8 = 0x05;
/// RESP_ATTEST_V3 opcode.
pub(crate) const RESP_ATTEST_V3: u8 = 0x15;
/// Generic server-side error envelope.
const RESP_ERROR: u8 = 0xff;

/// Decoded body of a `RESP_ATTEST` message.
#[derive(Clone, Debug)]
pub struct AttestResponse {
    /// Raw signed SEV-SNP attestation report bytes (~1184 for v5).
    /// Empty if the server isn't running on a SEV-SNP guest.
    pub sev_snp_report: Vec<u8>,
    /// Per-DB manifest roots in db_id order. The all-zero hash means
    /// that DB has no `MANIFEST.toml` (legacy / un-verified state).
    pub manifest_roots: Vec<Hash256>,
    /// SHA-256 of the running binary (cached at server startup).
    pub binary_sha256: Hash256,
    /// X25519 public key the server uses for encrypted-channel
    /// handshakes. All-zero on servers that don't yet have a channel
    /// key (transitional). Bound into REPORT_DATA via the V2 layout
    /// so the chip-signed attestation authenticates this exact key.
    pub server_static_pub: [u8; 32],
    /// Git commit baked into the running binary. May be suffixed with
    /// `-dirty` if the working tree had local changes at build time, or
    /// be the literal `"unknown"` for non-git builds.
    pub git_rev: String,
    /// PEM-encoded AMD ARK certificate, when the server has the cert
    /// chain loaded. Empty on servers without `--vcek-dir` configured.
    /// Together with `ask_pem` + `vcek_pem`, the browser-side
    /// `pir-attest-verify` can chain-validate the SNP report's
    /// signature back to AMD's known root.
    pub ark_pem: Vec<u8>,
    /// PEM-encoded AMD ASK certificate (per SoC family). Empty when
    /// not loaded server-side.
    pub ask_pem: Vec<u8>,
    /// PEM-encoded per-chip + per-TCB VCEK certificate. Empty when
    /// not loaded server-side.
    pub vcek_pem: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct AttestV3Response {
    pub sev_snp_report: Vec<u8>,
    pub manifest_roots: Vec<Hash256>,
    pub binary_sha256: Hash256,
    pub server_static_pub: [u8; 32],
    pub server_static_kem_ek: Box<[u8; MLKEM768_EK_LEN]>,
    pub git_rev: String,
    pub ark_pem: Vec<u8>,
    pub ask_pem: Vec<u8>,
    pub vcek_pem: Vec<u8>,
}

/// Outcome of a V3 hybrid attest call (`REQ_ATTEST_V3`).
#[derive(Clone, Debug)]
pub struct AttestV3Verification {
    pub nonce: [u8; 32],
    pub response: AttestV3Response,
    pub expected_report_data_hash: Hash256,
    pub sev_status: SevStatus,
}

/// Outcome of an attest call: server response + locally-recomputed
/// expected REPORT_DATA + status of the SEV-SNP report binding check.
#[derive(Clone, Debug)]
pub struct AttestVerification {
    /// The 32-byte nonce the caller supplied — echoed for convenience
    /// so callers can correlate concurrent attest calls.
    pub nonce: [u8; 32],
    /// Decoded server response.
    pub response: AttestResponse,
    /// REPORT_DATA preimage hash the client recomputed locally. For
    /// the binding to be valid, the SEV report's REPORT_DATA[0..32]
    /// must equal this value.
    pub expected_report_data_hash: Hash256,
    /// Status of the REPORT_DATA binding check.
    pub sev_status: SevStatus,
}

/// SEV-SNP report binding status. `ReportDataMatch` is the only state
/// where the operator's claims (binary_sha256, manifest_roots, git_rev)
/// have *any* hardware backing — anything else is unsigned data the
/// server self-reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SevStatus {
    /// Server isn't on a SEV-SNP host (e.g. Hetzner i7-8700, dev laptop).
    /// `binary_sha256` / `manifest_roots` / `git_rev` are self-reported,
    /// not hardware-backed.
    NoSevHost,
    /// SEV-SNP report present, its REPORT_DATA matches our recomputation.
    /// Caller still needs to validate the AMD VCEK chain to anchor the
    /// signature in real silicon.
    ReportDataMatch,
    /// SEV-SNP report present but REPORT_DATA doesn't match. Either the
    /// server is lying about its manifest_roots / binary / git_rev, or
    /// there's a wire format bug. **Do not trust the self-reported
    /// fields in this case.**
    ReportDataMismatch,
    /// SEV-SNP report bytes present but too short to contain REPORT_DATA.
    /// Almost certainly a wire bug or a malformed report.
    MalformedReport,
}

/// Send REQ_ATTEST and verify the REPORT_DATA binding.
///
/// `transport` can be a [`crate::WsConnection`], a
/// [`crate::WasmWebSocketTransport`], or any test mock — the trait
/// abstracts over native and wasm32 sockets. The trait method
/// `roundtrip` already strips the outer 4-byte length prefix.
pub async fn attest<T: PirTransport + ?Sized>(
    transport: &mut T,
    nonce: [u8; 32],
) -> PirResult<AttestVerification> {
    let request = encode_request(REQ_ATTEST, &nonce);
    let response = transport.roundtrip(&request).await?;

    if response.is_empty() {
        return Err(PirError::Protocol("empty attest response".into()));
    }
    match response[0] {
        RESP_ATTEST => { /* fall through */ }
        RESP_ERROR => {
            let msg = String::from_utf8_lossy(&response[1..]).to_string();
            return Err(PirError::ServerError(msg));
        }
        v => {
            return Err(PirError::Protocol(format!(
                "unexpected response variant 0x{:02x} for attest",
                v
            )));
        }
    }

    verify_attest_response(&response, nonce)
}

/// Verify one already-received `RESP_ATTEST` payload.
///
/// This is the transport-free half of [`attest`]. Browser clients whose
/// protocol implementation must share a WebSocket with a non-Rust backend
/// (notably the standalone OnionPIR/SEAL client) use it to keep attestation
/// parsing and REPORT_DATA verification in the audited Rust implementation.
/// `response` is the response payload without the outer four-byte length
/// prefix and therefore starts with [`RESP_ATTEST`].
fn classify_sev_status(sev_snp_report: &[u8], expected: &[u8; 64]) -> SevStatus {
    if sev_snp_report.is_empty() {
        SevStatus::NoSevHost
    } else {
        match extract_report_data(sev_snp_report) {
            None => SevStatus::MalformedReport,
            Some(actual) if actual == expected.as_slice() => SevStatus::ReportDataMatch,
            Some(_) => SevStatus::ReportDataMismatch,
        }
    }
}

fn check_attest_envelope(response: &[u8], expected_opcode: u8, label: &str) -> PirResult<()> {
    if response.is_empty() {
        return Err(PirError::Protocol(format!("empty {label} response")));
    }
    match response[0] {
        op if op == expected_opcode => Ok(()),
        RESP_ERROR => Err(PirError::ServerError(
            String::from_utf8_lossy(&response[1..]).to_string(),
        )),
        v => Err(PirError::Protocol(format!(
            "unexpected response variant 0x{:02x} for {label}",
            v
        ))),
    }
}

pub fn verify_attest_response(response: &[u8], nonce: [u8; 32]) -> PirResult<AttestVerification> {
    check_attest_envelope(response, RESP_ATTEST, "attest")?;

    let parsed = decode_attest_response(&response[1..])?;
    let expected = build_report_data(
        nonce,
        &parsed.manifest_roots,
        parsed.binary_sha256,
        parsed.server_static_pub,
        &parsed.git_rev,
    );
    let mut expected_low = [0u8; 32];
    expected_low.copy_from_slice(&expected[..32]);
    let sev_status = classify_sev_status(&parsed.sev_snp_report, &expected);

    Ok(AttestVerification {
        nonce,
        response: parsed,
        expected_report_data_hash: expected_low,
        sev_status,
    })
}

/// Send `REQ_ATTEST_V3` and verify the hybrid V3 `REPORT_DATA` binding.
pub async fn attest_v3<T: PirTransport + ?Sized>(
    transport: &mut T,
    nonce: [u8; 32],
) -> PirResult<AttestV3Verification> {
    let request = encode_request(REQ_ATTEST_V3, &nonce);
    let response = transport.roundtrip(&request).await?;
    verify_attest_v3_response(&response, nonce)
}

/// Verify one already-received `RESP_ATTEST_V3` payload.
pub fn verify_attest_v3_response(
    response: &[u8],
    nonce: [u8; 32],
) -> PirResult<AttestV3Verification> {
    check_attest_envelope(response, RESP_ATTEST_V3, "attest v3")?;

    let parsed = decode_attest_v3_response(&response[1..])?;
    let expected = build_report_data_v3(
        nonce,
        &parsed.manifest_roots,
        parsed.binary_sha256,
        parsed.server_static_pub,
        &parsed.server_static_kem_ek,
        &parsed.git_rev,
    );
    let mut expected_low = [0u8; 32];
    expected_low.copy_from_slice(&expected[..32]);
    let sev_status = classify_sev_status(&parsed.sev_snp_report, &expected);

    Ok(AttestV3Verification {
        nonce,
        response: parsed,
        expected_report_data_hash: expected_low,
        sev_status,
    })
}

/// Send `REQ_ATTEST_V3` with the nonce bound to both client hybrid handshake
/// ephemeral keys (`x25519_eph_seed` + `kem_eph_seed`).
pub async fn attest_v3_with_eph_binding<T: PirTransport + ?Sized>(
    transport: &mut T,
    x25519_eph_seed: [u8; 32],
    kem_eph_seed: [u8; pir_channel::MLKEM768_SEED_LEN],
    random_32: [u8; 32],
) -> PirResult<AttestV3Verification> {
    let nonce = bound_nonce_v2_for(x25519_eph_seed, kem_eph_seed, random_32);
    attest_v3(transport, nonce).await
}

/// Recompute the hybrid V2 bound attest nonce from client ephemeral seeds.
pub fn bound_nonce_v2_for(
    x25519_eph_seed: [u8; 32],
    kem_eph_seed: [u8; pir_channel::MLKEM768_SEED_LEN],
    random_32: [u8; 32],
) -> [u8; 32] {
    let (x_pub, kem_ek) =
        pir_channel::hybrid_client_eph_pubs_from_seeds(x25519_eph_seed, kem_eph_seed);
    derive_attest_nonce_v2(x_pub, &kem_ek, random_32)
}

/// Send REQ_ATTEST with the nonce *bound* to the client's handshake
/// ephemeral pubkey, so the chip-signed REPORT_DATA commits to *this*
/// handshake — not a stale or replayed attestation.
///
/// Concretely: `nonce = derive_attest_nonce(eph_pub_from_seed(eph_seed),
/// random_32)`. The same `eph_seed` MUST be threaded into the
/// subsequent [`crate::channel::establish`] call so the eph pubkey
/// committed-to in REPORT_DATA equals the eph pubkey sent in
/// REQ_HANDSHAKE.
///
/// `random_32` MUST be a fresh CSPRNG draw per call (Os entropy in
/// production; deterministic in tests for reproducibility).
///
/// The returned [`AttestVerification`] is the same shape as
/// [`attest`]'s — its `expected_report_data_hash` was computed using
/// the derived nonce, so the existing `sev_status` semantics apply
/// (e.g. `ReportDataMatch` proves the SEV report covers both the
/// server's static pubkey AND this handshake's client ephemeral).
pub async fn attest_with_eph_binding<T: PirTransport + ?Sized>(
    transport: &mut T,
    eph_seed: [u8; 32],
    random_32: [u8; 32],
) -> PirResult<AttestVerification> {
    let client_eph_pub = pir_channel::eph_pub_from_seed(eph_seed);
    let nonce = derive_attest_nonce(client_eph_pub, random_32);
    attest(transport, nonce).await
}

/// Recompute the bound attest nonce from an `eph_seed` + `random_32`.
/// Useful for tests / inspectors that want to compare a captured
/// `AttestVerification::nonce` against the binding it should encode.
pub fn bound_nonce_for(eph_seed: [u8; 32], random_32: [u8; 32]) -> [u8; 32] {
    let client_eph_pub = pir_channel::eph_pub_from_seed(eph_seed);
    derive_attest_nonce(client_eph_pub, random_32)
}

/// The fields every attest response starts with: SEV-SNP report, manifest
/// roots, binary SHA-256, server static X25519 key.
type AttestPrefix = (Vec<u8>, Vec<Hash256>, Hash256, [u8; 32]);

/// The fields every attest response ends with: git revision, then the ARK,
/// ASK and VCEK certificates (PEM).
type AttestSuffix = (String, Vec<u8>, Vec<u8>, Vec<u8>);

fn decode_attest_prefix(data: &[u8], pos: &mut usize) -> PirResult<AttestPrefix> {
    if data.len() - *pos < 4 {
        return Err(PirError::Protocol(
            "attest response missing sev_report length".into(),
        ));
    }
    let sev_len = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + sev_len > data.len() {
        return Err(PirError::Protocol("truncated sev_snp_report".into()));
    }
    let sev_snp_report = data[*pos..*pos + sev_len].to_vec();
    *pos += sev_len;

    if *pos >= data.len() {
        return Err(PirError::Protocol(
            "attest response missing manifest count".into(),
        ));
    }
    let n_roots = data[*pos] as usize;
    *pos += 1;
    if *pos + n_roots * 32 > data.len() {
        return Err(PirError::Protocol("truncated manifest roots".into()));
    }
    let mut manifest_roots = Vec::with_capacity(n_roots);
    for _ in 0..n_roots {
        let mut root = [0u8; 32];
        root.copy_from_slice(&data[*pos..*pos + 32]);
        manifest_roots.push(root);
        *pos += 32;
    }

    if *pos + 32 > data.len() {
        return Err(PirError::Protocol("truncated binary_sha256".into()));
    }
    let mut binary_sha256 = [0u8; 32];
    binary_sha256.copy_from_slice(&data[*pos..*pos + 32]);
    *pos += 32;

    if *pos + 32 > data.len() {
        return Err(PirError::Protocol("truncated server_static_pub".into()));
    }
    let mut server_static_pub = [0u8; 32];
    server_static_pub.copy_from_slice(&data[*pos..*pos + 32]);
    *pos += 32;

    Ok((
        sev_snp_report,
        manifest_roots,
        binary_sha256,
        server_static_pub,
    ))
}

fn decode_attest_suffix(data: &[u8], pos: &mut usize) -> PirResult<AttestSuffix> {
    if *pos + 2 > data.len() {
        return Err(PirError::Protocol("truncated git_rev length".into()));
    }
    let git_len = u16::from_le_bytes(data[*pos..*pos + 2].try_into().unwrap()) as usize;
    *pos += 2;
    if *pos + git_len > data.len() {
        return Err(PirError::Protocol("truncated git_rev bytes".into()));
    }
    let git_rev = String::from_utf8_lossy(&data[*pos..*pos + git_len]).to_string();
    *pos += git_len;

    let ark_pem = decode_lp_bytes_u32_or_empty(data, pos)
        .map_err(|e| PirError::Protocol(format!("ark_pem: {}", e)))?;
    let ask_pem = decode_lp_bytes_u32_or_empty(data, pos)
        .map_err(|e| PirError::Protocol(format!("ask_pem: {}", e)))?;
    let vcek_pem = decode_lp_bytes_u32_or_empty(data, pos)
        .map_err(|e| PirError::Protocol(format!("vcek_pem: {}", e)))?;

    Ok((git_rev, ark_pem, ask_pem, vcek_pem))
}

/// Mirror of `pir_runtime_core::protocol::decode_attest_result`. Kept
/// here so pir-sdk-client doesn't need to depend on pir-runtime-core
/// (which pulls in libdpf, memmap2, and other server-side deps).
fn decode_attest_response(data: &[u8]) -> PirResult<AttestResponse> {
    let mut pos = 0;
    let (sev_snp_report, manifest_roots, binary_sha256, server_static_pub) =
        decode_attest_prefix(data, &mut pos)?;
    let (git_rev, ark_pem, ask_pem, vcek_pem) = decode_attest_suffix(data, &mut pos)?;

    Ok(AttestResponse {
        sev_snp_report,
        manifest_roots,
        binary_sha256,
        server_static_pub,
        git_rev,
        ark_pem,
        ask_pem,
        vcek_pem,
    })
}

fn decode_attest_v3_response(data: &[u8]) -> PirResult<AttestV3Response> {
    let mut pos = 0;
    let (sev_snp_report, manifest_roots, binary_sha256, server_static_pub) =
        decode_attest_prefix(data, &mut pos)?;
    if pos + MLKEM768_EK_LEN > data.len() {
        return Err(PirError::Protocol(
            "truncated server_static_kem_ek (V3 attest)".into(),
        ));
    }
    let mut ek = [0u8; MLKEM768_EK_LEN];
    ek.copy_from_slice(&data[pos..pos + MLKEM768_EK_LEN]);
    pos += MLKEM768_EK_LEN;
    let (git_rev, ark_pem, ask_pem, vcek_pem) = decode_attest_suffix(data, &mut pos)?;

    Ok(AttestV3Response {
        sev_snp_report,
        manifest_roots,
        binary_sha256,
        server_static_pub,
        server_static_kem_ek: Box::new(ek),
        git_rev,
        ark_pem,
        ask_pem,
        vcek_pem,
    })
}

/// Read a length-prefixed binary blob from `data` at `pos`, advancing
/// `pos`. Returns empty if `pos` is at end-of-buffer (back-compat with
/// pre-Slice-D.2 servers that don't emit cert fields).
fn decode_lp_bytes_u32_or_empty(data: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    if *pos == data.len() {
        return Ok(Vec::new());
    }
    if *pos + 4 > data.len() {
        return Err(format!(
            "truncated u32 length prefix at pos {} (len={})",
            *pos,
            data.len()
        ));
    }
    let n = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + n > data.len() {
        return Err(format!(
            "body truncated: claimed {} bytes, have {}",
            n,
            data.len() - *pos
        ));
    }
    let body = data[*pos..*pos + n].to_vec();
    *pos += n;
    Ok(body)
}

#[cfg(test)]
mod tests;
