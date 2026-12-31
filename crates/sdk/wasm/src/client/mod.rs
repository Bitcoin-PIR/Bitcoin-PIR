//! Async PIR clients exposed to JavaScript via `wasm-bindgen`.
//!
//! Wraps [`OramClient`] from `pir-sdk-client` so browser callers get
//! the same query orchestration and attestation verification as the native
//! client, with the browser transport selected automatically on
//! `wasm32-unknown-unknown` (and `connectIroh(ticket)` for Iroh relays).
//!
//! * **Types on the JS boundary**: `ScriptHash` (`[u8; 32]`) is passed as
//!   a packed `Uint8Array` whose `length` is a multiple of 32, and
//!   `QueryResult`/`SyncResult` are returned as plain JS objects
//!   (`JsValue` built via `serde_wasm_bindgen::to_value(...)`) rather
//!   than typed classes, because the TypeScript side of the web app
//!   already deals with the JSON-shape UTXO entries that match the
//!   native [`QueryResult::to_json`](crate::WasmQueryResult) output.
//!
//! # Not wrapped: `OnionClient`
//!
//! `pir-sdk-client::OnionClient` is a pass-through to the upstream
//! `onionpir` crate, which depends on a C++ SEAL build. SEAL does not
//! compile to `wasm32-unknown-unknown`, so there is no `WasmOnionClient`
//! for now — browsers that need OnionPIR must keep the existing
//! TypeScript path (`web/src/onionpir_client.ts`) until a WASM-compatible
//! FHE backend is available.

use js_sys::{Array, Uint8Array};
use pir_channel::{MLKEM768_EK_LEN, MLKEM768_SEED_LEN};
use pir_sdk::{QueryResult, ScriptHash};
use pir_sdk_client::attest::{AttestResponse, AttestV3Verification, AttestVerification, SevStatus};
use pir_sdk_client::{
    verify_database_proof_v2_response as verify_database_proof_v2_response_payload,
    DatabaseProofPolicy, OramClient, VerifiedDatabaseRoots,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{to_js_object, WasmAtomicMetrics, WasmDatabaseCatalog};

// ─── Helpers ────────────────────────────────────────────────────────────────

/// The input `Uint8Array` is a packed concatenation of 32-byte script
/// hashes (SHA-256 of the scriptPubKey); split it into `Vec<[u8; 32]>` with
/// strict length validation so a caller who passed another width (e.g. 20
/// bytes) gets a clear error rather than a silently truncated query.
///
/// Returns a plain `String` on failure so the helper is callable from
/// native unit tests; the `#[wasm_bindgen]` methods wrap the error in
/// `JsError` at their boundary (`JsError::new` is a wasm-bindgen import
/// and panics when called on non-wasm targets).
fn unpack_script_hashes(packed: &[u8]) -> Result<Vec<ScriptHash>, String> {
    const SH_LEN: usize = pir_core::params::SCRIPT_HASH_V3_SIZE;
    if packed.len() % SH_LEN != 0 {
        return Err(format!(
            "scriptHashes length must be a multiple of {} (got {})",
            SH_LEN,
            packed.len()
        ));
    }
    Ok(packed
        .chunks_exact(SH_LEN)
        .map(|chunk| chunk.try_into().expect("chunks_exact yields SH_LEN bytes"))
        .collect())
}

/// The client's side of one hybrid attestation, kept from `attestV3` until
/// `upgradeToSecureChannelV2` consumes it: the two ephemeral secrets, and the
/// salt of the attest nonce that commits to their public keys.
struct HybridAttestSeeds {
    x25519: Zeroizing<[u8; 32]>,
    kem: Zeroizing<[u8; MLKEM768_SEED_LEN]>,
    attest_random: [u8; 32],
}

impl HybridAttestSeeds {
    fn generate() -> Result<Self, JsError> {
        let mut seeds = Self {
            x25519: Zeroizing::new([0u8; 32]),
            kem: Zeroizing::new([0u8; MLKEM768_SEED_LEN]),
            attest_random: [0u8; 32],
        };
        getrandom::getrandom(&mut seeds.x25519[..])
            .and_then(|()| getrandom::getrandom(&mut seeds.kem[..]))
            .and_then(|()| getrandom::getrandom(&mut seeds.attest_random))
            .map_err(|e| JsError::new(&format!("getrandom: {e}")))?;
        Ok(seeds)
    }

    /// The `REQ_ATTEST_V3` nonce that commits to both public keys.
    fn attest_nonce(&self) -> [u8; 32] {
        pir_sdk_client::attest::bound_nonce_v2_for(*self.x25519, *self.kem, self.attest_random)
    }
}

/// What `REQ_ATTEST_V3` came back with. `Ok(None)`: the server answered with
/// an error frame, so it has no hybrid channel (a build that predates it, or
/// one without an ML-KEM key). The classical flow is still available on the
/// connection.
pub(crate) fn hybrid_attest_outcome(
    result: pir_sdk::PirResult<AttestV3Verification>,
) -> pir_sdk::PirResult<Option<AttestV3Verification>> {
    match result {
        Ok(verified) => Ok(Some(verified)),
        Err(pir_sdk::PirError::ServerError(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The two static keys of a hybrid server, as JavaScript hands them over.
fn hybrid_server_keys(
    x25519: &[u8],
    kem_ek: &[u8],
) -> Result<([u8; 32], Box<[u8; MLKEM768_EK_LEN]>), String> {
    let x25519: [u8; 32] = x25519
        .try_into()
        .map_err(|_| format!("X25519 key must be 32 bytes, got {}", x25519.len()))?;
    let kem_ek: [u8; MLKEM768_EK_LEN] = kem_ek.try_into().map_err(|_| {
        format!(
            "ML-KEM-768 key must be {MLKEM768_EK_LEN} bytes, got {}",
            kem_ek.len()
        )
    })?;
    Ok((x25519, Box::new(kem_ek)))
}

/// 32 fresh random bytes: a nonce, a salt or encapsulation randomness.
fn random_32() -> Result<[u8; 32], JsError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| JsError::new(&format!("getrandom: {e}")))?;
    Ok(bytes)
}

/// Pretty-print a `PirError` for the JS side. We stringify via
/// `Display` (the `thiserror` output) — callers can still distinguish
/// kinds downstream by inspecting the message prefix, matching the
/// error-taxonomy placeholder in the SDK roadmap.
fn err_to_js(e: pir_sdk::PirError) -> JsError {
    JsError::new(&e.to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn parse_optional_hex_array<const N: usize>(
    field: &str,
    value: Option<String>,
) -> Result<Option<[u8; N]>, JsError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let bytes =
        hex::decode(value).map_err(|e| JsError::new(&format!("{field}: invalid hex: {e}")))?;
    let arr: [u8; N] = bytes.as_slice().try_into().map_err(|_| {
        JsError::new(&format!(
            "{field}: expected {} bytes ({} hex chars), got {} bytes",
            N,
            N * 2,
            bytes.len()
        ))
    })?;
    Ok(Some(arr))
}

fn database_proof_policy(
    expected_params_hash_hex: Option<String>,
    allowed_builder_binary_sha256_hex: Option<String>,
    allowed_builder_git_commit: Option<String>,
) -> Result<DatabaseProofPolicy, JsError> {
    let mut policy = DatabaseProofPolicy::mainnet();
    policy.expected_params_hash =
        parse_optional_hex_array::<32>("expectedParamsHashHex", expected_params_hash_hex)?;
    if let Some(hash) = parse_optional_hex_array::<32>(
        "allowedBuilderBinarySha256Hex",
        allowed_builder_binary_sha256_hex,
    )? {
        policy.allowed_builder_binary_sha256.push(hash);
    }
    if let Some(commit) = allowed_builder_git_commit {
        let commit = commit.trim();
        if !commit.is_empty() {
            policy.allowed_builder_git_commits.push(commit.to_owned());
        }
    }
    Ok(policy)
}

fn database_proof_json(roots: &VerifiedDatabaseRoots) -> serde_json::Value {
    let onion = roots.onion_layout_v2;
    serde_json::json!({
        "dbId": roots.db_id,
        "manifestRootHex": roots.manifest_root_hex(),
        "buildKind": pir_db_attest::build_kind_label(roots.build_kind),
        "fromHeight": roots.from_height,
        "fromBlockHashHex": roots.from_block_hash_hex(),
        "height": roots.height,
        "blockHashHex": roots.block_hash_hex(),
        "muhashHex": roots.muhash_hex(),
        "onionSuperRootHex": roots.onion_super_root_hex(),
        "onionEntrySize": roots.onion_entry_size,
        "proofVersion": 4,
        "onionTotalPackedEntries": onion.map(|layout| layout.total_packed_entries),
        "onionIndexBinsPerTable": onion.map(|layout| layout.index_bins_per_table),
        "onionChunkBinsPerTable": onion.map(|layout| layout.chunk_bins_per_table),
        "onionIndexSlotsPerBin": onion.map(|layout| layout.index_slots_per_bin),
        "onionIndexSlotSize": onion.map(|layout| layout.index_slot_size),
        "paramsHashHex": hex_encode(&roots.params_hash),
        "networkMagicHex": hex_encode(&roots.network_magic),
        "builderBinarySha256Hex": hex_encode(&roots.builder_binary_sha256),
        "builderGitCommit": roots.builder_git_commit,
    })
}

/// Validate and strip one complete length-prefixed PIR response frame.
///
/// The standalone TypeScript transport returns `[u32 len LE][payload]`,
/// whereas `pir-sdk-client` proof decoders intentionally accept only the
/// variant-first payload returned by `PirTransport::roundtrip`.  Keep this
/// framing boundary explicit and reject truncated or concatenated records
/// instead of guessing which shape the caller supplied.
fn database_proof_payload_from_frame(frame: &[u8]) -> Result<&[u8], String> {
    if frame.len() < 5 {
        return Err(format!(
            "database proof response frame too short: expected at least 5 bytes, got {}",
            frame.len()
        ));
    }
    let declared = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize;
    let actual = frame.len() - 4;
    if declared != actual {
        return Err(format!(
            "database proof response frame length mismatch: declared {}, got {}",
            declared, actual
        ));
    }
    Ok(&frame[4..])
}

fn query_result_option_to_json(result: &Option<QueryResult>) -> serde_json::Value {
    match result {
        None => serde_json::Value::Null,
        Some(qr) => {
            let entries: Vec<serde_json::Value> = qr
                .entries
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "txid": hex_encode(&e.txid),
                        "vout": e.vout,
                        "amountSats": e.amount_sats,
                    })
                })
                .collect();
            serde_json::json!({
                "entries": entries,
                "isWhale": qr.is_whale,
                "totalBalance": qr.total_balance(),
                "merkleVerified": qr.merkle_verified,
            })
        }
    }
}

fn query_results_to_json(results: &[Option<QueryResult>]) -> Vec<serde_json::Value> {
    results.iter().map(query_result_option_to_json).collect()
}

mod attest;
mod oram;

pub use attest::{
    verify_announce_response, verify_database_proof_v2_response, verify_raw_snp_report,
    WasmAnnounceVerification, WasmAttestVerification, WasmDatabaseProof, WasmPolicyRequirements,
};
pub use oram::WasmOramClient;

#[cfg(test)]
mod tests;

// Native-only: these tests drive the clients against `pir-runtime-core`, the
// server side of the protocol, which does not compile to wasm32.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod channel_tests;
