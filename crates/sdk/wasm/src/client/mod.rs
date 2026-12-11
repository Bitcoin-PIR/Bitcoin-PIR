//! Async PIR clients exposed to JavaScript via `wasm-bindgen`.
//!
//! Wraps the native [`DpfClient`] and [`HarmonyClient`] from
//! `pir-sdk-client` so browser callers get the same query orchestration,
//! Merkle verification, and padding invariants the native clients provide
//! — with the only differences being:
//!
//! * **Transport**: the wrapped clients auto-select
//!   [`WasmWebSocketTransport`] at connect time on `wasm32-unknown-unknown`
//!   (via the `cfg(target_arch = "wasm32")` branch inside
//!   `pir-sdk-client::DpfClient::connect` / `HarmonyClient::connect`), so
//!   JS callers never touch the transport layer directly.
//! * **Types on the JS boundary**: `ScriptHash` (`[u8; 20]`) is passed as
//!   a packed `Uint8Array` whose `length` is a multiple of 20, and
//!   `QueryResult`/`SyncResult` are returned as plain JS objects
//!   (`JsValue` built via `serde_wasm_bindgen::to_value(...)`) rather
//!   than typed classes, because the TypeScript side of the web app
//!   already deals with the JSON-shape UTXO entries that match the
//!   native [`QueryResult::to_json`](crate::WasmQueryResult) output.
//!
//! 🔒 Padding invariants (K=75 INDEX / K_CHUNK=80 CHUNK / 25-MERKLE) are
//! enforced inside the native clients — this wrapper is a thin translation
//! layer and must not bypass them. See `CLAUDE.md` → "Query Padding".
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
use pir_sdk::{DualSchemaPirClient, PirClient, QueryResult, ScriptHash, ScriptKey, SyncResult};
use pir_sdk_client::attest::{AttestResponse, AttestV3Verification, AttestVerification, SevStatus};
use pir_sdk_client::{
    verify_database_proof_v2_response as verify_database_proof_v2_response_payload,
    DatabaseProofPolicy, DpfClient, HarmonyClient, OramClient, VerifiedDatabaseRoots, PRP_FASTPRP,
    PRP_FASTPRP_256, PRP_HMR12, PRP_HMR12_256,
};
#[cfg(target_arch = "wasm32")]
use pir_sdk_client::{HintProgress, WasmIrohTransport};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{to_js_object, WasmAtomicMetrics, WasmDatabaseCatalog, WasmQueryResult};

// These symbols are only referenced from wasm32-gated bridges below, so
// keep their imports gated too — on native we only compile recorder-impl
// unit tests that use native types directly.
#[cfg(target_arch = "wasm32")]
use pir_sdk::{ConnectionState, StateListener, SyncProgress};
#[cfg(target_arch = "wasm32")]
use send_wrapper::SendWrapper;
#[cfg(target_arch = "wasm32")]
use std::sync::Arc;

// ─── Helpers ────────────────────────────────────────────────────────────────

/// The input `Uint8Array` is a packed concatenation of 20-byte script
/// hashes; split it into `Vec<[u8; 20]>` with strict length validation so
/// a caller who forgot the padding (e.g. passed 19 bytes) gets a clear
/// error rather than a silently truncated query.
///
/// Returns a plain `String` on failure so the helper is callable from
/// native unit tests; the `#[wasm_bindgen]` methods wrap the error in
/// `JsError` at their boundary (`JsError::new` is a wasm-bindgen import
/// and panics when called on non-wasm targets).
fn unpack_script_hashes(packed: &[u8]) -> Result<Vec<ScriptHash>, String> {
    const SH_LEN: usize = 20;
    if packed.len() % SH_LEN != 0 {
        return Err(format!(
            "scriptHashes length must be a multiple of {} (got {})",
            SH_LEN,
            packed.len()
        ));
    }
    let n = packed.len() / SH_LEN;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut sh = [0u8; SH_LEN];
        sh.copy_from_slice(&packed[i * SH_LEN..(i + 1) * SH_LEN]);
        out.push(sh);
    }
    Ok(out)
}

/// Unpack a schema-discriminated concatenation. Never infer the width from
/// packed.len(): 160 bytes is valid for both eight V2 and five V3 keys.
fn unpack_script_keys(packed: &[u8], schema_version: u8) -> Result<Vec<ScriptKey>, String> {
    let key_len = match schema_version {
        2 => 20,
        3 => 32,
        other => return Err(format!("unsupported schema version {other}")),
    };
    if packed.len() % key_len != 0 {
        return Err(format!(
            "scriptKeys length must be a multiple of {key_len} for schema {schema_version} (got {})",
            packed.len()
        ));
    }
    Ok(packed
        .chunks_exact(key_len)
        .map(|chunk| {
            if key_len == 20 {
                ScriptKey::Hash160(chunk.try_into().unwrap())
            } else {
                ScriptKey::Sha256(chunk.try_into().unwrap())
            }
        })
        .collect())
}

/// Same one-byte PRP backend validation the `#[wasm_bindgen]` setters
/// use, factored out so unit tests can exercise it without constructing
/// a `JsError` (which panics on native).
fn validate_prp_backend(backend: u8) -> Result<(), String> {
    if !matches!(
        backend,
        PRP_HMR12 | PRP_FASTPRP | PRP_HMR12_256 | PRP_FASTPRP_256
    ) {
        return Err(format!(
            "unknown PRP backend: {} (use PRP_HMR12={}, PRP_FASTPRP={}, PRP_HMR12_256={}, or PRP_FASTPRP_256={}; \
             PRP_ALF=2 was removed 2026-05-12)",
            backend, PRP_HMR12, PRP_FASTPRP, PRP_HMR12_256, PRP_FASTPRP_256
        ));
    }
    Ok(())
}

/// Same 16-byte master-key validation the `#[wasm_bindgen]` setter
/// uses, factored out for native-side unit tests (see
/// `validate_prp_backend` for the `JsError`-panic rationale).
fn validate_master_key_len(len: usize) -> Result<(), String> {
    if len != 16 {
        return Err(format!("masterKey must be 16 bytes (got {})", len));
    }
    Ok(())
}

/// 32-byte master-key validation for `setMasterKey256`.
fn validate_master_key_256_len(len: usize) -> Result<(), String> {
    if len != 32 {
        return Err(format!("masterKey256 must be 32 bytes (got {})", len));
    }
    Ok(())
}

type AttestSeedSlots = [Option<[u8; 32]>; 2];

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

type HybridAttestSeedSlots = [Option<HybridAttestSeeds>; 2];

/// Invalidate the previous attestation/handshake binding, of either channel
/// kind, before any fallible part of a new attestation attempt. If the
/// request fails, no stale seed can be reused by a later secure-channel
/// upgrade, and the last attestation alone decides which upgrade can run.
fn begin_attest_attempt(
    classical: &mut AttestSeedSlots,
    hybrid: &mut HybridAttestSeedSlots,
    server_index: usize,
) {
    classical[server_index] = None;
    hybrid[server_index] = None;
}

/// Consume the binding before the fallible handshake starts. A failed
/// handshake therefore requires a fresh attestation instead of permitting a
/// replay with the same ephemeral key.
fn take_attest_seed(slots: &mut AttestSeedSlots, server_index: usize) -> Option<[u8; 32]> {
    slots[server_index].take()
}

/// [`take_attest_seed`] for the hybrid channel.
fn take_hybrid_attest_seeds(
    slots: &mut HybridAttestSeedSlots,
    server_index: usize,
) -> Option<HybridAttestSeeds> {
    slots[server_index].take()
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
        "bucketSuperRootHex": roots.bucket_super_root_hex(),
        "onionSuperRootHex": roots.onion_super_root_hex(),
        "onionEntrySize": roots.onion_entry_size,
        "proofVersion": match onion {
            Some(layout) if layout.in_bin_merkle_levels != 0 => 3,
            Some(_) => 2,
            None => 1,
        },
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

/// Build the JS-facing JSON shape of a `SyncResult`.
fn sync_result_to_json(sync: &SyncResult) -> serde_json::Value {
    let results: Vec<serde_json::Value> = sync
        .results
        .iter()
        .map(query_result_option_to_json)
        .collect();

    serde_json::json!({
        "results": results,
        "syncedHeight": sync.synced_height,
        "wasFreshSync": sync.was_fresh_sync,
    })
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

// ─── JS callback bridges (wasm32-only) ─────────────────────────────────────
//
// These wrap a `js_sys::Function` so it can be handed to the native
// `DpfClient` through the `StateListener` / `SyncProgress` traits.
//
// `js_sys::Function` is `!Send + !Sync` — it's a handle into the browser's
// single-threaded event loop — but both traits require `Send + Sync`.
// `send_wrapper::SendWrapper<T>` lies about the bound (`unsafe impl Send +
// Sync`) and panics on cross-thread access. This is sound on wasm32 since
// `wasm-bindgen-futures` runs everything on the single JS event loop; on
// native the wrapper doesn't exist and these bridges aren't compiled.

/// `StateListener` adapter that forwards each transition to a JS
/// function as a single `string` argument matching
/// [`ConnectionState::as_str`].
#[cfg(target_arch = "wasm32")]
struct JsStateListener {
    cb: SendWrapper<js_sys::Function>,
}

#[cfg(target_arch = "wasm32")]
impl StateListener for JsStateListener {
    fn on_state_change(&self, state: ConnectionState) {
        // Best-effort — a throwing JS callback shouldn't take the client
        // down, so we drop the Result.
        let _ = (*self.cb).call1(&JsValue::NULL, &JsValue::from_str(state.as_str()));
    }
}

/// `SyncProgress` adapter that serialises each event as a plain JSON
/// object and invokes the JS function with one argument.
///
/// Event shapes (`type` discriminates):
/// * `{ type: "step_start", stepIndex, totalSteps, description }`
/// * `{ type: "step_progress", stepIndex, progress }`
/// * `{ type: "step_complete", stepIndex }`
/// * `{ type: "complete", syncedHeight }`
/// * `{ type: "error", message }`
#[cfg(target_arch = "wasm32")]
struct JsSyncProgress {
    cb: SendWrapper<js_sys::Function>,
}

#[cfg(target_arch = "wasm32")]
impl JsSyncProgress {
    fn emit(&self, event: serde_json::Value) {
        let val = to_js_object(&event);
        let _ = (*self.cb).call1(&JsValue::NULL, &val);
    }
}

#[cfg(target_arch = "wasm32")]
impl SyncProgress for JsSyncProgress {
    fn on_step_start(&self, step_index: usize, total_steps: usize, description: &str) {
        self.emit(serde_json::json!({
            "type": "step_start",
            "stepIndex": step_index,
            "totalSteps": total_steps,
            "description": description,
        }));
    }

    fn on_step_progress(&self, step_index: usize, progress: f32) {
        self.emit(serde_json::json!({
            "type": "step_progress",
            "stepIndex": step_index,
            "progress": progress,
        }));
    }

    fn on_step_complete(&self, step_index: usize) {
        self.emit(serde_json::json!({
            "type": "step_complete",
            "stepIndex": step_index,
        }));
    }

    fn on_complete(&self, synced_height: u32) {
        self.emit(serde_json::json!({
            "type": "complete",
            "syncedHeight": synced_height,
        }));
    }

    fn on_error(&self, error: &pir_sdk::PirError) {
        self.emit(serde_json::json!({
            "type": "error",
            "message": error.to_string(),
        }));
    }
}

/// `HintProgress` adapter that serialises each per-group event as a
/// plain JSON object and invokes the JS function with one argument.
///
/// Event shape: `{ done: number, total: number, phase: "index" | "chunk" }`.
/// `done` is the running count of groups whose hints have been loaded;
/// `total` is the constant `index_k + chunk_k` (typically 155 for the
/// production HarmonyPIR config). The callback fires once per main
/// group on a fresh fetch, or once with `done === total` on a cache
/// hit / already-loaded state.
#[cfg(target_arch = "wasm32")]
struct JsHintProgress {
    cb: SendWrapper<js_sys::Function>,
}

#[cfg(target_arch = "wasm32")]
impl HintProgress for JsHintProgress {
    fn on_group_complete(&self, done: u32, total: u32, phase: &str) {
        let event = serde_json::json!({
            "done": done,
            "total": total,
            "phase": phase,
        });
        let val = to_js_object(&event);
        // Best-effort — a throwing JS callback shouldn't take the hint
        // fetch down, so we drop the Result.
        let _ = (*self.cb).call1(&JsValue::NULL, &val);
    }
}

// ─── WasmSyncResult ─────────────────────────────────────────────────────────

/// WASM wrapper for [`SyncResult`].
///
/// Exposes the merged per-script-hash results plus sync metadata
/// (`syncedHeight`, `wasFreshSync`). Entries are surfaced both as
/// individual [`WasmQueryResult`] objects (so callers that already use
/// the typed class get the same API) and as a JSON blob (so callers that
/// just want to splat the result into a UI get a plain object).
#[wasm_bindgen]
pub struct WasmSyncResult {
    inner: SyncResult,
}

#[wasm_bindgen]
impl WasmSyncResult {
    /// Number of per-script-hash result slots (= length of the input
    /// `scriptHashes` array passed to `sync`).
    #[wasm_bindgen(getter, js_name = resultCount)]
    pub fn result_count(&self) -> usize {
        self.inner.results.len()
    }

    /// Synced height — the tip height the final merged result reflects.
    ///
    /// For servers that don't publish a height (legacy Harmony without
    /// `REQ_GET_DB_CATALOG`), this is `0`. See `CLAUDE.md` →
    /// "HarmonyClient REQ_GET_DB_CATALOG with legacy fallback" for the
    /// upgrade path.
    #[wasm_bindgen(getter, js_name = syncedHeight)]
    pub fn synced_height(&self) -> u32 {
        self.inner.synced_height
    }

    /// Whether the sync started from a fresh snapshot (vs an incremental
    /// delta chain from a previous height).
    #[wasm_bindgen(getter, js_name = wasFreshSync)]
    pub fn was_fresh_sync(&self) -> bool {
        self.inner.was_fresh_sync
    }

    /// Get the per-script-hash [`WasmQueryResult`] at `index`, or `null`
    /// if the script hash was not found (and Merkle-verified absent when
    /// the DB publishes commitments).
    ///
    /// Mirrors the `results: Vec<Option<QueryResult>>` shape of the
    /// underlying sync: `None` = not found, `Some(qr)` with
    /// `merkleVerified = false` = unverified or failed result.
    #[wasm_bindgen(js_name = getResult)]
    pub fn get_result(&self, index: usize) -> Option<WasmQueryResult> {
        self.inner
            .results
            .get(index)
            .and_then(|r| r.as_ref())
            .cloned()
            .map(WasmQueryResult::from_native)
    }

    /// Convert the full sync result to a plain JSON object.
    ///
    /// Shape:
    /// ```json
    /// {
    ///   "results": [
    ///     null,
    ///     { "entries": [...], "isWhale": false,
    ///       "totalBalance": 0, "merkleVerified": true }
    ///   ],
    ///   "syncedHeight": 900000,
    ///   "wasFreshSync": true
    /// }
    /// ```
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> JsValue {
        to_js_object(&sync_result_to_json(&self.inner))
    }
}

mod attest;
mod dpf;
mod harmony;
mod oram;

pub use attest::{
    verify_announce_response, verify_database_proof_v2_response, verify_raw_snp_report,
    WasmAnnounceVerification, WasmAttestVerification, WasmDatabaseProof, WasmPolicyRequirements,
};
pub use dpf::WasmDpfClient;
pub use harmony::WasmHarmonyClient;
pub use oram::{prp_fastprp, prp_fastprp_256, prp_hmr12, prp_hmr12_256, WasmOramClient};

#[cfg(test)]
mod tests;

// Native-only: these tests drive the clients against `pir-runtime-core`, the
// server side of the protocol, which does not compile to wasm32.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod channel_tests;
