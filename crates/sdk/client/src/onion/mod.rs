//! OnionPIR client implementation.
//!
//! OnionPIR is a single-server PIR protocol based on fully homomorphic
//! encryption (BFV, Microsoft SEAL). The client encrypts its query under
//! its own secret key; the server operates on the ciphertexts and returns
//! an encrypted response that only the client can decrypt.
//!
//! ## Feature gating
//!
//! The real implementation is gated behind the `onion` cargo feature because
//! the upstream [`onionpir`](https://github.com/Bitcoin-PIR/OnionPIRv2-fork)
//! crate has a heavy native build: CMake + the Microsoft SEAL C++ library
//! (pulled in as a submodule) and Homebrew GCC on macOS. Most SDK consumers
//! don't need OnionPIR and shouldn't pay that cost.
//!
//! ```toml
//! [dependencies]
//! pir-sdk-client = { version = "0.1", features = ["onion"] }
//! ```
//!
//! Without the feature, `OnionClient` compiles but every query logs a
//! warning and returns `None` — so the rest of the SDK (DPF, HarmonyPIR)
//! stays usable on systems without a C++ toolchain.
//!
//! ## Protocol flow
//!
//! 1. Fetch JSON server info (`0x03`) — gives per-database OnionPIR params
//!    (index_bins, chunk_bins, index_k, chunk_k, tag_seed, total_packed,
//!    index_slots_per_bin, index_slot_size).
//! 2. Create a per-client `onionpir::Client`, generate Galois + GSW keys,
//!    export the secret key.
//! 3. Send `REQ_REGISTER_KEYS (0x50)` once per database — await
//!    `RESP_KEYS_ACK (0x50)`.
//! 4. For each INDEX round: send `REQ_ONIONPIR_INDEX_QUERY (0x51)` with K
//!    encrypted queries (2 × K because INDEX uses 2-hash cuckoo — one query
//!    per hash position per group). Decrypt, scan the 256-slot × 15-byte
//!    bin for a matching tag.
//! 5. For each CHUNK round: build a 6-hash cuckoo table client-side to find
//!    each entry's exact bin, send `REQ_ONIONPIR_CHUNK_QUERY (0x52)` with
//!    K_CHUNK encrypted queries. Decrypt PACKED_ENTRY_SIZE=3840 bytes per
//!    entry.
//! 6. Assemble entries into raw UTXO bytes and decode with varint.
//!
//! ## Privacy-critical padding
//!
//! Every INDEX round sends **exactly K queries** (padded with random-bin
//! dummies), every CHUNK round sends **exactly K_CHUNK queries**. This is
//! mandatory per `CLAUDE.md` and is implemented identically to the DPF
//! client — never "optimize" it away.

#[cfg(not(target_arch = "wasm32"))]
use crate::connection::WsConnection;
use crate::db_proof::{
    fetch_database_proof_v2, verify_database_proof_v2, DatabaseProofPolicy, VerifiedDatabaseRoots,
};
#[cfg(feature = "onion")]
use crate::protocol::reject_error_response;
#[cfg(feature = "onion")]
use crate::protocol::validate_script_keys;
use crate::protocol::{
    batch_schema, encode_request, request_catalog, v2_script_keys, validate_sync_plan,
};
use crate::transport::PirTransport;
use crate::verified_roots::VerifiedRootState;
use async_trait::async_trait;
use pir_sdk::{
    compute_sync_plan, compute_sync_plan_for_schema, merge_delta_batch, require_fresh_sync,
    require_sync_base, DatabaseCatalog, DatabaseInfo, DualSchemaPirClient, Instant,
    LeakageRecorder, PirBackendType, PirClient, PirError, PirMetrics, PirResult, QueryResult,
    RoundKind, RoundProfile, ScriptHash, ScriptKey, SyncPlan, SyncResult, SyncStep,
};
use std::sync::Arc;

// ─── CHUNK Round-Presence Symmetry: per-slot classifier ────────────────────
//
// The classifier is feature-flag-free so its Kani harnesses can run
// in the default `cargo kani -p pir-sdk-client` invocation (the
// `onion` feature pulls in SEAL + onionpir, which Kani can't model).
//
// `ChunkSlotInput` is a small projection of the relevant fields of
// `IndexResult` (full struct gated on `feature = "onion"`); the
// caller projects `Option<&IndexResult>` onto this shape before
// invoking `classify_chunk_slots`.

/// Per-slot input to the OnionPIR CHUNK fetch-list classifier.
///
/// `num_entries == 0` represents both the not-found case (`None`
/// from the INDEX scan) and the whale case (`Some(ir)` with
/// `ir.num_entries == 0`). Both must produce a synthetic dummy
/// entry on the wire — the classifier collapses them into the
/// same `AppendDummy` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(kani)]
pub(crate) struct ChunkSlotInput {
    pub entry_id: u32,
    pub num_entries: u8,
}

/// Per-slot action emitted by the classifier. The OnionPIR CHUNK
/// fetcher dispatches on this enum: `AppendReal` adds `num_entries`
/// real entry_ids to the unique-fetch list; `AppendDummy` injects
/// one uniformly random dummy entry_id (with up to 32 dedup retries).
///
/// Crucially, every input slot maps to *exactly one* action — there
/// is no "skip" branch. Pre-fix, not-found / whale slots silently
/// produced no action at all, leaking found-vs-not-found from CHUNK
/// round absence. The fix is captured by `classify_chunk_slots`
/// returning `slots.len()` actions for any input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(kani)]
pub(crate) enum ChunkSlotAction {
    AppendReal { entry_id: u32, num_entries: u8 },
    AppendDummy,
}

/// Classify each per-query slot for the OnionPIR CHUNK round.
///
/// Pure: no I/O, no allocation outside the result `Vec`, no RNG.
///
/// Postconditions (Kani-verified — see `kani_harnesses` in this file):
///
/// * **P1 (round-count uniformity)** —
///   `result.len() == slots.len()`. Combined with the call-site
///   loop `for action in &actions { … push to unique … }`, this
///   establishes that the OnionPIR CHUNK phase emits ≥ `slots.len()`
///   unique entry_ids on the wire (modulo dedup collisions on the
///   dummy path, which are probabilistically negligible with 32
///   retries against `total_packed ≫ batch_size`).
///
/// * **P2 (no-skip)** — every slot produces either an `AppendReal`
///   or an `AppendDummy`; there is no third "skip" branch. The
///   distinction maps to `num_entries > 0`: `Real` iff the INDEX
///   scan returned a non-whale match, `Dummy` otherwise (not-found
///   or whale).
#[cfg(kani)]
pub(crate) fn classify_chunk_slots(slots: &[ChunkSlotInput]) -> Vec<ChunkSlotAction> {
    slots
        .iter()
        .map(|s| {
            if s.num_entries > 0 {
                ChunkSlotAction::AppendReal {
                    entry_id: s.entry_id,
                    num_entries: s.num_entries,
                }
            } else {
                ChunkSlotAction::AppendDummy
            }
        })
        .collect()
}

// `UtxoEntry` is only constructed by the feature-gated decode path.
#[cfg(feature = "onion")]
use pir_sdk::UtxoEntry;

#[cfg(feature = "onion")]
use crate::onion_merkle::{
    parse_onionpir_merkle, verify_onion_merkle_batch, ConnectionTreeTops, OnionMerkleInfo,
    OnionMerkleLeaf, OnionTreeKind,
};

#[cfg(feature = "onion")]
use pir_core::merkle::Hash256;

#[cfg(feature = "onion")]
use std::collections::{HashMap, HashSet};

/// DATA Merkle leaf of one fetched entry: `(hash, group, bin, path)`. For a
/// DB V3 database the leaf is `(entry leaf hash, 0, entry_id, in-bin path)`:
/// one CHUNK tree over the packed entries.
#[cfg(feature = "onion")]
type DataLeaf = (Hash256, usize, u32, Vec<u8>);

/// `query_chunk_level` output: decrypted chunk payloads and the DATA Merkle
/// leaf per entry id, plus each query's owned entry ids.
#[cfg(feature = "onion")]
type ChunkLevelOutput = (HashMap<u32, Vec<u8>>, HashMap<u32, DataLeaf>, Vec<Vec<u32>>);

// ─── Protocol wire codes ────────────────────────────────────────────────────

/// Request: fetch server info as JSON.
const REQ_GET_INFO_JSON: u8 = 0x03;
/// Response: JSON server info payload.
const RESP_GET_INFO_JSON: u8 = 0x03;
// `REQ_GET_DB_CATALOG` / `RESP_DB_CATALOG` come from `crate::protocol`.

/// Request: register FHE keys for a client.
#[cfg(feature = "onion")]
const REQ_REGISTER_KEYS: u8 = 0x50;
/// Response: FHE keys acknowledged.
#[cfg(feature = "onion")]
const RESP_KEYS_ACK: u8 = 0x50;
/// Request: batched encrypted INDEX queries.
#[cfg(feature = "onion")]
const REQ_ONIONPIR_INDEX_QUERY: u8 = 0x51;
/// Response: batched encrypted INDEX results.
#[cfg(feature = "onion")]
const RESP_ONIONPIR_INDEX_RESULT: u8 = 0x51;
/// Request: batched encrypted CHUNK queries.
#[cfg(feature = "onion")]
const REQ_ONIONPIR_CHUNK_QUERY: u8 = 0x52;
/// Response: batched encrypted CHUNK results.
#[cfg(feature = "onion")]
const RESP_ONIONPIR_CHUNK_RESULT: u8 = 0x52;

// ─── Layout constants ───────────────────────────────────────────────────────

/// Number of PBC hash functions (group assignment).
#[cfg(feature = "onion")]
const NUM_HASHES: usize = 3;

/// INDEX cuckoo hash functions (per-bin placement).
#[cfg(feature = "onion")]
const INDEX_CUCKOO_NUM_HASHES: usize = 2;

/// CHUNK cuckoo hash functions.
#[cfg(feature = "onion")]
const CHUNK_CUCKOO_NUM_HASHES: usize = 6;

/// Max kicks before declaring a cuckoo-build failure.
#[cfg(feature = "onion")]
const CHUNK_CUCKOO_MAX_KICKS: usize = 10000;

/// Sentinel for empty cuckoo slots.
#[cfg(feature = "onion")]
const EMPTY: u32 = u32::MAX;

/// Size of one packed entry bin in the CHUNK table.
///
/// The value is dictated by the compile-time OnionPIR config —
/// `params_info(0).entry_size` — and is 7680 for `CONFIG_N4096_K1_COMP`
/// (3328 for the earlier `CONFIG_N2048_K1`). Use [`packed_entry_size`]
/// at runtime instead of hardcoding.
#[cfg(feature = "onion")]
#[inline]
fn packed_entry_size() -> usize {
    onionpir::params_info(0).entry_size as usize
}

// ─── Per-DB OnionPIR parameters ─────────────────────────────────────────────

/// OnionPIR-specific parameters that aren't captured by [`DatabaseInfo`].
///
/// These come from the JSON `onionpir` sub-object in the server info
/// response. The SDK keeps a per-`db_id` table so the right numbers flow
/// into query generation when the client talks to deltas as well as the
/// main database.
///
/// The struct is always present (its values are parsed + stored regardless
/// of feature gate), but the fields are only *read* when the `onion` feature
/// is on. The `allow(dead_code)` silences the warning on default builds.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "onion"), allow(dead_code))]
struct OnionDbParams {
    /// Total number of packed entries in the DB (for CHUNK reverse index).
    total_packed: usize,
    /// Number of slots in each decrypted INDEX bin (typically 256).
    index_slots_per_bin: usize,
    /// Byte size of each INDEX slot (typically 15).
    index_slot_size: usize,
}

// ─── Send + Sync wrapper around onionpir::Client ────────────────────────────
//
// `onionpir::Client` wraps an opaque C++ pointer via FFI and is `!Send + !Sync`
// by default. We need both marker traits because `OnionClient` has to satisfy
// `PirClient: Send + Sync` (see `crates/sdk/core/src/client.rs`), and `OnionClient`'s
// `FheState` transitively holds `HashMap<_, SendClient>`.
//
// ─── Audit: what Rust methods `SendClient` exposes ──────────────────────────
//
// The full public API of `onionpir::Client` (upstream
// `rust/onionpir/src/lib.rs` @ rev `92fceb01`, pinned in our Cargo.toml) is:
//
//     new(num_entries: u64) -> Self                                 [ctor]
//     from_secret_key(num_entries, client_id, sk) -> Option<Self>   [ctor]
//     export_secret_key(&self) -> Vec<u8>                           [&self]
//     id(&self) -> u64                                              [&self]
//     galois_keys(&self) -> Vec<u8>                                 [&self]
//     gsw_key(&self) -> Vec<u8>                                     [&self]
//     generate_query(&self, pt_idx: u64) -> Vec<u8>                 [&self]
//     decrypt_response(&self, response: &[u8]) -> Vec<u8>           [&self]
//     Drop::drop(&mut self)                                         [&mut]
//
// Note: post-port (92fceb01), the renames are `*_keys` → `_keys` /
// `_key` (galois plural, gsw singular), `new_from_secret_key` →
// `from_secret_key` (returns Option now), and `decrypt_response`
// dropped the entry-index argument and returns the *raw plaintext*
// (`[u32 N][u64 coeff_i]…`) — app code must bit-unpack with
// `bits_per_coeff = entry_size * 8 / poly_degree` to recover the
// original payload bytes.
//
// ─── Send safety ────────────────────────────────────────────────────────────
//
// `Send` is safe because:
// 1. `onionpir::Client` owns a unique C++ object via `ClientHandle`; no
//    internal sharing with other `onionpir::Client` instances.
// 2. All mutating entry points take `&mut self`, so an owned move across
//    threads cannot race with a concurrent `&mut` on the origin thread.
// 3. `Drop` takes `&mut self` and calls `onion_client_free`, a standard
//    per-instance `delete`.
//
// ─── Sync safety ────────────────────────────────────────────────────────────
//
// `Sync` means `&SendClient` is shareable across threads. Because the Rust
// borrow checker will only let a shared `&SendClient` invoke `&self` methods,
// the Sync safety argument only needs to cover `id` and `export_secret_key`.
//
// I audited the C++ side (upstream `src/ffi.cpp` + `src/ffi_c.cpp`) and
// confirmed:
// * `client_get_id(const OnionPirClient& client)` just reads an integer
//   field (`client.inner.get_client_id()`). No allocation, no mutation.
// * `client_export_secret_key(const OnionPirClient& client)` calls
//   SEAL's `SecretKey::save(stream)` into a *local* `stringstream`. SEAL's
//   `save` is a const member that only reads the secret-key polynomial.
//   Any SEAL-internal allocation goes through SEAL's default `MemoryPool`,
//   which is thread-safe by SEAL's contract.
//
// Neither function touches shared mutable state, global state, thread-local
// state, or OpenMP parallel regions — those all live on `Server::*`, which
// is explicitly documented as `!Send + !Sync` upstream and is not used here.
//
// ─── Practical note: `&self` paths are unused by the SDK ────────────────────
//
// In practice the OnionPIR SDK never actually invokes `&SendClient` methods
// concurrently. `FheState.level_clients` is only accessed via
// `get_level_client(&mut self, ...)` which takes `&mut self` on the
// `OnionClient`, and the per-query callers hold `&mut OnionClient`. So the
// Sync impl exists purely to satisfy the `PirClient: Send + Sync` trait
// bound — it is never exercised in parallel at runtime today.
//
// Keeping the Sync impl (instead of wrapping `SendClient` in a `Mutex`) is
// intentional: a `Mutex` would add lock overhead to every `get_level_client`
// call on the hot query path, and the guarantee it provides is no stronger
// than what the audit above already gives us.

#[cfg(feature = "onion")]
struct SendClient(onionpir::Client);

#[cfg(feature = "onion")]
// Safety: see the "Send + Sync wrapper around onionpir::Client" block above.
// Short version: `onionpir::Client` owns a unique C++ object via an opaque
// handle; all mutation is `&mut self`; there is no internal sharing.
unsafe impl Send for SendClient {}

#[cfg(feature = "onion")]
// Safety: see the "Send + Sync wrapper around onionpir::Client" block above.
// Short version: the only `&self` methods are `id` (integer read) and
// `export_secret_key` (const serialization into a local stringstream).
// Neither touches shared mutable state. No code path in the SDK actually
// shares `&SendClient` across threads today — the impl exists only to
// satisfy the `PirClient: Send + Sync` bound.
unsafe impl Sync for SendClient {}

// Compile-time assertion that `OnionClient` genuinely is `Send + Sync`. If
// somebody adds a new field that is `!Send` or `!Sync` (e.g. an `Rc`, a
// `RefCell`, or a raw pointer) without also wrapping it, this fails to
// compile rather than breaking the `PirClient` trait contract at a distant
// call site.
#[cfg(feature = "onion")]
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SendClient>();
    assert_send_sync::<FheState>();
    assert_send_sync::<OnionClient>();
};
// Same assertion for the stub (non-`onion`) build: `OnionClient` retains the
// API shape but fails queries closed, and still has to meet
// `PirClient: Send + Sync`.
#[cfg(not(feature = "onion"))]
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<OnionClient>();
};

// ─── FHE state (only when the `onion` feature is on) ────────────────────────

#[cfg(feature = "onion")]
struct FheState {
    /// Deterministic client ID (overridden from C++'s `rand()` default).
    client_id: u64,
    /// Exported secret key bytes; used to spawn per-level clients.
    secret_key: Vec<u8>,
    /// Serialized Galois key bytes; sent in the connection's one registration.
    galois_keys: Vec<u8>,
    /// Serialized GSW key bytes; sent in the connection's one registration.
    gsw_keys: Vec<u8>,
    /// Per-level clients, keyed by `(db_id, level)` where level 0=index, 1=chunk.
    ///
    /// Lazily populated on first query to each `(db_id, level)` combination.
    /// Keys are long-lived; per-level clients just adjust `num_entries` for
    /// query generation and response decryption.
    level_clients: HashMap<(u8, u8), SendClient>,
    /// Database IDs for which we've already registered keys on the server.
    registered: HashSet<u8>,
}

// ─── OnionClient ────────────────────────────────────────────────────────────

/// OnionPIR client for single-server FHE-based PIR queries.
///
/// OnionPIR uses Microsoft SEAL's BFV scheme to let a single server
/// operate on encrypted queries. The client generates Galois + GSW
/// relin keys once at connect time (the server caches them in a
/// per-client `KeyStore`), and every subsequent query is a ciphertext
/// the server can fold against the database without learning its contents.
/// If the server's key store has evicted this connection's keys, the SDK
/// registers them again and retries the batch once; a second eviction is
/// reported as [`PirError::SessionEvicted`].
///
/// # Feature gating
///
/// The real implementation is gated behind the `onion` cargo feature,
/// which pulls in the Microsoft SEAL C++ library via CMake + a recent
/// GCC on macOS. Without the feature, `OnionClient` compiles but every
/// query returns `None` and emits a warning — so the DPF and HarmonyPIR
/// paths stay usable on systems without a C++ toolchain. OnionPIR is
/// also native-only: SEAL's C++ build does not compile to
/// `wasm32-unknown-unknown`, so browsers must stay on the TypeScript
/// `onionpir_client.ts` reference implementation.
///
/// ```toml
/// [dependencies]
/// pir-sdk-client = { version = "0.1", features = ["onion"] }
/// ```
///
/// # Examples
///
/// ```ignore
/// use pir_sdk_client::{OnionClient, PirClient, ScriptHash};
///
/// #[tokio::main]
/// async fn main() {
///     let mut client = OnionClient::new("ws://onion-server:8093");
///     client.connect().await.unwrap();
///
///     let script_hash: ScriptHash = [0u8; 20]; // your HASH160 script hash
///     let result = client.sync(&[script_hash], None).await.unwrap();
///
///     if let Some(qr) = &result.results[0] {
///         for entry in &qr.entries {
///             println!("UTXO: {} sats at {}:{}",
///                 entry.amount_sats,
///                 hex::encode(entry.txid),
///                 entry.vout);
///         }
///     }
/// }
/// ```
///
/// [`PirError::SessionEvicted`]: pir_sdk::PirError::SessionEvicted
pub struct OnionClient {
    server_url: String,
    conn: Option<Box<dyn PirTransport>>,
    /// Onion query catalog. Its geometry comes from the JSON `onionpir`
    /// section, while heights and anchors are copied from the standard
    /// catalog when that catalog is available.
    catalog: Option<DatabaseCatalog>,
    /// Unmodified `REQ_GET_DB_CATALOG` response used exclusively to verify
    /// DB proof bundles. A v1 proof commits the DPF table geometry, not the
    /// OnionPIR query geometry, so substituting `catalog` here would reject
    /// every production proof (or, worse, validate against the wrong shape).
    proof_catalog: Option<DatabaseCatalog>,
    /// Per-DB OnionPIR-specific parameters. Keyed by db_id.
    onion_params: std::collections::HashMap<u8, OnionDbParams>,
    /// Per-DB OnionPIR per-bin Merkle info, populated during `fetch_server_info`
    /// when the server exposes an `onionpir_merkle` section. Absent entries
    /// mean the server has no Merkle commitment for that DB and queries run
    /// unverified (matching DpfClient's `has_bucket_merkle=false` path).
    #[cfg(feature = "onion")]
    onion_merkle: std::collections::HashMap<u8, OnionMerkleInfo>,
    /// Anchor-checked OnionPIR Merkle tree-tops fetched on this connection.
    #[cfg(feature = "onion")]
    onion_tree_tops: ConnectionTreeTops,
    /// Cached raw JSON info (so we can re-parse per-DB params on demand).
    info_json: Option<String>,
    #[cfg(feature = "onion")]
    fhe: Option<FheState>,
    /// Optional metrics recorder. When installed, fires
    /// `on_connect` / `on_disconnect` lifecycle events and
    /// `on_query_start` / `on_query_end` per-batch callbacks from the
    /// client layer, plus per-frame `on_bytes_sent` /
    /// `on_bytes_received` from the single transport below (wired on
    /// connect via `set_metrics_recorder`, labelled `"onion"`).
    metrics_recorder: Option<Arc<dyn PirMetrics>>,
    /// Optional leakage recorder. When installed, every transport-level
    /// roundtrip (info / catalog fetch, FHE key registration, INDEX +
    /// CHUNK FHE PIR queries, Merkle tree-tops + sibling rounds) emits
    /// a structured [`RoundProfile`] on `server_id = 0` (single-server
    /// backend).
    leakage_recorder: Option<Arc<dyn LeakageRecorder>>,
    verified_roots: VerifiedRootState,
    verified_tree_tops: std::collections::HashSet<u8>,
}

impl OnionClient {
    /// Create a new OnionPIR client.
    pub fn new(server_url: &str) -> Self {
        Self {
            server_url: server_url.to_string(),
            conn: None,
            catalog: None,
            proof_catalog: None,
            onion_params: std::collections::HashMap::new(),
            #[cfg(feature = "onion")]
            onion_merkle: std::collections::HashMap::new(),
            #[cfg(feature = "onion")]
            onion_tree_tops: ConnectionTreeTops::default(),
            info_json: None,
            #[cfg(feature = "onion")]
            fhe: None,
            metrics_recorder: None,
            leakage_recorder: None,
            verified_roots: VerifiedRootState::default(),
            verified_tree_tops: std::collections::HashSet::new(),
        }
    }

    /// Fetch and verify the v2 proof without falling back to v1.
    /// Production OnionPIR and Direct ORAM use this path. The v1
    /// method remains the DPF/Harmony compatibility surface.
    pub async fn verify_database_proof_v2(
        &mut self,
        db_id: u8,
        policy: &DatabaseProofPolicy,
    ) -> PirResult<VerifiedDatabaseRoots> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        let query_catalog = match &self.catalog {
            Some(c) => c.clone(),
            None => self.fetch_catalog().await?,
        };
        query_catalog
            .get(db_id)
            .ok_or(PirError::DatabaseNotFound(db_id))?;
        let db = self.proof_database_info(db_id)?;
        let conn = self.conn.as_mut().ok_or(PirError::NotConnected)?;
        let bundle = fetch_database_proof_v2(conn.as_mut(), db_id).await?;
        verify_database_proof_v2(&db, &bundle, policy)
    }

    /// Select the unmodified standard-catalog entry for v1 DB-proof
    /// verification. JSON-only Onion servers may remain usable in advisory
    /// mode, but can never satisfy strict proof verification.
    fn proof_database_info(&self, db_id: u8) -> PirResult<DatabaseInfo> {
        let catalog = self.proof_catalog.as_ref().ok_or_else(|| {
            PirError::VerificationFailed(
                "OnionPIR strict verification requires REQ_GET_DB_CATALOG; \
                 server provided only OnionPIR query geometry"
                    .into(),
            )
        })?;
        catalog
            .get(db_id)
            .cloned()
            .ok_or(PirError::DatabaseNotFound(db_id))
    }

    pub fn install_verified_database_roots(
        &mut self,
        roots: VerifiedDatabaseRoots,
    ) -> PirResult<()> {
        let catalog = self
            .catalog
            .as_ref()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?;
        let db_id = roots.db_id;
        let verified_layout = roots.onion_layout_v2;
        if let Some(layout) = verified_layout {
            let query_db = catalog
                .get(db_id)
                .ok_or(PirError::DatabaseNotFound(db_id))?;
            let proof_db = self
                .proof_catalog
                .as_ref()
                .and_then(|catalog| catalog.get(db_id))
                .ok_or_else(|| {
                    PirError::VerificationFailed(
                        "OnionPIR root installation requires the standard database catalog".into(),
                    )
                })?;
            if query_db.index_bins != layout.index_bins_per_table
                || query_db.chunk_bins != layout.chunk_bins_per_table
                || query_db.index_k != layout.index_k as u8
                || query_db.chunk_k != layout.chunk_k as u8
                || query_db.tag_seed != proof_db.tag_seed
                // The Onion info JSON may deliver its own cuckoo seeds. Queries
                // are placed with them, so they must be the chain-derived
                // seeds of the proof catalog: with other seeds every probe
                // lands in a real bin that verifies and holds another script.
                || query_db.index_master_seed != proof_db.index_master_seed
                || query_db.chunk_master_seed != proof_db.chunk_master_seed
            {
                return Err(PirError::VerificationFailed(format!(
                    "server Onion query geometry disagrees with proof v2 for db_id {db_id}"
                )));
            }
            #[cfg(feature = "onion")]
            {
                let merkle = self.onion_merkle.get(&db_id).ok_or_else(|| {
                    PirError::VerificationFailed(format!(
                        "db_id {db_id} has no OnionPIR Merkle metadata"
                    ))
                })?;
                // DB V3: one tree per INDEX group and one CHUNK tree, siblings
                // in the bins, no sibling DB. DB V2: one tree and one sibling
                // DB per group of either kind.
                let in_bin = layout.in_bin_merkle_levels > 0;
                let (data_trees, expected_index_rows, expected_chunk_rows) = if in_bin {
                    (1, 0, 0)
                } else {
                    let arity = layout.merkle_arity as usize;
                    (
                        layout.chunk_k as usize,
                        (layout.index_bins_per_table as usize).div_ceil(arity),
                        (layout.chunk_bins_per_table as usize).div_ceil(arity),
                    )
                };
                if merkle.arity != layout.merkle_arity as usize
                    || merkle.in_bin_levels != layout.in_bin_merkle_levels as usize
                    || merkle.index.k != layout.index_k as usize
                    || merkle.data.k != data_trees
                    || merkle.index.num_pt != expected_index_rows
                    || merkle.data.num_pt != expected_chunk_rows
                {
                    return Err(PirError::VerificationFailed(format!(
                        "server Onion Merkle geometry disagrees with proof v2 for db_id {db_id}"
                    )));
                }
            }
        }
        self.verified_roots.install(catalog, roots)?;
        if let Some(layout) = verified_layout {
            self.onion_params.insert(
                db_id,
                OnionDbParams {
                    total_packed: layout.total_packed_entries as usize,
                    index_slots_per_bin: layout.index_slots_per_bin as usize,
                    index_slot_size: layout.index_slot_size as usize,
                },
            );
        }
        self.verified_tree_tops.remove(&db_id);
        Ok(())
    }

    pub fn clear_verified_database_roots(&mut self) {
        self.verified_roots.clear();
        self.verified_tree_tops.clear();
    }

    /// Clear every value whose authenticity or protocol state is bound to the
    /// current transport. Metrics/leakage recorders and the configured server
    /// URL are client configuration, so they deliberately survive.
    fn invalidate_session_bindings(&mut self) {
        self.catalog = None;
        self.proof_catalog = None;
        self.clear_verified_database_roots();
        self.onion_params.clear();
        self.info_json = None;
        #[cfg(feature = "onion")]
        {
            self.fhe = None;
            self.onion_merkle.clear();
            self.onion_tree_tops.clear();
        }
    }

    pub fn verified_database_roots(&self, db_id: u8) -> Option<&VerifiedDatabaseRoots> {
        self.verified_roots.get(db_id)
    }

    /// Fetch and bind a database's OnionPIR Merkle tree-tops to an explicitly
    /// installed proof root before any address query is sent.
    ///
    /// This is the native OnionPIR counterpart of the DPF/Harmony preflight
    /// APIs. It is feature-gated because a build without `onion` has no FHE
    /// tree-top verifier and therefore cannot truthfully report a successful
    /// preflight.
    #[cfg(feature = "onion")]
    pub async fn preflight_verified_database(&mut self, db_id: u8) -> PirResult<()> {
        if self.verified_database_roots(db_id).is_none() {
            return Err(PirError::VerificationFailed(format!(
                "db_id {} has no installed database proof",
                db_id
            )));
        }
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        let catalog = match &self.catalog {
            Some(catalog) => catalog.clone(),
            None => self.fetch_catalog().await?,
        };
        if catalog.get(db_id).is_none() {
            return Err(PirError::DatabaseNotFound(db_id));
        }
        self.preflight_trusted_tree_tops(db_id).await
    }

    #[cfg(feature = "onion")]
    async fn preflight_trusted_tree_tops(&mut self, db_id: u8) -> PirResult<()> {
        let Some(roots) = self.verified_roots.get(db_id).cloned() else {
            return Ok(());
        };
        if self.verified_tree_tops.contains(&db_id) {
            return Ok(());
        }
        let mut info = self.onion_merkle.get(&db_id).cloned().ok_or_else(|| {
            PirError::VerificationFailed(format!("db_id {} has no OnionPIR Merkle metadata", db_id))
        })?;
        info.super_root = roots.onion_super_root;
        let conn = self.conn.as_mut().ok_or(PirError::NotConnected)?;
        crate::onion_merkle::preflight_onion_tree_tops(
            conn.as_mut(),
            &info,
            db_id,
            &mut self.onion_tree_tops,
        )
        .await?;
        self.verified_tree_tops.insert(db_id);
        Ok(())
    }

    #[cfg(not(feature = "onion"))]
    async fn preflight_trusted_tree_tops(&mut self, _db_id: u8) -> PirResult<()> {
        Err(PirError::BackendState(
            "OnionPIR support is not compiled in; enable the `onion` cargo feature".into(),
        ))
    }

    /// Install (or replace) a metrics recorder.
    ///
    /// The recorder receives:
    /// * Per-frame `on_bytes_sent` / `on_bytes_received` callbacks from
    ///   the single transport, labelled `"onion"`.
    /// * Per-batch `on_query_start` / `on_query_end` callbacks at
    ///   [`query_batch`](PirClient::query_batch) entry / exit.
    /// * `on_connect` on successful `connect` and `on_disconnect` on
    ///   `disconnect`.
    ///
    /// If the client is already connected when the recorder is
    /// installed, the recorder is propagated to the transport
    /// immediately. Pass `None` to uninstall.
    pub fn set_metrics_recorder(&mut self, recorder: Option<Arc<dyn PirMetrics>>) {
        self.metrics_recorder = recorder.clone();
        if let Some(ref mut c) = self.conn {
            c.set_metrics_recorder(recorder, "onion");
        }
    }

    /// Fire `on_query_start` on the installed recorder, if any. Returns
    /// the `Instant` captured at start so a later
    /// [`fire_query_end`](Self::fire_query_end) can compute the
    /// wall-clock duration. `None` when no recorder is installed
    /// (preserves the zero-overhead no-recorder path).
    fn fire_query_start(&self, db_id: u8, num_queries: usize) -> Option<Instant> {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_query_start("onion", db_id, num_queries);
            Some(Instant::now())
        } else {
            None
        }
    }

    /// Fire `on_query_end` on the installed recorder, if any. The
    /// `started_at` value comes from the matching
    /// [`fire_query_start`](Self::fire_query_start) call; `None`
    /// produces `Duration::ZERO` (best-effort observation per
    /// [`PirMetrics::on_query_end`] semantics).
    fn fire_query_end(
        &self,
        db_id: u8,
        num_queries: usize,
        success: bool,
        started_at: Option<Instant>,
    ) {
        if let Some(rec) = &self.metrics_recorder {
            let duration = started_at.map(|t| t.elapsed()).unwrap_or_default();
            rec.on_query_end("onion", db_id, num_queries, success, duration);
        }
    }

    /// Fire `on_connect` on the installed recorder, if any.
    fn fire_connect(&self, url: &str) {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_connect("onion", url);
        }
    }

    /// Fire `on_disconnect` on the installed recorder, if any.
    fn fire_disconnect(&self) {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_disconnect("onion");
        }
    }

    /// Install (or replace) a leakage recorder. Independent of
    /// [`set_metrics_recorder`](Self::set_metrics_recorder).
    /// All emissions tag `server_id = 0` (OnionPIR is single-server).
    /// Pass `None` to uninstall.
    pub fn set_leakage_recorder(&mut self, recorder: Option<Arc<dyn LeakageRecorder>>) {
        self.leakage_recorder = recorder;
    }

    /// Emit a [`RoundProfile`] to the installed leakage recorder, if any.
    fn record_round(&self, round: RoundProfile) {
        if let Some(rec) = &self.leakage_recorder {
            rec.record_round("onion", round);
        }
    }

    /// Install a pre-built transport directly, bypassing the URL-based
    /// [`PirClient::connect`] path.
    ///
    /// This is the test-injection escape hatch the `PirTransport` trait was
    /// designed around: state-machine tests can hand in a
    /// [`MockTransport`](crate::transport::MockTransport) (or any other
    /// impl) and drive the client without opening a real WebSocket.
    /// `PirClient::is_connected` returns `true` after this call.
    ///
    /// Note: with the `onion` feature, real queries also require FHE state
    /// Send REQ_ATTEST and verify the REPORT_DATA binding. See
    /// [`super::DpfClient::attest`] for the full semantics.
    pub async fn attest(
        &mut self,
        nonce: [u8; 32],
    ) -> PirResult<crate::attest::AttestVerification> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| PirError::Protocol("attest: server not connected".into()))?;
        crate::attest::attest(conn.as_mut(), nonce).await
    }

    /// Hybrid counterpart of [`Self::attest`] (`REQ_ATTEST_V3`). See
    /// [`super::DpfClient::attest_v3`].
    pub async fn attest_v3(
        &mut self,
        nonce: [u8; 32],
    ) -> PirResult<crate::attest::AttestV3Verification> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| PirError::Protocol("attest_v3: server not connected".into()))?;
        crate::attest::attest_v3(conn.as_mut(), nonce).await
    }

    /// Send REQ_ANNOUNCE and parse the operator-signed identity bundle.
    /// See [`super::DpfClient::announce`] for full semantics.
    pub async fn announce(&mut self) -> PirResult<crate::announce::AnnounceVerification> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| PirError::Protocol("announce: server not connected".into()))?;
        crate::announce::announce(conn.as_mut()).await
    }

    /// Pay the server's metered frames from `provider` when it requires
    /// credits; see [`crate::DpfClient::enable_credits`].
    pub async fn enable_credits(
        &mut self,
        provider: std::sync::Arc<dyn crate::credit_transport::CreditProvider>,
    ) -> PirResult<crate::credit_transport::CreditStatus> {
        let conn = self
            .conn
            .take()
            .ok_or_else(|| PirError::Protocol("enable_credits: server not connected".into()))?;
        let (conn, status) =
            crate::credit_transport::enable_credits(conn, provider, pir_credit::Backend::Onion)
                .await;
        self.conn = Some(conn);
        status
    }

    /// Present credits (`kind` and `payload` per [`crate::credits`]) on the
    /// server and return its receipt. Bearer material: call this after the
    /// secure-channel upgrade.
    pub async fn present_credits(
        &mut self,
        kind: u8,
        payload: &[u8],
    ) -> PirResult<crate::credits::CreditReceipt> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| PirError::Protocol("present_credits: server not connected".into()))?;
        crate::credits::present_credits(conn.as_mut(), kind, payload).await
    }

    /// Present an operator-issued API key; see
    /// [`crate::DpfClient::present_api_key`].
    pub async fn present_api_key(&mut self, key: &str) -> PirResult<()> {
        let conn = self
            .conn
            .as_mut()
            .ok_or_else(|| PirError::Protocol("present_api_key: server not connected".into()))?;
        crate::credits::present_api_key(conn.as_mut(), key).await
    }

    /// Replace the server connection with a secure-channel-wrapped
    /// version. See [`super::DpfClient::upgrade_to_secure_channel`]
    /// for the full semantics.
    pub async fn upgrade_to_secure_channel(
        &mut self,
        server_static_pub: [u8; 32],
    ) -> PirResult<()> {
        let mut eph = [0u8; 32];
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut eph)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut nonce)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        self.upgrade_to_secure_channel_with_seeds(server_static_pub, eph, nonce)
            .await
    }

    /// Binding-friendly overload: thread the same `eph_seed` you
    /// passed to [`crate::attest::attest_with_eph_binding`] so the
    /// attestation covers this exact handshake. `hs_nonce` is the HKDF
    /// salt (CSPRNG-fresh per call).
    pub async fn upgrade_to_secure_channel_with_seeds(
        &mut self,
        server_static_pub: [u8; 32],
        eph_seed: [u8; 32],
        hs_nonce: [u8; 32],
    ) -> PirResult<()> {
        let raw = self
            .conn
            .take()
            .ok_or_else(|| PirError::Protocol("upgrade: server not connected".into()))?;
        let wrapped = crate::channel::establish(raw, server_static_pub, eph_seed, hs_nonce).await?;
        self.conn = Some(Box::new(wrapped));
        Ok(())
    }

    /// Upgrade the OnionPIR connection using the 1-RTT hybrid X25519 +
    /// ML-KEM-768 channel handshake (`REQ_HANDSHAKE_V2`).
    pub async fn upgrade_to_secure_channel_v2(
        &mut self,
        server_static_pub: [u8; 32],
        server_static_kem_ek: &[u8; crate::channel::MLKEM768_EK_LEN],
    ) -> PirResult<()> {
        let mut x25519_seed = [0u8; 32];
        let mut kem_seed = [0u8; crate::channel::MLKEM768_SEED_LEN];
        let mut encap_rand = [0u8; crate::channel::MLKEM768_ENCAP_RAND_LEN];
        let mut hs_nonce = [0u8; 32];
        for buf in [
            &mut x25519_seed[..],
            &mut kem_seed[..],
            &mut encap_rand[..],
            &mut hs_nonce[..],
        ] {
            getrandom::getrandom(buf)
                .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        }
        self.upgrade_to_secure_channel_v2_with_seeds(
            server_static_pub,
            server_static_kem_ek,
            x25519_seed,
            kem_seed,
            encap_rand,
            hs_nonce,
        )
        .await
    }

    /// Binding-friendly hybrid upgrade for OnionPIR.
    pub async fn upgrade_to_secure_channel_v2_with_seeds(
        &mut self,
        server_static_pub: [u8; 32],
        server_static_kem_ek: &[u8; crate::channel::MLKEM768_EK_LEN],
        x25519_seed: [u8; 32],
        kem_seed: [u8; crate::channel::MLKEM768_SEED_LEN],
        static_encap_rand: [u8; crate::channel::MLKEM768_ENCAP_RAND_LEN],
        hs_nonce: [u8; 32],
    ) -> PirResult<()> {
        let raw = self
            .conn
            .take()
            .ok_or_else(|| PirError::Protocol("upgrade: server not connected".into()))?;
        let wrapped = crate::channel::establish_v2(
            raw,
            server_static_pub,
            server_static_kem_ek,
            x25519_seed,
            kem_seed,
            static_encap_rand,
            hs_nonce,
        )
        .await?;
        self.conn = Some(Box::new(wrapped));
        Ok(())
    }

    /// (Galois + GSW keys) which is populated during
    /// [`PirClient::fetch_catalog`]. Tests that want to bypass the wire
    /// entirely should drive query primitives directly, not through
    /// `sync_with_plan`.
    #[tracing::instrument(level = "debug", skip_all, fields(backend = "onion"))]
    pub fn connect_with_transport(&mut self, conn: Box<dyn PirTransport>) {
        // Replacing a transport starts a new session. Never carry a catalog,
        // verified root/tree-top binding, or FHE registration into it.
        self.invalidate_session_bindings();
        self.conn = Some(conn);
        // Propagate any installed recorder so per-frame byte counts flow
        // from this injected transport. OnionPIR only has one transport,
        // so no cloning game like DPF/Harmony — just forward directly.
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(ref mut c) = self.conn {
                c.set_metrics_recorder(Some(rec), "onion");
            }
        }
        self.fire_connect(&self.server_url);
    }

    /// Fetch the JSON server info and (best-effort) the DPF-format catalog,
    /// merging into a unified [`DatabaseCatalog`] plus per-DB OnionPIR params.
    async fn fetch_server_info(&mut self) -> PirResult<()> {
        let conn = self.conn.as_mut().ok_or(PirError::NotConnected)?;

        // Request JSON info.
        let req = encode_request(REQ_GET_INFO_JSON, &[]);
        let request_bytes = req.len() as u64;
        let response = conn.roundtrip(&req).await?;
        // `roundtrip` strips the 4-byte length prefix; restore it for the
        // wire-observable byte count.
        self.record_round(RoundProfile {
            kind: RoundKind::Info,
            server_id: 0,
            db_id: None,
            request_bytes,
            response_bytes: (response.len() as u64).saturating_add(4),
            items: Vec::new(),
        });

        if response.is_empty() || response[0] != RESP_GET_INFO_JSON {
            return Err(PirError::Protocol(
                "expected 0x03 JSON info response".into(),
            ));
        }
        let json_bytes = &response[1..];
        let json = std::str::from_utf8(json_bytes)
            .map_err(|e| PirError::Protocol(format!("info JSON not UTF-8: {}", e)))?
            .to_string();

        self.onion_params = parse_onion_params_per_db(&json);
        if self.onion_params.is_empty() {
            return Err(PirError::Protocol(
                "server has no OnionPIR data — is this an OnionPIR-enabled server?".into(),
            ));
        }

        // Parse onionpir_merkle (optional). Populated per-DB so queries
        // against the main DB, deltas, and secondary DBs each pick up the
        // right root + sibling-level layout.
        #[cfg(feature = "onion")]
        {
            self.onion_merkle = parse_onion_merkle_per_db(&json);
        }

        // The standard catalog supplies heights, names, seeds and anchors;
        // proof verification uses it unmodified.
        let dpf_catalog = self.try_fetch_dpf_catalog().await?;
        let catalog = build_catalog(&json, &self.onion_params, &dpf_catalog);
        self.proof_catalog = Some(dpf_catalog);
        self.catalog = Some(catalog);
        self.info_json = Some(json);
        Ok(())
    }

    async fn try_fetch_dpf_catalog(&mut self) -> PirResult<DatabaseCatalog> {
        let conn = self.conn.as_mut().ok_or(PirError::NotConnected)?;
        let mut rounds = Vec::new();
        let catalog = request_catalog(conn.as_mut(), &mut rounds).await;
        for (request_bytes, response_bytes) in rounds {
            self.record_round(RoundProfile {
                kind: RoundKind::Info,
                server_id: 0,
                db_id: None,
                request_bytes,
                response_bytes,
                items: Vec::new(),
            });
        }
        catalog
    }

    /// Execute a single sync step for a batch of script hashes.
    #[cfg(feature = "onion")]
    #[allow(dead_code)]
    #[tracing::instrument(level = "debug", skip_all, fields(backend = "onion", db_id = _step.db_id, step = %_step.name, height = _step.tip_height, num_queries = script_hashes.len()))]
    async fn execute_step(
        &mut self,
        script_hashes: &[ScriptHash],
        _step: &SyncStep,
        db_info: &DatabaseInfo,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        self.execute_step_keys(&v2_script_keys(script_hashes), _step, db_info)
            .await
    }

    /// A typed proof states the size of the bins the server holds. The linked
    /// OnionPIR parameter set must produce bins of that size, or no answer
    /// decrypts: refuse before anything is sent. A proof of another entry
    /// size still installs, so historical proofs stay verifiable.
    #[cfg(feature = "onion")]
    fn require_local_entry_size(&self, db_id: u8) -> PirResult<()> {
        match self.verified_roots.get(db_id) {
            Some(roots)
                if roots.onion_layout_v2.is_some()
                    && roots.onion_entry_size as usize != packed_entry_size() =>
            {
                Err(PirError::VerificationFailed(format!(
                    "local OnionPIR entry size {} disagrees with the proven entry size {} of db_id {db_id}",
                    packed_entry_size(),
                    roots.onion_entry_size
                )))
            }
            _ => Ok(()),
        }
    }

    #[cfg(feature = "onion")]
    async fn execute_step_keys(
        &mut self,
        script_hashes: &[ScriptKey],
        _step: &SyncStep,
        db_info: &DatabaseInfo,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        if script_hashes.is_empty() {
            return Ok(Vec::new());
        }
        validate_script_keys(db_info, script_hashes)?;
        self.require_local_entry_size(db_info.db_id)?;

        let params = self
            .onion_params
            .get(&db_info.db_id)
            .cloned()
            .ok_or_else(|| {
                PirError::InvalidState(format!("no OnionPIR params for db_id={}", db_info.db_id))
            })?;

        self.ensure_fhe_initialised()?;
        self.ensure_keys_registered(db_info).await?;

        log::info!(
            "[PIR-AUDIT] OnionPIR execute_step db_id={} ({}), {} scripthashes, K={}, K_CHUNK={}",
            db_info.db_id,
            db_info.name,
            script_hashes.len(),
            db_info.index_k,
            db_info.chunk_k
        );
        log::info!(
            "[PIR-AUDIT] OnionPIR padding: INDEX rounds send exactly K={} queries \
             (2*K cuckoo positions), CHUNK rounds send exactly K_CHUNK={} queries — \
             dummies fill empty groups.",
            db_info.index_k,
            db_info.chunk_k,
        );

        let (index_results, index_traces, ambiguous) = self
            .query_index_level(script_hashes, db_info, &params)
            .await?;

        let (chunk_data, data_merkle, chunk_owned_per_query) = self
            .query_chunk_level(&index_results, db_info, &params)
            .await?;

        // Decode per-scripthash UTXOs from assembled raw bytes.
        let mut results = Vec::with_capacity(script_hashes.len());
        for (idx, ir) in index_results.iter().enumerate() {
            let qr = match ir {
                None => {
                    log::info!(
                        "[PIR-AUDIT] OnionPIR scripthash {}: NOT FOUND",
                        hex_short(script_hashes[idx].as_bytes())
                    );
                    None
                }
                Some(ir) if ir.num_entries == 0 => {
                    log::info!(
                        "[PIR-AUDIT] OnionPIR scripthash {}: WHALE (excluded)",
                        hex_short(script_hashes[idx].as_bytes())
                    );
                    Some(QueryResult {
                        entries: Vec::new(),
                        is_whale: true,
                        // `run_merkle_verification` sets this when the
                        // INDEX proof passes.
                        merkle_verified: false,
                        raw_chunk_data: None,
                        // OnionPIR inspector state isn't part of Session 2
                        // scope (DPF-only). Kept empty so the struct shape
                        // matches across backends; OnionPIR's per-bin
                        // Merkle trace lives inside `index_traces` /
                        // `data_merkle` which are consumed by
                        // `run_merkle_verification` directly.
                        index_bins: Vec::new(),
                        chunk_bins: Vec::new(),
                        matched_index_idx: None,
                    })
                }
                Some(ir) => {
                    let raw = assemble_entry_bytes(ir, &chunk_data, db_info.db_id)?;
                    // A delta record is spent/new outpoints, not a UTXO
                    // list: keep its bytes for the merge and do not decode
                    // them as one.
                    let entries = if db_info.kind.is_delta() {
                        Vec::new()
                    } else {
                        decode_utxo_entries(&raw)?
                    };
                    log::info!(
                        "[PIR-AUDIT] OnionPIR scripthash {}: FOUND {} UTXOs \
                         (entry_id={}, num_entries={}, byte_offset={})",
                        hex_short(script_hashes[idx].as_bytes()),
                        entries.len(),
                        ir.entry_id,
                        ir.num_entries,
                        ir.byte_offset,
                    );
                    Some(QueryResult {
                        entries,
                        is_whale: false,
                        // `run_merkle_verification` sets this when the
                        // INDEX and DATA proofs pass.
                        merkle_verified: false,
                        raw_chunk_data: if db_info.kind.is_delta() {
                            Some(raw)
                        } else {
                            None
                        },
                        // See whale-case comment above — OnionPIR inspector
                        // state is out of scope for Session 2.
                        index_bins: Vec::new(),
                        chunk_bins: Vec::new(),
                        matched_index_idx: None,
                    })
                }
            };
            results.push(qr);
        }

        // Per-bin Merkle verification, same semantics as DpfClient. Only runs
        // if the server exposed an `onionpir_merkle` section for this DB;
        // otherwise results stay `merkle_verified = false`, matching
        // `has_bucket_merkle=false` for DPF/Harmony.
        if self.onion_merkle.contains_key(&db_info.db_id) {
            self.run_merkle_verification(
                &mut results,
                &index_traces,
                &index_results,
                &data_merkle,
                &chunk_owned_per_query,
                db_info,
            )
            .await?;
        } else {
            log::info!(
                "[PIR-AUDIT] OnionPIR Merkle verification SKIPPED \
                 (db_id={} has no onionpir_merkle section)",
                db_info.db_id
            );
        }

        // Two slots with a script's tag and different entries among its
        // probed bins: the result is unverified, whatever the proofs say.
        for (qi, _) in ambiguous.iter().enumerate().filter(|(_, &a)| a) {
            log::warn!(
                "[PIR-AUDIT] OnionPIR INDEX entry of query #{qi} is ambiguous: result kept with merkle_verified = false"
            );
            crate::tag_matches::mark_unverified(&mut results[qi]);
        }

        Ok(results)
    }

    /// Run OnionPIR per-bin Merkle verification on the traces collected
    /// during `query_index_level` / `query_chunk_level`.
    ///
    /// A query passes iff ALL of its INDEX leaves and (if found) DATA leaves
    /// verify to the respective sub-tree roots. A passing result gets
    /// `merkle_verified = true`; a failing one keeps its entries with
    /// `merkle_verified = false`, and a failing not-found query becomes
    /// `Some(QueryResult::merkle_failed())`.
    #[cfg(feature = "onion")]
    #[tracing::instrument(level = "debug", skip_all, fields(backend = "onion", db_id = db_info.db_id))]
    async fn run_merkle_verification(
        &mut self,
        results: &mut [Option<QueryResult>],
        index_traces: &[IndexBinMerkle],
        _index_results: &[Option<IndexResult>],
        data_merkle: &HashMap<u32, DataLeaf>,
        chunk_owned_per_query: &[Vec<u32>],
        db_info: &DatabaseInfo,
    ) -> PirResult<()> {
        let mut info = match self.onion_merkle.get(&db_info.db_id).cloned() {
            Some(m) => m,
            None => return Ok(()),
        };
        if let Some(roots) = self.verified_roots.get(db_info.db_id) {
            info.super_root = roots.onion_super_root;
        }

        // Build the flat leaf list (both INDEX and DATA).
        let mut leaves: Vec<OnionMerkleLeaf> =
            Vec::with_capacity(index_traces.len() + data_merkle.len());

        for it in index_traces {
            leaves.push(OnionMerkleLeaf {
                tree: OnionTreeKind::Index,
                pbc_group: it.pbc_group,
                bin: it.bin,
                hash: it.bin_hash,
                path: it.path.clone(),
                result_idx: it.sh_idx,
            });
        }

        // DATA leaves: post-M=16-removal (Phase 3 / WS-A) every query owns
        // its *real* chunk entry_ids in `chunk_owned_per_query[idx]` — N
        // for a found-with-N query, 0 for not-found / whale. A query
        // "passes" iff ALL of its real DATA leaves verify to the per-group
        // root. The same entry_id may be owned by multiple queries when
        // their real chunk ranges overlap; tracking every owner in
        // `entry_id_to_result` ensures a failure propagates to each owning
        // query. (Found-vs-not-found is not leaked by the now-variable DATA
        // leaf count: the per-group verifier still issues ≥1 all-dummy
        // CHUNK-Merkle pass for a 0-leaf DATA tree — round-presence.)
        let mut entry_id_to_result: HashMap<u32, Vec<usize>> = HashMap::new();
        for (idx, owned) in chunk_owned_per_query.iter().enumerate() {
            for &eid in owned {
                entry_id_to_result.entry(eid).or_default().push(idx);
            }
        }

        for (eid, (hash, pbc_group, bin, path)) in data_merkle {
            let owners = match entry_id_to_result.get(eid) {
                Some(o) => o,
                None => continue, // entry fetched but no owning query — shouldn't happen
            };
            for &owner in owners {
                leaves.push(OnionMerkleLeaf {
                    tree: OnionTreeKind::Data,
                    pbc_group: *pbc_group,
                    bin: *bin,
                    hash: *hash,
                    path: path.clone(),
                    result_idx: owner,
                });
            }
        }

        if leaves.is_empty() {
            log::info!(
                "[PIR-AUDIT] OnionPIR Merkle: no leaves to verify for db_id={}",
                db_info.db_id
            );
            return Ok(());
        }

        log::info!(
            "[PIR-AUDIT] OnionPIR Merkle: verifying db_id={} ({} INDEX + {} DATA leaves across {} queries)",
            db_info.db_id,
            index_traces.len(),
            data_merkle.len(),
            results.len(),
        );

        let (client_id, secret_key) = {
            let fhe = self
                .fhe
                .as_ref()
                .ok_or_else(|| PirError::InvalidState("FHE not initialised".into()))?;
            (fhe.client_id, fhe.secret_key.clone())
        };
        let leakage = self.leakage_recorder.clone();
        let conn = self.conn.as_mut().ok_or(PirError::NotConnected)?;
        let verdicts = verify_onion_merkle_batch(
            conn,
            &info,
            &leaves,
            client_id,
            &secret_key,
            db_info.db_id,
            leakage,
            &mut self.onion_tree_tops,
        )
        .await?;

        // Aggregate: a result passes iff ALL of its leaves' verdicts are true.
        let mut per_query_ok = vec![true; results.len()];
        let mut per_query_touched = vec![false; results.len()];
        for leaf in &leaves {
            per_query_touched[leaf.result_idx] = true;
            let ok = verdicts
                .get(&(leaf.tree, leaf.pbc_group, leaf.bin))
                .copied()
                .unwrap_or(false);
            if !ok {
                per_query_ok[leaf.result_idx] = false;
            }
        }

        for qi in 0..results.len() {
            if !per_query_touched[qi] {
                continue;
            }
            if per_query_ok[qi] {
                log::info!("[PIR-AUDIT] OnionPIR Merkle PASSED for query #{}", qi);
                if let Some(result) = results[qi].as_mut() {
                    result.merkle_verified = true;
                }
            } else {
                log::warn!(
                    "[PIR-AUDIT] OnionPIR Merkle FAILED for query #{}: result kept with merkle_verified = false",
                    qi
                );
                // The result keeps its entries; a not-found query becomes an
                // empty unverified result, distinct from a verified absence.
                results[qi]
                    .get_or_insert_with(QueryResult::merkle_failed)
                    .merkle_verified = false;
            }
        }

        Ok(())
    }

    /// Fail-closed fallback when the `onion` feature is disabled.
    #[cfg(not(feature = "onion"))]
    #[allow(dead_code)]
    #[tracing::instrument(level = "debug", skip_all, fields(backend = "onion", db_id = _step.db_id, step = %_step.name, height = _step.tip_height, num_queries = script_hashes.len()))]
    async fn execute_step(
        &mut self,
        script_hashes: &[ScriptHash],
        _step: &SyncStep,
        _db_info: &DatabaseInfo,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        Err(PirError::BackendState(format!(
            "OnionPIR support is not compiled in; cannot query {} script hash(es). \
             Enable the `onion` cargo feature (requires a C++ toolchain + cmake + SEAL)",
            script_hashes.len()
        )))
    }

    #[cfg(not(feature = "onion"))]
    async fn execute_step_keys(
        &mut self,
        script_keys: &[ScriptKey],
        _step: &SyncStep,
        _db_info: &DatabaseInfo,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        Err(PirError::BackendState(format!(
            "OnionPIR support is not compiled in; cannot query {} script key(s)",
            script_keys.len()
        )))
    }
}

mod dual;
mod fhe_query;
mod helpers;

#[allow(unused_imports)]
pub(crate) use helpers::batch_looks_evicted;
#[allow(unused_imports)]
use helpers::*;

#[cfg(all(test, feature = "onion"))]
mod scan_tests;

#[cfg(test)]
mod sync_base_tests;

#[cfg(test)]
mod tests;
