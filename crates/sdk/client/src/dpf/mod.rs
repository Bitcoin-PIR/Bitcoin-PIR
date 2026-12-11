//! DPF-PIR client implementation.
//!
//! This implements the two-level Batch PIR protocol using Distributed Point Functions.
//! Queries are split across two servers; XORing their responses reveals the actual data.

#[cfg(not(target_arch = "wasm32"))]
use crate::connection::WsConnection;
use crate::db_proof::{
    fetch_database_proof_v2, verify_database_proof_v2, DatabaseProofPolicy, VerifiedDatabaseRoots,
};
use crate::merkle_verify::{
    fetch_tree_tops, verify_bucket_merkle_batch_dpf, verify_tree_tops_super_root, BucketMerkleItem,
    TreeTop,
};
use crate::protocol::{
    batch_schema, request_catalog, v2_script_keys, validate_script_keys, validate_sync_plan,
    RESP_ERROR,
};
use crate::transport::PirTransport;
use crate::verified_roots::VerifiedRootState;
use async_trait::async_trait;
use libdpf::Dpf;
use pir_sdk::{
    compute_sync_plan, compute_sync_plan_for_schema, merge_delta_batch, require_fresh_sync,
    require_sync_base, BucketRef, ConnectionState, DatabaseCatalog, DatabaseInfo,
    DualSchemaPirClient, Instant, LeakageRecorder, NoProgress, PirBackendType, PirClient, PirError,
    PirMetrics, PirResult, QueryResult, RoundKind, RoundProfile, ScriptHash, ScriptKey,
    StateListener, SyncPlan, SyncProgress, SyncResult, SyncStep, UtxoEntry,
};
use std::{collections::HashMap, sync::Arc};

// ─── Constants ──────────────────────────────────────────────────────────────

/// Number of cuckoo hash functions for index level.
const INDEX_CUCKOO_NUM_HASHES: usize = 2;

/// Number of cuckoo hash functions for chunk level.
const CHUNK_CUCKOO_NUM_HASHES: usize = 2;

/// Index slot size: 8B tag + 4B start_chunk_id + 1B num_chunks = 13 bytes.
#[allow(dead_code)]
#[cfg(test)]
const INDEX_SLOT_SIZE: usize = 13;

/// Slots per index bin.
const INDEX_SLOTS_PER_BIN: usize = 4;

// NOTE: `INDEX_RESULT_SIZE = INDEX_SLOTS_PER_BIN * INDEX_SLOT_SIZE` is
// not tracked as a constant here — the XOR'd bin content arrives from
// the server already sized, and the two component constants are what
// downstream code indexes against. The equivalent constant lives in
// `apps/server/src/eval.rs` for the server-side table layout.

/// Tag size in bytes.
#[allow(dead_code)]
#[cfg(test)]
const TAG_SIZE: usize = 8;

/// Chunk data size.
const CHUNK_SIZE: usize = 40;

/// Chunk slot size: 4B chunk_id + 40B data.
const CHUNK_SLOT_SIZE: usize = 4 + CHUNK_SIZE;

/// Slots per chunk bin.
const CHUNK_SLOTS_PER_BIN: usize = 3;

// NOTE: `CHUNK_RESULT_SIZE = CHUNK_SLOTS_PER_BIN * CHUNK_SLOT_SIZE` is
// not tracked as a constant here for the same reason as
// `INDEX_RESULT_SIZE` above — see the comment there.

/// Number of PBC hash functions.
const NUM_HASHES: usize = 3;

/// Successful DPF batch response variants (mirror `runtime::protocol`).
const RESP_INDEX_BATCH: u8 = 0x11;
const RESP_CHUNK_BATCH: u8 = 0x21;

mod dual;
mod helpers;
mod session;

use helpers::*;
#[allow(unused_imports)]
pub(crate) use helpers::{
    build_index_alphas_batched, plan_index_pbc_rounds, plan_index_pbc_rounds_for_hashes,
    plan_index_pbc_rounds_for_keys, IndexPbcPlan, IndexPbcRound, IndexPlanSlot,
};

// ─── DPF Client ─────────────────────────────────────────────────────────────

/// DPF-PIR client for two-server PIR queries.
///
/// DPF-PIR is a non-colluding two-server PIR protocol based on
/// Distributed Point Functions. The client splits each query into two
/// DPF keys and sends one to each server; XORing the two servers'
/// responses reveals the target row. Neither server alone learns the
/// queried index, provided the servers don't collude.
///
/// # Examples
///
/// ```ignore
/// use pir_sdk_client::{DpfClient, PirClient, ScriptHash};
///
/// #[tokio::main]
/// async fn main() {
///     let mut client = DpfClient::new(
///         "ws://server0:8091",
///         "ws://server1:8092",
///     );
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
///         println!("Balance: {} sats", qr.total_balance());
///     }
/// }
/// ```
///
/// Delta sync — `sync` keeps no results, so resuming goes through
/// `sync_with_plan` with the previous sync's results:
///
/// ```ignore
/// # use pir_sdk_client::{DpfClient, PirClient, ScriptHash};
/// # #[tokio::main]
/// # async fn main() {
/// # let mut client = DpfClient::new("ws://s0", "ws://s1");
/// # client.connect().await.unwrap();
/// # let script_hashes: Vec<ScriptHash> = vec![[0u8; 20]];
/// let previous = client.sync(&script_hashes, None).await.unwrap();
///
/// // Later: only query what changed since `previous.synced_height`.
/// let catalog = client.fetch_catalog().await.unwrap();
/// let plan = client
///     .compute_sync_plan(&catalog, Some(previous.synced_height))
///     .unwrap();
/// let updated = client
///     .sync_with_plan(&script_hashes, &plan, Some(&previous.results))
///     .await
///     .unwrap();
/// # }
/// ```
pub struct DpfClient {
    server0_url: String,
    server1_url: String,
    conn0: Option<Box<dyn PirTransport>>,
    conn1: Option<Box<dyn PirTransport>>,
    catalog: Option<DatabaseCatalog>,
    /// Optional observer invoked on every `ConnectionState` transition.
    /// `Arc` instead of `Box` so one listener can be shared between a
    /// DPF client, a Harmony client, a logger, etc. — mirrors how the
    /// WASM side stores an `Rc<RefCell<Closure>>` behind a `Wasm32Shim`.
    state_listener: Option<Arc<dyn StateListener>>,
    /// Optional metrics recorder. When installed, fires
    /// `on_connect` / `on_disconnect` lifecycle events and
    /// `on_query_start` / `on_query_end` per-batch callbacks from the
    /// client layer, plus per-frame `on_bytes_sent` /
    /// `on_bytes_received` from the two transports below (wired on
    /// connect via `set_metrics_recorder`).
    metrics_recorder: Option<Arc<dyn PirMetrics>>,
    /// Optional leakage recorder. When installed, every transport-level
    /// roundtrip emits a structured [`RoundProfile`] capturing the
    /// wire-observable shape (round kind, server id, request/response
    /// bytes, per-group or per-query item counts). Used by the
    /// differential-testing harness summarized in `docs/VERIFICATION_OVERVIEW.md`.
    /// Independent of `metrics_recorder` — install neither, either, or
    /// both.
    leakage_recorder: Option<Arc<dyn LeakageRecorder>>,
    verified_roots: VerifiedRootState,
    verified_tree_tops: HashMap<u8, Vec<TreeTop>>,
}

impl DpfClient {
    /// Create a new DPF client.
    pub fn new(server0_url: &str, server1_url: &str) -> Self {
        Self {
            server0_url: server0_url.to_string(),
            server1_url: server1_url.to_string(),
            conn0: None,
            conn1: None,
            catalog: None,
            state_listener: None,
            metrics_recorder: None,
            leakage_recorder: None,
            verified_roots: VerifiedRootState::default(),
            verified_tree_tops: HashMap::new(),
        }
    }

    /// Explicitly install proof-verified roots for this session.
    pub fn install_verified_database_roots(
        &mut self,
        roots: VerifiedDatabaseRoots,
    ) -> PirResult<()> {
        let catalog = self
            .catalog
            .as_ref()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?;
        let db_id = roots.db_id;
        self.verified_roots.install(catalog, roots)?;
        self.verified_tree_tops.remove(&db_id);
        Ok(())
    }

    pub fn clear_verified_database_roots(&mut self) {
        self.verified_roots.clear();
        self.verified_tree_tops.clear();
    }

    /// Clear every value whose authenticity is bound to the current pair of
    /// transports.  A fresh transport pair is a fresh session: keeping the
    /// old catalog or proof/tree-top bindings across it could authorize a
    /// query against a server whose database has rotated.
    fn invalidate_session_bindings(&mut self) {
        self.catalog = None;
        self.clear_verified_database_roots();
    }

    /// Gracefully close and remove any complete or partial transport pair.
    async fn close_transport_slots(&mut self) {
        if let Some(mut conn) = self.conn0.take() {
            let _ = conn.close().await;
        }
        if let Some(mut conn) = self.conn1.take() {
            let _ = conn.close().await;
        }
    }

    pub fn verified_database_roots(&self, db_id: u8) -> Option<&VerifiedDatabaseRoots> {
        self.verified_roots.get(db_id)
    }

    async fn preflight_bucket_tree_tops(&mut self, db: &DatabaseInfo) -> PirResult<()> {
        let Some(roots) = self.verified_roots.get(db.db_id).cloned() else {
            return Ok(());
        };
        if !db.has_bucket_merkle {
            return Err(PirError::VerificationFailed(format!(
                "db_id {} has verified bucket root but catalog disables bucket Merkle",
                db.db_id
            )));
        }
        if self.verified_tree_tops.contains_key(&db.db_id) {
            return Ok(());
        }
        let leakage = self.leakage_recorder.clone();
        let conn = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
        let tops = fetch_tree_tops(conn, db.db_id, leakage.as_ref(), "dpf", 0).await?;
        verify_tree_tops_super_root(
            &tops,
            db.index_k as usize,
            db.chunk_k as usize,
            &roots.bucket_super_root,
        )?;
        self.verified_tree_tops.insert(db.db_id, tops);
        Ok(())
    }

    /// Fetch and bind the bucket Merkle tree-tops for `db_id` to an
    /// explicitly installed database proof before any private query is sent.
    ///
    /// Queries check the tree-tops against an installed root anyway; this
    /// runs the check up front.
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
        let db = catalog
            .databases
            .iter()
            .find(|db| db.db_id == db_id)
            .cloned()
            .ok_or_else(|| PirError::Protocol(format!("db_id {} not present in catalog", db_id)))?;
        self.preflight_bucket_tree_tops(&db).await
    }

    /// Fetch and verify the V2 attested-builder proof bundle for `db_id`.
    ///
    /// The proof is checked against the cached database catalog, fetching the
    /// catalog first if needed. The returned roots are the attested builder
    /// output: chain anchor, UTXO MuHash, bucket Merkle super-root, OnionPIR
    /// super-root, and builder metadata.
    pub async fn verify_database_proof(
        &mut self,
        db_id: u8,
        policy: &DatabaseProofPolicy,
    ) -> PirResult<VerifiedDatabaseRoots> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        let catalog = match &self.catalog {
            Some(c) => c.clone(),
            None => self.fetch_catalog().await?,
        };
        let db_info = catalog
            .databases
            .iter()
            .find(|db| db.db_id == db_id)
            .cloned()
            .ok_or_else(|| PirError::Protocol(format!("db_id {} not present in catalog", db_id)))?;
        let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
        let bundle = fetch_database_proof_v2(conn0.as_mut(), db_id).await?;
        verify_database_proof_v2(&db_info, &bundle, policy)
    }

    /// Install (or replace) a metrics recorder.
    ///
    /// The recorder receives:
    /// * Per-frame `on_bytes_sent` / `on_bytes_received` callbacks from
    ///   each of the two transports (both labelled `"dpf"`).
    /// * Per-batch `on_query_start` / `on_query_end` callbacks fired at
    ///   [`query_batch`](Self::query_batch) entry / exit.
    /// * `on_connect` on successful [`connect`] / `on_disconnect` on
    ///   [`disconnect`].
    ///
    /// If the client is already connected when the recorder is
    /// installed, the recorder is propagated to both transports
    /// immediately (so it starts seeing byte traffic on the next
    /// frame); otherwise it's held until `connect` wires the fresh
    /// transports.
    ///
    /// Pass `None` to uninstall — subsequent callbacks are silenced,
    /// and the transports are told to drop their recorder too.
    pub fn set_metrics_recorder(&mut self, recorder: Option<Arc<dyn PirMetrics>>) {
        self.metrics_recorder = recorder.clone();
        if let Some(ref mut c) = self.conn0 {
            c.set_metrics_recorder(recorder.clone(), "dpf");
        }
        if let Some(ref mut c) = self.conn1 {
            c.set_metrics_recorder(recorder, "dpf");
        }
    }

    /// Fire `on_query_start` on the installed recorder, if any. Returns
    /// the `Instant` captured at the start of the query so a later
    /// [`fire_query_end`](Self::fire_query_end) can compute the
    /// wall-clock duration. Returns `None` when no recorder is
    /// installed — the timing path is short-circuited so the
    /// no-recorder case stays at zero overhead.
    fn fire_query_start(&self, db_id: u8, num_queries: usize) -> Option<Instant> {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_query_start("dpf", db_id, num_queries);
            Some(Instant::now())
        } else {
            None
        }
    }

    /// Fire `on_query_end` on the installed recorder, if any. The
    /// `started_at` value comes from the matching
    /// [`fire_query_start`](Self::fire_query_start) call (i.e. it is
    /// `Some` exactly when a recorder was installed at start time);
    /// `None` produces a `Duration::ZERO`, which the
    /// `AtomicMetrics` recorder treats as a best-effort observation
    /// (see the `Duration::ZERO` semantics on
    /// [`PirMetrics::on_query_end`]).
    fn fire_query_end(
        &self,
        db_id: u8,
        num_queries: usize,
        success: bool,
        started_at: Option<Instant>,
    ) {
        if let Some(rec) = &self.metrics_recorder {
            let duration = started_at.map(|t| t.elapsed()).unwrap_or_default();
            rec.on_query_end("dpf", db_id, num_queries, success, duration);
        }
    }

    /// Fire `on_connect` for a given URL. Both transports are labelled
    /// `"dpf"`, but we still pass the URL through so a recorder can
    /// distinguish server0 from server1.
    fn fire_connect(&self, url: &str) {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_connect("dpf", url);
        }
    }

    /// Fire `on_disconnect` on the installed recorder, if any.
    fn fire_disconnect(&self) {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_disconnect("dpf");
        }
    }

    /// Install (or replace) a leakage recorder.
    ///
    /// Independent of [`set_metrics_recorder`](Self::set_metrics_recorder)
    /// — leakage recorders observe per-round structural events
    /// (round kind, item counts, per-server bytes), while metrics
    /// recorders aggregate byte / latency counters. Tests installing a
    /// [`BufferingLeakageRecorder`](pir_sdk::BufferingLeakageRecorder)
    /// can call [`take_profile`](pir_sdk::BufferingLeakageRecorder::take_profile)
    /// after a query to inspect the recorded sequence of
    /// [`RoundProfile`]s.
    ///
    /// Pass `None` to uninstall — subsequent rounds are silenced.
    pub fn set_leakage_recorder(&mut self, recorder: Option<Arc<dyn LeakageRecorder>>) {
        self.leakage_recorder = recorder;
    }

    /// Emit a [`RoundProfile`] to the installed leakage recorder, if any.
    /// No-op when no recorder is installed — the typical case in
    /// production.
    fn record_round(&self, round: RoundProfile) {
        if let Some(rec) = &self.leakage_recorder {
            rec.record_round("dpf", round);
        }
    }

    /// Register a callback that will be invoked on every
    /// [`ConnectionState`] transition (`Connecting` → `Connected` /
    /// `Disconnected`). Replaces any previously registered listener —
    /// only one listener per client; share one `Arc<dyn StateListener>`
    /// across multiple clients if you need a fan-in sink.
    ///
    /// No-op invocation if the listener is `None`; passing a fresh
    /// `None` clears the slot.
    pub fn set_state_listener(&mut self, listener: Option<Arc<dyn StateListener>>) {
        self.state_listener = listener;
    }

    /// Emit a state transition to the registered listener, if any.
    /// Kept as an inherent method so the async `connect`/`disconnect`
    /// trait impls can fire it without re-borrowing `self`.
    fn notify_state(&self, state: ConnectionState) {
        if let Some(listener) = &self.state_listener {
            listener.on_state_change(state);
        }
    }

    /// Install pre-built transports directly, bypassing the URL-based
    /// [`PirClient::connect`] path.
    ///
    /// This is the test-injection escape hatch the `PirTransport` trait was
    /// designed around: state-machine tests can hand in a [`MockTransport`]
    /// (or any other impl) and drive the client without opening a real
    /// WebSocket. `PirClient::is_connected` returns `true` after this call,
    /// so `fetch_catalog` / `sync_with_plan` work as usual.
    ///
    /// [`MockTransport`]: crate::transport::MockTransport
    #[tracing::instrument(level = "debug", skip_all, fields(backend = "dpf"))]
    pub fn connect_with_transport(
        &mut self,
        conn0: Box<dyn PirTransport>,
        conn1: Box<dyn PirTransport>,
    ) {
        // Injection can also replace a live pair.  Dropping the old slots is
        // synchronous here, but the trust state must follow the same fresh-
        // session rule as the URL-driven connect path.
        self.conn0 = None;
        self.conn1 = None;
        self.invalidate_session_bindings();
        self.conn0 = Some(conn0);
        self.conn1 = Some(conn1);
        // Propagate any installed recorder to the injected transports so
        // state-machine tests see per-frame byte counts just like the
        // URL-driven `connect()` path does.
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(ref mut c) = self.conn0 {
                c.set_metrics_recorder(Some(rec.clone()), "dpf");
            }
            if let Some(ref mut c) = self.conn1 {
                c.set_metrics_recorder(Some(rec), "dpf");
            }
        }
        // Same `Connected` event a URL-driven `connect()` fires — lets
        // injection-driven tests exercise the state listener without a
        // real WebSocket handshake.
        self.fire_connect(&self.server0_url);
        self.fire_connect(&self.server1_url);
        self.notify_state(ConnectionState::Connected);
    }

    /// Execute a single query step for a batch of script hashes.
    ///
    /// Runs PIR queries for each script hash, then — if the target database
    /// publishes a per-bucket Merkle tree (`DatabaseInfo::has_bucket_merkle`) —
    /// performs a single batched Merkle verification covering every INDEX
    /// cuckoo position inspected (two per not-found query) and every CHUNK bin
    /// that returned data. Items whose Merkle proof fails are zeroed (treated
    /// as unverified; callers should treat them as an unknown/error state).
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            backend = "dpf",
            db_id = _step.db_id,
            step = %_step.name,
            height = _step.tip_height,
            num_queries = script_hashes.len(),
        )
    )]
    async fn execute_step(
        &mut self,
        script_hashes: &[ScriptHash],
        _step: &SyncStep,
        db_info: &DatabaseInfo,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        self.execute_step_keys(&v2_script_keys(script_hashes), _step, db_info)
            .await
    }

    async fn execute_step_keys(
        &mut self,
        script_keys: &[ScriptKey],
        _step: &SyncStep,
        db_info: &DatabaseInfo,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        let (results, _traces) = self
            .execute_step_traced_keys(script_keys, _step, db_info)
            .await?;
        Ok(results)
    }

    /// [`execute_step`](Self::execute_step), also returning each query's
    /// probed bins. Results of a database without a bucket-Merkle commitment
    /// stay `merkle_verified = false`.
    #[allow(dead_code)]
    async fn execute_step_traced(
        &mut self,
        script_hashes: &[ScriptHash],
        step: &SyncStep,
        db_info: &DatabaseInfo,
    ) -> PirResult<(Vec<Option<QueryResult>>, Vec<QueryTraces>)> {
        self.execute_step_traced_keys(&v2_script_keys(script_hashes), step, db_info)
            .await
    }

    async fn execute_step_traced_keys(
        &mut self,
        script_keys: &[ScriptKey],
        step: &SyncStep,
        db_info: &DatabaseInfo,
    ) -> PirResult<(Vec<Option<QueryResult>>, Vec<QueryTraces>)> {
        if script_keys.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        validate_script_keys(db_info, script_keys)?;

        let (mut results, traces) = self
            .execute_step_unverified_keys(script_keys, step, db_info)
            .await?;

        if db_info.has_bucket_merkle {
            self.run_merkle_verification(&mut results, &traces, db_info)
                .await?;
        } else {
            log::info!(
                "[PIR-AUDIT] Merkle verification SKIPPED (db_id={} has no bucket Merkle)",
                db_info.db_id
            );
        }

        Ok((results, traces))
    }

    /// Execute the batched INDEX/CHUNK query plan without Merkle
    /// verification.
    async fn execute_step_unverified_keys(
        &mut self,
        script_hashes: &[ScriptKey],
        _step: &SyncStep,
        db_info: &DatabaseInfo,
    ) -> PirResult<(Vec<Option<QueryResult>>, Vec<QueryTraces>)> {
        let mut results: Vec<Option<QueryResult>> = Vec::with_capacity(script_hashes.len());
        let mut traces: Vec<QueryTraces> = Vec::with_capacity(script_hashes.len());

        log::info!(
            "[PIR-AUDIT] execute_step: db_id={}, name={}, height={}, queries={}, has_bucket_merkle={}",
            db_info.db_id,
            db_info.name,
            db_info.height,
            script_hashes.len(),
            db_info.has_bucket_merkle
        );

        // Phase 1: batched INDEX via PBC plan. Drives one or more
        // K-padded DPF INDEX rounds covering all scripthashes; each
        // scripthash's two INDEX Merkle items inherit a unique-per-batch
        // `pbc_group`, so `index_max_items_per_group_per_level = 2`
        // independently of the batch's collision pattern.
        let index_outcomes = self
            .query_index_phase_batched(script_hashes, db_info)
            .await?;

        // Phase 2: per-scripthash CHUNK + result assembly. Mirrors the
        // legacy `query_single` body for the post-INDEX path: found
        // queries fetch their chunks; not-found / whale queries still
        // emit a K_CHUNK-padded dummy CHUNK round (CHUNK Round-Presence
        // Symmetry).
        // M=16 chunk-Merkle padding REMOVED — 2026-05-17, see
        // Retired PLAN_MERKLE_CODING.md Phase 1. A query now fetches/verifies
        // its REAL chunk count. Found-vs-not-found stays hidden:
        // `query_chunk_level(&[])` emits a K_CHUNK-padded dummy CHUNK
        // round for not-found/whale, and the per-bucket Merkle always
        // issues >=1 (all-dummy) CHUNK-Merkle pass (the
        // `chunk_sub_items.is_empty()` skip was removed in
        // merkle_verify.rs). The per-query chunk count is now an
        // admitted leak — mild; ~99% of addresses have 1 chunk.

        for (i, (found_info, index_bins, matched_idx)) in index_outcomes.into_iter().enumerate() {
            let mut q_traces = QueryTraces {
                index_bins,
                matched_index_idx: matched_idx,
                chunk_bins: Vec::new(),
            };

            // Resolve the real-chunk slice for this query. Found queries
            // contribute `start..start+num` real chunks; not-found and
            // whale queries contribute none — `query_chunk_level(&[])`
            // then emits a dummy round-presence CHUNK round.
            let (real_chunk_ids, is_whale, has_real_match): (Vec<u32>, bool, bool) =
                match found_info {
                    Some((start, num, whale)) if num > 0 => {
                        let end = start.checked_add(num as u32).ok_or_else(|| {
                            PirError::MerkleVerificationFailed(format!(
                                "DPF INDEX chunk range overflow for query {i}: start={start} count={num}"
                            ))
                        })?;
                        ((start..end).collect(), whale, true)
                    }
                    Some((_start, _num, whale)) => {
                        // Whale: matched but `num_chunks == 0`. No real
                        // chunks; emit no real UTXO entries.
                        (Vec::new(), whale, true)
                    }
                    None => (Vec::new(), false, false),
                };

            let real_count = real_chunk_ids.len();
            log::info!(
                "[PIR-AUDIT] CHUNK: query #{} fetching {} real chunk(s)",
                i,
                real_count,
            );
            let (chunk_data, chunk_bins) = self.query_chunk_level(&real_chunk_ids, db_info).await?;

            // `query_chunk_level` fails closed unless it recovered every
            // expected slot in order, so no truncation/fallback is safe here.
            let real_data_len = real_count * pir_core::params::CHUNK_SIZE;
            if chunk_bins.len() != real_count || chunk_data.len() != real_data_len {
                return Err(PirError::MerkleVerificationFailed(format!(
                    "DPF CHUNK closure failed for query {i}: recovered {} traces / {} bytes, expected {real_count} / {real_data_len}",
                    chunk_bins.len(),
                    chunk_data.len(),
                )));
            }
            q_traces.chunk_bins = chunk_bins;
            let real_data = chunk_data;

            if !has_real_match {
                // Not-found: no UTXO entries, `chunk_bins` empty.
                // Round-presence holds via the dummy CHUNK round +
                // the all-dummy CHUNK-Merkle pass (merkle_verify.rs).
                results.push(None);
                traces.push(q_traces);
                continue;
            }

            if !is_whale && real_count == 0 {
                // Defensive — `Some((_, num, false))` with `num == 0`
                // would be surprising (matched a non-whale entry that
                // declared 0 chunks). Treat as whale for shape symmetry.
                log::warn!(
                    "[PIR-AUDIT] CHUNK closure: query #{} matched a non-whale INDEX entry with num_chunks=0; treating as whale",
                    i,
                );
            }

            // [DBG_HEX] Hex-dump raw bytes for offline varint trace.

            // A delta record is spent/new outpoints, not a UTXO list: keep
            // its bytes for the merge and do not decode them as one.
            let entries = if db_info.kind.is_delta() {
                Vec::new()
            } else {
                decode_utxo_entries(&real_data)?
            };

            results.push(Some(QueryResult {
                entries,
                is_whale,
                // Set by `run_merkle_verification` once the proofs pass.
                merkle_verified: false,
                raw_chunk_data: if db_info.kind.is_delta() && real_count > 0 {
                    Some(real_data)
                } else {
                    None
                },
                index_bins: Vec::new(),
                chunk_bins: Vec::new(),
                matched_index_idx: None,
            }));
            traces.push(q_traces);
        }

        Ok((results, traces))
    }

    /// Build `BucketMerkleItem`s from collected query traces and verify them
    /// in one padded batch.
    ///
    /// A query whose bins fail verification keeps its result with
    /// `merkle_verified = false`; a not-found query becomes
    /// `Some(QueryResult::merkle_failed())` so the caller can tell the failure
    /// from a verified absence.
    ///
    /// Implementation is a thin shim over the helpers that also power the
    /// crate-internal membership stage: items come from per-query
    /// [`QueryTraces`], while the Merkle walker itself is shared.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(backend = "dpf", db_id = db_info.db_id)
    )]
    async fn run_merkle_verification(
        &mut self,
        results: &mut [Option<QueryResult>],
        traces: &[QueryTraces],
        db_info: &DatabaseInfo,
    ) -> PirResult<()> {
        // Log the per-query outcome/item-count summary — kept here (not in
        // `collect_merkle_items_from_traces`) because this is the path that
        // feeds `[PIR-AUDIT]` audit logs. The crate-internal membership stage
        // rebuilds items from already-audited query results, so it doesn't
        // need to re-log the bin counts.
        for (qi, trace) in traces.iter().enumerate() {
            let outcome = match trace.matched_index_idx {
                Some(_) => {
                    let is_whale = results
                        .get(qi)
                        .and_then(|r| r.as_ref().map(|x| x.is_whale))
                        .unwrap_or(false);
                    if is_whale {
                        "WHALE"
                    } else {
                        "FOUND"
                    }
                }
                None => "NOT FOUND",
            };
            log::info!(
                "[PIR-AUDIT] Merkle: query #{} {} — verifying {} index bins + {} chunk bins",
                qi,
                outcome,
                trace.index_bins.len(),
                trace.chunk_bins.len()
            );
        }

        let (items, item_to_query) = collect_merkle_items_from_traces(traces);
        let verdicts = self
            .verify_merkle_items(&items, &item_to_query, results.len(), db_info)
            .await?;

        for (qi, verdict) in verdicts.into_iter().enumerate() {
            match verdict {
                None => continue, // not touched (no items attached to this query)
                Some(true) => {
                    log::info!("[PIR-AUDIT] Merkle PASSED for query #{}", qi);
                    if let Some(result) = results[qi].as_mut() {
                        result.merkle_verified = true;
                    }
                }
                Some(false) => {
                    log::warn!(
                        "[PIR-AUDIT] Merkle FAILED for query #{}: result kept with merkle_verified = false",
                        qi
                    );
                    // The result keeps its entries; a not-found query becomes
                    // an empty unverified result, distinct from a verified
                    // absence (`None`).
                    results[qi]
                        .get_or_insert_with(QueryResult::merkle_failed)
                        .merkle_verified = false;
                }
            }
        }

        Ok(())
    }

    /// Verifier backend for [`run_merkle_verification`].
    ///
    /// Runs the full Merkle pipeline: `REQ_BUCKET_MERKLE_TREE_TOPS` fetch
    /// on server 0, then [`verify_bucket_merkle_batch_dpf`] (K-padded
    /// sibling rounds across both servers, XOR fold, walk to root).
    /// Returns one verdict per query:
    /// * `None`    — no items attached (query skipped verification).
    /// * `Some(true)`  — all attached items verified.
    /// * `Some(false)` — at least one item failed.
    ///
    /// Padding invariant: per-item Merkle work is uniform by construction
    /// — callers must always attach `INDEX_CUCKOO_NUM_HASHES` INDEX items
    /// per query, regardless of found/not-found (see CLAUDE.md "Merkle
    /// INDEX Item-Count Symmetry").
    async fn verify_merkle_items(
        &mut self,
        items: &[BucketMerkleItem],
        item_to_query: &[usize],
        num_queries: usize,
        db_info: &DatabaseInfo,
    ) -> PirResult<Vec<Option<bool>>> {
        if items.is_empty() {
            log::info!("[PIR-AUDIT] Merkle: no items to verify — nothing to do");
            return Ok(vec![None; num_queries]);
        }

        // Fetch tree-tops blob (server 0 only — both servers share it).
        let leakage = self.leakage_recorder.clone();
        let tree_tops = if let Some(tops) = self.verified_tree_tops.get(&db_info.db_id) {
            tops.clone()
        } else {
            let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
            fetch_tree_tops(conn0, db_info.db_id, leakage.as_ref(), "dpf", 0).await?
        };

        // Disjoint field borrows: `self.conn0` and `self.conn1` are separate
        // Option fields, so we can borrow both mutably at once.
        let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
        let conn1 = self.conn1.as_mut().ok_or(PirError::NotConnected)?;
        let index_k = db_info.index_k as usize;
        let chunk_k = db_info.chunk_k as usize;
        let per_item = verify_bucket_merkle_batch_dpf(
            conn0,
            conn1,
            items,
            db_info.index_bins,
            db_info.chunk_bins,
            index_k,
            chunk_k,
            db_info.db_id,
            &tree_tops,
            leakage,
        )
        .await?;

        // Aggregate per-item outcomes back to per-query verdicts:
        // a query passes iff ALL its items pass.
        let mut per_query: Vec<Option<bool>> = vec![None; num_queries];
        for (ii, ok) in per_item.iter().enumerate() {
            let qi = item_to_query[ii];
            per_query[qi] = match per_query[qi] {
                None => Some(*ok),
                Some(prev) => Some(prev && *ok),
            };
        }
        Ok(per_query)
    }

    /// Batched INDEX phase for Option-B `index_max_items_per_group_per_level`
    /// closure. Drives one or more PBC rounds (each a single K-padded DPF
    /// INDEX request per server) covering `script_hashes.len()` queries
    /// in total, then decodes per-scripthash results out of the per-round
    /// XOR responses.
    ///
    /// At N=1 the planner places the single scripthash in
    /// `derive_groups_3(_, k)[0]` and emits one round, exactly matching
    /// the legacy single-query behaviour of [`query_index_level`]. At
    /// N≥2 the planner spreads colliding-`[0]` scripthashes across their
    /// alternate candidate groups, so every round has at most one
    /// real query per group and each scripthash's two INDEX Merkle
    /// items inherit a unique-per-batch `pbc_group`. The wire-observable
    /// `max_items_per_group_per_level` is then 2 (independent of which
    /// scripthashes were queried), which is exactly the closure target
    /// for the `index_max_items_per_group_per_level` axis admitted in
    /// `Bitcoin-PIR/protocol-proofs/Leakage.ec`.
    ///
    /// Per-server wire round count = `n_pbc_rounds`; for typical
    /// batches with `N ≤ k` the planner packs into 1 round.
    #[tracing::instrument(
        level = "trace",
        skip_all,
        fields(backend = "dpf", db_id = db_info.db_id, num_queries = script_hashes.len())
    )]
    async fn query_index_phase_batched(
        &mut self,
        script_hashes: &[ScriptKey],
        db_info: &DatabaseInfo,
    ) -> PirResult<Vec<IndexOutcome>> {
        let k = db_info.index_k as usize;
        let bins = db_info.index_bins as usize;
        let dpf_n = db_info.dpf_n_index;
        let tag_seed = db_info.tag_seed;
        let master_seed = db_info.index_master_seed;
        let n = script_hashes.len();

        // PBC plan over candidate groups. The placement view tells us
        // each scripthash's `(round_id, pbc_group)` so we know which
        // round's response to read and which group its Merkle items
        // inherit; the rounds view is what the alpha matrix needs.
        let (rounds, placement) = plan_index_pbc_rounds_for_keys(script_hashes, k)?;

        log::info!(
            "[PIR-AUDIT] INDEX batched query: {} queries planned into {} PBC round(s) (K={})",
            n,
            rounds.len(),
            k,
        );

        // Pre-compute each scripthash's cuckoo positions in ITS PLANNED
        // group. The cuckoo key is keyed on `pbc_group`, so a scripthash
        // routed to its [1] gets a different bin than at its [0]. This
        // matches what the server stores at build time (the build script
        // replicates entries to all 3 candidate groups, each indexed by
        // its group-specific cuckoo key).
        let mut my_locs_per_sh: Vec<[u64; INDEX_CUCKOO_NUM_HASHES]> = Vec::with_capacity(n);
        for (sh_idx, sh) in script_hashes.iter().enumerate() {
            let pbc_group = placement[sh_idx].pbc_group;
            let mut locs = [0u64; INDEX_CUCKOO_NUM_HASHES];
            for (h, loc) in locs.iter_mut().enumerate() {
                let key = pir_core::hash::derive_cuckoo_key(master_seed, pbc_group, h);
                *loc = sh.cuckoo_hash(key, bins) as u64;
            }
            my_locs_per_sh.push(locs);
        }

        // Per-scripthash output buffers.
        let mut found_info: Vec<Option<(u32, u8, bool)>> = vec![None; n];
        let mut index_bins_per_sh: Vec<Vec<IndexBinTrace>> = (0..n)
            .map(|_| Vec::with_capacity(INDEX_CUCKOO_NUM_HASHES))
            .collect();
        let mut matched_idx_per_sh: Vec<Option<usize>> = vec![None; n];

        let dpf = Dpf::with_default_key();
        let mut rng = SimpleRng::new();

        for (round_id, round) in rounds.iter().enumerate() {
            // Build placed_locs[g] for this round.
            let mut placed_locs: Vec<Option<[u64; INDEX_CUCKOO_NUM_HASHES]>> =
                (0..k).map(|_| None).collect();
            for &(sh_idx, pbc_group) in round {
                placed_locs[pbc_group] = Some(my_locs_per_sh[sh_idx]);
            }

            // Build alpha matrix and DPF keys (same shape every round).
            let alphas = build_index_alphas_batched(k, &placed_locs, bins, || rng.next_u64());
            let mut s0_keys: Vec<Vec<Vec<u8>>> = Vec::with_capacity(k);
            let mut s1_keys: Vec<Vec<Vec<u8>>> = Vec::with_capacity(k);
            for group_alphas in &alphas {
                let mut s0_group = Vec::with_capacity(INDEX_CUCKOO_NUM_HASHES);
                let mut s1_group = Vec::with_capacity(INDEX_CUCKOO_NUM_HASHES);
                for &alpha in group_alphas {
                    let (k0, k1) = dpf.gen(alpha, dpf_n);
                    s0_group.push(k0.to_bytes());
                    s1_group.push(k1.to_bytes());
                }
                s0_keys.push(s0_group);
                s1_keys.push(s1_group);
            }

            // Wire format identical to the single-query path —
            // `encode_batch_query` packs the K × INDEX_CUCKOO_NUM_HASHES
            // matrix unchanged. round_id encodes the PBC round so a
            // future server update could distinguish multi-round batches
            // for telemetry; today's server ignores it for INDEX.
            let req0 = encode_batch_query(0x11, 0, round_id as u16, db_info.db_id, &s0_keys);
            let req1 = encode_batch_query(0x11, 0, round_id as u16, db_info.db_id, &s1_keys);

            let req0_bytes = req0.len() as u64;
            let req1_bytes = req1.len() as u64;
            let items_s0: Vec<u32> = s0_keys.iter().map(|g| g.len() as u32).collect();
            let items_s1: Vec<u32> = s1_keys.iter().map(|g| g.len() as u32).collect();

            let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
            conn0.send(req0).await?;
            let conn1 = self.conn1.as_mut().ok_or(PirError::NotConnected)?;
            conn1.send(req1).await?;
            let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
            let resp0 = conn0.recv().await?;
            let conn1 = self.conn1.as_mut().ok_or(PirError::NotConnected)?;
            let resp1 = conn1.recv().await?;

            self.record_round(RoundProfile {
                kind: RoundKind::Index,
                server_id: 0,
                db_id: Some(db_info.db_id),
                request_bytes: req0_bytes,
                response_bytes: resp0.len() as u64,
                items: items_s0,
            });
            self.record_round(RoundProfile {
                kind: RoundKind::Index,
                server_id: 1,
                db_id: Some(db_info.db_id),
                request_bytes: req1_bytes,
                response_bytes: resp1.len() as u64,
                items: items_s1,
            });

            let expected_round_id = round_id as u16;
            let results0 = decode_batch_response(
                &resp0,
                RESP_INDEX_BATCH,
                "RESP_INDEX_BATCH (0x11)",
                expected_round_id,
                "INDEX server0",
            )?;
            let results1 = decode_batch_response(
                &resp1,
                RESP_INDEX_BATCH,
                "RESP_INDEX_BATCH (0x11)",
                expected_round_id,
                "INDEX server1",
            )?;
            // Server-declared shape must cover the K × INDEX_CUCKOO_NUM_HASHES
            // request before the results[group][h] indexing below.
            check_batch_response_shape(&results0, k, INDEX_CUCKOO_NUM_HASHES, "INDEX server0")?;
            check_batch_response_shape(&results1, k, INDEX_CUCKOO_NUM_HASHES, "INDEX server1")?;

            // Decode each scripthash placed in THIS round.
            for &(sh_idx, pbc_group) in round {
                let sh = &script_hashes[sh_idx];
                let my_tag = sh.tag(tag_seed);
                let my_locs = my_locs_per_sh[sh_idx];

                for h in 0..INDEX_CUCKOO_NUM_HASHES {
                    let mut bin_content = results0[pbc_group][h].clone();
                    xor_into(&mut bin_content, &results1[pbc_group][h]);

                    let bin_index = my_locs[h] as u32;
                    let pos = index_bins_per_sh[sh_idx].len();
                    index_bins_per_sh[sh_idx].push(IndexBinTrace {
                        pbc_group,
                        bin_index,
                        bin_content: bin_content.clone(),
                    });

                    let hit = find_entry_in_index_result_with_layout(
                        &bin_content,
                        &my_tag[..db_info.tag_size()],
                        db_info.index_slot_size(),
                    )?;
                    if let Some((start_chunk, num_chunks, _)) = found_info[sh_idx] {
                        // The other cuckoo bin must not hold the tag with
                        // another entry (it can be the same bin).
                        if hit.is_some_and(|other| other != (start_chunk, num_chunks as u32)) {
                            return Err(PirError::ambiguous_index_entry());
                        }
                        log::info!(
                            "[PIR-AUDIT] INDEX[sh={}] extra probe at h={} (group={}, bin={}) — tracked for Merkle uniformity",
                            sh_idx, h, pbc_group, bin_index,
                        );
                        continue;
                    }

                    if let Some((start_chunk, num_chunks)) = hit {
                        let is_whale = num_chunks == 0;
                        log::info!(
                            "[PIR-AUDIT] INDEX[sh={}] FOUND at h={} (group={}, bin={}): start_chunk={}, num_chunks={}, whale={}",
                            sh_idx, h, pbc_group, bin_index, start_chunk, num_chunks, is_whale,
                        );
                        matched_idx_per_sh[sh_idx] = Some(pos);
                        found_info[sh_idx] = Some((start_chunk, num_chunks as u8, is_whale));
                    } else {
                        log::info!(
                            "[PIR-AUDIT] INDEX[sh={}] miss at h={} (group={}, bin={})",
                            sh_idx,
                            h,
                            pbc_group,
                            bin_index,
                        );
                    }
                }
            }
        }

        Ok((0..n)
            .map(|i| {
                (
                    found_info[i],
                    std::mem::take(&mut index_bins_per_sh[i]),
                    matched_idx_per_sh[i],
                )
            })
            .collect())
    }

    /// Execute chunk-level PIR queries (multi-round).
    ///
    /// Returns `(chunk_data, chunk_bins)`:
    /// * `chunk_data` — assembled raw chunk bytes in the order of `chunk_ids`.
    /// * `chunk_bins` — per-chunk (pbc_group, bin_index, bin_content) for every
    ///   chunk we actually located. The `bin_content` is the XOR-reconstructed
    ///   full bin (all `CHUNK_SLOTS_PER_BIN` slots), which is what the per-bucket
    ///   Merkle tree commits to.
    ///
    /// Padding invariants:
    /// 1. Each round emits exactly K_CHUNK DPF queries regardless of how
    ///    many real chunks that round carries (per-round PBC padding).
    /// 2. **CHUNK Round-Presence Symmetry** (CLAUDE.md): when `chunk_ids`
    ///    is empty (not-found / whale callers), still issue exactly one
    ///    K_CHUNK-padded round so the server cannot infer found-vs-not-found
    ///    from absence of CHUNK traffic. The dummy round's response is
    ///    discarded.
    #[tracing::instrument(
        level = "trace",
        skip_all,
        fields(backend = "dpf", db_id = db_info.db_id)
    )]
    async fn query_chunk_level(
        &mut self,
        chunk_ids: &[u32],
        db_info: &DatabaseInfo,
    ) -> PirResult<(Vec<u8>, Vec<ChunkBinTrace>)> {
        let k = db_info.chunk_k as usize;
        let bins = db_info.chunk_bins as usize;
        let dpf_n = db_info.dpf_n_chunk;
        let master_seed = db_info.chunk_master_seed;

        // Plan multi-round chunk retrieval. When the caller passed an
        // empty `chunk_ids` list (not-found or whale path), force one
        // empty round so we still emit a K_CHUNK-padded DPF batch on
        // the wire — see invariant 2 in the doc comment above. The
        // padding lives in the small pure helper
        // `pad_chunk_rounds_for_presence` so we can Kani-verify the
        // `result.len() >= 1` postcondition in isolation.
        let planned = plan_chunk_rounds(chunk_ids, k);
        let was_empty = planned.is_empty();
        let rounds = pad_chunk_rounds_for_presence(planned);
        if was_empty {
            log::info!(
                "[PIR-AUDIT] CHUNK round-presence padding: chunk_ids empty → \
                 emitting 1 dummy K_CHUNK-padded round (all-random alphas)"
            );
        }

        log::info!(
            "[PIR-AUDIT] CHUNK phase: {} chunks across {} rounds, k={}, bins={} (each round K_CHUNK-padded to {} groups)",
            chunk_ids.len(),
            rounds.len(),
            k,
            bins,
            k
        );

        let mut all_data = Vec::new();
        let mut chunk_data_map: std::collections::HashMap<u32, Vec<u8>> =
            std::collections::HashMap::new();
        // One trace per chunk successfully located; keyed by chunk_id so later
        // loss-order preservation matches `chunk_ids`.
        let mut chunk_trace_map: std::collections::HashMap<u32, ChunkBinTrace> =
            std::collections::HashMap::new();

        for (round_id, round) in rounds.iter().enumerate() {
            // Generate DPF keys for this round
            let dpf = Dpf::with_default_key();
            let mut rng = SimpleRng::new();

            let mut s0_keys: Vec<Vec<Vec<u8>>> = vec![Vec::new(); k];
            let mut s1_keys: Vec<Vec<Vec<u8>>> = vec![Vec::new(); k];

            // Track which chunk is in which group for this round
            let mut group_to_chunk: std::collections::HashMap<usize, u32> =
                std::collections::HashMap::new();

            for &(chunk_id, group_id) in round {
                group_to_chunk.insert(group_id, chunk_id);
            }

            // Per-group, per-cuckoo-hash bin index that real queries will hit.
            // We need these later to record (group, bin_index) for each chunk
            // we actually find.
            let mut real_locs: std::collections::HashMap<(usize, usize), u32> =
                std::collections::HashMap::new();

            for g in 0..k {
                for h in 0..CHUNK_CUCKOO_NUM_HASHES {
                    let alpha = if let Some(&chunk_id) = group_to_chunk.get(&g) {
                        let key = pir_core::hash::derive_cuckoo_key(master_seed, g, h);
                        let loc = pir_core::hash::cuckoo_hash_int(chunk_id, key, bins) as u64;
                        real_locs.insert((g, h), loc as u32);
                        loc
                    } else {
                        rng.next_u64() % bins as u64
                    };

                    let (k0, k1) = dpf.gen(alpha, dpf_n);
                    s0_keys[g].push(k0.to_bytes());
                    s1_keys[g].push(k1.to_bytes());
                }
            }

            // Send to both servers
            let req0 = encode_batch_query(0x21, 1, round_id as u16, db_info.db_id, &s0_keys);
            let req1 = encode_batch_query(0x21, 1, round_id as u16, db_info.db_id, &s1_keys);

            // Capture wire shape before `send` consumes the request buffers.
            // CHUNK item counts vary per-group (admitted leak — reveals UTXO
            // count for found queries); recording the actual lengths is what
            // makes the leakage profile capture that variation.
            let req0_bytes = req0.len() as u64;
            let req1_bytes = req1.len() as u64;
            let items_s0: Vec<u32> = s0_keys.iter().map(|g| g.len() as u32).collect();
            let items_s1: Vec<u32> = s1_keys.iter().map(|g| g.len() as u32).collect();

            let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
            conn0.send(req0).await?;

            let conn1 = self.conn1.as_mut().ok_or(PirError::NotConnected)?;
            conn1.send(req1).await?;

            // Receive responses
            let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
            let resp0 = conn0.recv().await?;

            let conn1 = self.conn1.as_mut().ok_or(PirError::NotConnected)?;
            let resp1 = conn1.recv().await?;

            self.record_round(RoundProfile {
                kind: RoundKind::Chunk,
                server_id: 0,
                db_id: Some(db_info.db_id),
                request_bytes: req0_bytes,
                response_bytes: resp0.len() as u64,
                items: items_s0,
            });
            self.record_round(RoundProfile {
                kind: RoundKind::Chunk,
                server_id: 1,
                db_id: Some(db_info.db_id),
                request_bytes: req1_bytes,
                response_bytes: resp1.len() as u64,
                items: items_s1,
            });

            // Parse and XOR results
            let expected_round_id = round_id as u16;
            let results0 = decode_batch_response(
                &resp0,
                RESP_CHUNK_BATCH,
                "RESP_CHUNK_BATCH (0x21)",
                expected_round_id,
                "CHUNK server0",
            )?;
            let results1 = decode_batch_response(
                &resp1,
                RESP_CHUNK_BATCH,
                "RESP_CHUNK_BATCH (0x21)",
                expected_round_id,
                "CHUNK server1",
            )?;
            // Server-declared shape must cover the K × CHUNK_CUCKOO_NUM_HASHES
            // request before the results[group][h] indexing below.
            check_batch_response_shape(&results0, k, CHUNK_CUCKOO_NUM_HASHES, "CHUNK server0")?;
            check_batch_response_shape(&results1, k, CHUNK_CUCKOO_NUM_HASHES, "CHUNK server1")?;

            // Extract chunk data for each chunk in this round
            for &(chunk_id, group_id) in round {
                let mut found_any = false;
                for h in 0..CHUNK_CUCKOO_NUM_HASHES {
                    let mut bin_content = results0[group_id][h].clone();
                    xor_into(&mut bin_content, &results1[group_id][h]);

                    if find_chunk_in_result(&bin_content, chunk_id).is_some() {
                        // Slice the actual chunk payload for decoding.
                        let data = find_chunk_in_result(&bin_content, chunk_id)
                            .expect("find_chunk_in_result returned Some above")
                            .to_vec();
                        let bin_index = *real_locs.get(&(group_id, h)).ok_or_else(|| {
                            PirError::InvalidState(format!(
                                "missing recorded loc for chunk_id={} group={} h={}",
                                chunk_id, group_id, h
                            ))
                        })?;
                        chunk_data_map.insert(chunk_id, data);
                        chunk_trace_map.insert(
                            chunk_id,
                            ChunkBinTrace {
                                pbc_group: group_id,
                                bin_index,
                                bin_content,
                            },
                        );
                        log::info!(
                            "[PIR-AUDIT] CHUNK FOUND: chunk_id={}, group={}, bin={}, cuckoo_h={}",
                            chunk_id,
                            group_id,
                            bin_index,
                            h
                        );
                        found_any = true;
                        break;
                    }
                }
                if !found_any {
                    return Err(PirError::MerkleVerificationFailed(format!(
                        "DPF CHUNK missing: chunk_id={chunk_id}, group={group_id}"
                    )));
                }
            }
        }

        // Assemble chunk data + traces in the order of `chunk_ids`.
        let mut chunk_bins = Vec::with_capacity(chunk_ids.len());
        for chunk_id in chunk_ids {
            if let Some(data) = chunk_data_map.get(chunk_id) {
                all_data.extend_from_slice(data);
            }
            if let Some(trace) = chunk_trace_map.remove(chunk_id) {
                chunk_bins.push(trace);
            }
        }

        let expected_bytes = chunk_ids.len() * pir_core::params::CHUNK_SIZE;
        if chunk_bins.len() != chunk_ids.len() || all_data.len() != expected_bytes {
            return Err(PirError::MerkleVerificationFailed(format!(
                "DPF CHUNK reassembly incomplete: recovered {} traces / {} bytes, expected {} / {}",
                chunk_bins.len(),
                all_data.len(),
                chunk_ids.len(),
                expected_bytes,
            )));
        }

        Ok((all_data, chunk_bins))
    }
}

#[cfg(test)]
mod sync_base_tests;

#[cfg(test)]
mod delta_tests;

#[cfg(test)]
mod tests;
