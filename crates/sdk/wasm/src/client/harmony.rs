use super::*;

// ─── WasmHarmonyClient ──────────────────────────────────────────────────────

/// Two-server HarmonyPIR client (hint server + query server) exposed to
/// JavaScript.
///
/// HarmonyPIR has a stateful hint phase — hints are fetched from the
/// hint server once per `(db_id, level)` and replayed against the query
/// server for each query. The wrapper preserves this: a single
/// `WasmHarmonyClient` reuses hints across multiple `sync` calls on the
/// same database, so amortised cost drops after the first query.
///
/// ```javascript
/// import init, { WasmHarmonyClient } from 'pir-sdk-wasm';
/// await init();
/// const client = new WasmHarmonyClient('wss://hint...', 'wss://query...');
/// await client.connect();
/// const res = await client.sync(scriptHashesU8, null);
/// ```
#[wasm_bindgen]
pub struct WasmHarmonyClient {
    inner: HarmonyClient,
    /// Per-server cache of the handshake-eph seed committed-to in the
    /// most recent `attest()` call's REPORT_DATA. Index 0 = hint
    /// server, index 1 = query server. See
    /// [`WasmDpfClient::attest_eph_seeds`].
    attest_eph_seeds: [Option<[u8; 32]>; 2],
    /// The same cache for the hybrid channel (`attestV3`).
    attest_hybrid_seeds: HybridAttestSeedSlots,
}

#[wasm_bindgen]
impl WasmHarmonyClient {
    /// Create a new HarmonyPIR client. Generates a random master PRP key
    /// from `performance.now()`-ish entropy (see `HarmonyClient::new`).
    /// Callers that want a stable key (e.g. to reuse cached hints across
    /// sessions) must call `setMasterKey`.
    #[wasm_bindgen(constructor)]
    pub fn new(hint_server_url: &str, query_server_url: &str) -> Self {
        Self {
            inner: HarmonyClient::new(hint_server_url, query_server_url),
            attest_eph_seeds: [None, None],
            attest_hybrid_seeds: [None, None],
        }
    }

    /// Override the 16-byte master PRP key. Invalidates any previously
    /// loaded hints — the next `sync`/`queryBatch` call will re-fetch.
    ///
    /// Rejects if `key` is not exactly 16 bytes.
    #[wasm_bindgen(js_name = setMasterKey)]
    pub fn set_master_key(&mut self, key: &[u8]) -> Result<(), JsError> {
        validate_master_key_len(key.len()).map_err(|e| JsError::new(&e))?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(key);
        self.inner.set_master_key(arr);
        Ok(())
    }

    /// Return the effective 16-byte master key used by the loaded hint state.
    /// V2 hint setup replaces the initial client key with a server-assigned
    /// value, so browser persistence must read this value after hint download.
    #[wasm_bindgen(js_name = cacheMasterKey)]
    pub fn cache_master_key(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.cache_master_key()[..])
    }

    /// Override the 32-byte AES-256 master PRP key for `PRP_HMR12_256` / `PRP_FASTPRP_256`.
    #[wasm_bindgen(js_name = setMasterKey256)]
    pub fn set_master_key_256(&mut self, key: &[u8]) -> Result<(), JsError> {
        validate_master_key_256_len(key.len()).map_err(|e| JsError::new(&e))?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(key);
        self.inner.set_master_key_256(arr);
        Ok(())
    }

    /// Return the effective 32-byte AES-256 master PRP key used when a 256-bit backend is active.
    #[wasm_bindgen(js_name = cacheMasterKey256)]
    pub fn cache_master_key_256(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.cache_master_key_256()[..])
    }

    /// Return the effective PRP backend selected by V2 hint setup.
    #[wasm_bindgen(js_name = cachePrpBackend)]
    pub fn cache_prp_backend(&self) -> u8 {
        self.inner.cache_prp_backend()
    }

    /// Select the PRP backend.
    ///
    /// Accepts [`PRP_HMR12`] or [`PRP_FASTPRP`].
    /// [`PRP_HMR12`] is the reference backend (always
    /// available); the faster backends require the corresponding cargo
    /// features on the enclosing build.
    #[wasm_bindgen(js_name = setPrpBackend)]
    pub fn set_prp_backend(&mut self, backend: u8) -> Result<(), JsError> {
        validate_prp_backend(backend).map_err(|e| JsError::new(&e))?;
        self.inner.set_prp_backend(backend);
        Ok(())
    }

    /// Open WebSocket connections to both hint and query servers.
    #[wasm_bindgen(js_name = connect)]
    pub async fn connect(&mut self) -> Result<(), JsError> {
        self.inner.connect().await.map_err(err_to_js)
    }

    /// Close both WebSocket connections.
    #[wasm_bindgen(js_name = disconnect)]
    pub async fn disconnect(&mut self) -> Result<(), JsError> {
        self.attest_eph_seeds = [None, None];
        self.attest_hybrid_seeds = [None, None];
        self.inner.disconnect().await.map_err(err_to_js)
    }

    /// True while both connections are live.
    #[wasm_bindgen(getter, js_name = isConnected)]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Fetch the database catalog from the hint server.
    #[wasm_bindgen(js_name = fetchCatalog)]
    pub async fn fetch_catalog(&mut self) -> Result<WasmDatabaseCatalog, JsError> {
        let catalog = self.inner.fetch_catalog().await.map_err(err_to_js)?;
        Ok(WasmDatabaseCatalog::from_native(catalog))
    }

    /// Fetch and verify the attested-builder proof bundle for `dbId`.
    ///
    /// See [`WasmDpfClient::verify_database_proof`] for policy argument
    /// semantics. Mainnet network magic is always enforced.
    #[wasm_bindgen(js_name = verifyDatabaseProof)]
    pub async fn verify_database_proof(
        &mut self,
        db_id: u8,
        expected_params_hash_hex: Option<String>,
        allowed_builder_binary_sha256_hex: Option<String>,
        allowed_builder_git_commit: Option<String>,
    ) -> Result<WasmDatabaseProof, JsError> {
        let policy = database_proof_policy(
            expected_params_hash_hex,
            allowed_builder_binary_sha256_hex,
            allowed_builder_git_commit,
        )?;
        let roots = self
            .inner
            .verify_database_proof(db_id, &policy)
            .await
            .map_err(err_to_js)?;
        Ok(WasmDatabaseProof { inner: roots })
    }

    /// Install the roots of a proof returned by `verifyDatabaseProof` (after
    /// any pin comparison): queries then check the Merkle tree-tops against
    /// them.
    #[wasm_bindgen(js_name = installVerifiedDatabaseProof)]
    pub fn install_verified_database_proof(
        &mut self,
        proof: WasmDatabaseProof,
    ) -> Result<(), JsError> {
        self.inner
            .install_verified_database_roots(proof.inner)
            .map_err(err_to_js)
    }

    /// Check the bucket Merkle tree-tops against the installed roots now
    /// instead of at the first query.
    #[wasm_bindgen(js_name = preflightDatabase)]
    pub async fn preflight_database(&mut self, db_id: u8) -> Result<(), JsError> {
        self.inner
            .preflight_verified_database(db_id)
            .await
            .map_err(err_to_js)
    }

    /// End-to-end sync. See [`WasmDpfClient::sync`] for argument
    /// semantics — the wire path differs but the JS-facing shape is
    /// identical.
    #[wasm_bindgen(js_name = sync)]
    pub async fn sync(
        &mut self,
        script_hashes: &Uint8Array,
        last_height: Option<u32>,
        schema_version: Option<u8>,
    ) -> Result<WasmSyncResult, JsError> {
        let packed = script_hashes.to_vec();
        let result = if let Some(version) = schema_version {
            let keys = unpack_script_keys(&packed, version).map_err(|e| JsError::new(&e))?;
            DualSchemaPirClient::sync_keys(&mut self.inner, &keys, last_height)
                .await
                .map_err(err_to_js)?
        } else {
            let script_hashes = unpack_script_hashes(&packed).map_err(|e| JsError::new(&e))?;
            self.inner
                .sync(&script_hashes, last_height)
                .await
                .map_err(err_to_js)?
        };
        Ok(WasmSyncResult { inner: result })
    }

    /// Low-level: query a single database by `db_id`. See
    /// [`WasmDpfClient::query_batch`].
    #[wasm_bindgen(js_name = queryBatch)]
    pub async fn query_batch(
        &mut self,
        script_hashes: &Uint8Array,
        db_id: u8,
        schema_version: Option<u8>,
    ) -> Result<JsValue, JsError> {
        let packed = script_hashes.to_vec();
        let results = if let Some(version) = schema_version {
            let keys = unpack_script_keys(&packed, version).map_err(|e| JsError::new(&e))?;
            DualSchemaPirClient::query_keys(&mut self.inner, &keys, db_id)
                .await
                .map_err(err_to_js)?
        } else {
            let script_hashes = unpack_script_hashes(&packed).map_err(|e| JsError::new(&e))?;
            self.inner
                .query_batch(&script_hashes, db_id)
                .await
                .map_err(err_to_js)?
        };
        Ok(to_js_object(&query_results_to_json(&results)))
    }

    // ─── Session 5: inspector / verify / DB-switch / hint-cache surface ─────

    /// Send REQ_ATTEST to the hint (`serverIndex=0`) or query
    /// (`serverIndex=1`) server and return the verification result.
    /// See [`WasmDpfClient::attest`] for the full semantics (including
    /// the bound-nonce derivation that ties this attestation to the
    /// subsequent handshake).
    #[wasm_bindgen(js_name = attest)]
    pub async fn attest(&mut self, server_index: u8) -> Result<WasmAttestVerification, JsError> {
        if server_index >= 2 {
            return Err(JsError::new(&format!(
                "attest: serverIndex must be 0 or 1, got {}",
                server_index
            )));
        }
        begin_attest_attempt(
            &mut self.attest_eph_seeds,
            &mut self.attest_hybrid_seeds,
            server_index as usize,
        );
        let mut eph_seed = [0u8; 32];
        let mut random_32 = [0u8; 32];
        getrandom::getrandom(&mut eph_seed)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut random_32)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        let client_eph_pub = pir_channel::eph_pub_from_seed(eph_seed);
        let nonce = pir_core::attest::derive_attest_nonce(client_eph_pub, random_32);
        let v = self
            .inner
            .attest(server_index, nonce)
            .await
            .map_err(err_to_js)?;
        self.attest_eph_seeds[server_index as usize] = Some(eph_seed);
        Ok(WasmAttestVerification::from_inner(v))
    }

    /// Hybrid counterpart of [`Self::attest`] (`REQ_ATTEST_V3`) for the hint
    /// (`serverIndex=0`) or query (`serverIndex=1`) server; `undefined` when
    /// that server has no hybrid channel. See [`WasmDpfClient::attest_v3`].
    #[wasm_bindgen(js_name = attestV3)]
    pub async fn attest_v3(
        &mut self,
        server_index: u8,
    ) -> Result<Option<WasmAttestVerification>, JsError> {
        if server_index >= 2 {
            return Err(JsError::new(&format!(
                "attestV3: serverIndex must be 0 or 1, got {}",
                server_index
            )));
        }
        begin_attest_attempt(
            &mut self.attest_eph_seeds,
            &mut self.attest_hybrid_seeds,
            server_index as usize,
        );
        let seeds = HybridAttestSeeds::generate()?;
        let nonce = seeds.attest_nonce();
        let result = self.inner.attest_v3(server_index, nonce).await;
        let Some(verified) = hybrid_attest_outcome(result).map_err(err_to_js)? else {
            return Ok(None);
        };
        self.attest_hybrid_seeds[server_index as usize] = Some(seeds);
        Ok(Some(WasmAttestVerification::from_v3(verified)))
    }

    /// Send REQ_ANNOUNCE to the hint (`serverIndex=0`) or query
    /// (`serverIndex=1`) server. See [`WasmDpfClient::announce`] for
    /// full semantics.
    #[wasm_bindgen(js_name = announce)]
    pub async fn announce(
        &mut self,
        server_index: u8,
    ) -> Result<WasmAnnounceVerification, JsError> {
        if server_index >= 2 {
            return Err(JsError::new(&format!(
                "announce: serverIndex must be 0 or 1, got {}",
                server_index
            )));
        }
        let v = self.inner.announce(server_index).await.map_err(err_to_js)?;
        Ok(WasmAnnounceVerification { inner: v })
    }

    /// Pay the hint (0) or query (1) server's metered frames from
    /// `provider` when it requires credits; see [`WasmDpfClient::enable_credits`]. `provider(credits)` returns
    /// `{ kind, payload, credits }` or `null`; it is called from inside
    /// query calls whenever the connection's balance runs short. Resolves
    /// to `"not-enabled"`, `"not-required"`, `"required"`, or `"best-effort"`
    /// (free while the server has room, paid only when busy). Call after
    /// [`Self::upgrade_to_secure_channel`].
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = enableCredits)]
    pub async fn enable_credits(
        &mut self,
        server_index: u8,
        provider: js_sys::Function,
    ) -> Result<String, JsError> {
        if server_index >= 2 {
            return Err(JsError::new(&format!(
                "enableCredits: serverIndex must be 0 or 1, got {}",
                server_index
            )));
        }
        let provider = Arc::new(crate::credit::JsCreditProvider::new(provider));
        let status = self
            .inner
            .enable_credits(server_index, provider)
            .await
            .map_err(err_to_js)?;
        Ok(crate::credit::credit_status_str(status).to_owned())
    }

    /// Present credits (docs/CREDITS.md) on the hint (0) or query (1)
    /// server; resolves to `{ gasAdded, gasBalance }`. See
    /// [`WasmDpfClient::present_credits`].
    #[wasm_bindgen(js_name = presentCredits)]
    pub async fn present_credits(
        &mut self,
        server_index: u8,
        kind: u8,
        payload: &[u8],
    ) -> Result<JsValue, JsError> {
        if server_index >= 2 {
            return Err(JsError::new(&format!(
                "presentCredits: serverIndex must be 0 or 1, got {}",
                server_index
            )));
        }
        let receipt = self
            .inner
            .present_credits(server_index, kind, payload)
            .await
            .map_err(err_to_js)?;
        Ok(crate::credit::credit_receipt_to_js(receipt))
    }

    /// Present an operator-issued API key on the hint (0) or query (1)
    /// server. See [`WasmDpfClient::present_api_key`].
    #[wasm_bindgen(js_name = presentApiKey)]
    pub async fn present_api_key(&mut self, server_index: u8, key: String) -> Result<(), JsError> {
        if server_index >= 2 {
            return Err(JsError::new(&format!(
                "presentApiKey: serverIndex must be 0 or 1, got {}",
                server_index
            )));
        }
        self.inner
            .present_api_key(server_index, &key)
            .await
            .map_err(err_to_js)
    }

    /// Wrap both server connections (hint + query) with the encrypted
    /// channel transport. See [`WasmDpfClient::upgrade_to_secure_channel`]
    /// — same eph_seed caching + binding flow. Arguments are
    /// `(hint, query)`.
    #[wasm_bindgen(js_name = upgradeToSecureChannel)]
    pub async fn upgrade_to_secure_channel(
        &mut self,
        hint_server_static_pub: &[u8],
        query_server_static_pub: &[u8],
    ) -> Result<(), JsError> {
        let hint_pub: [u8; 32] = hint_server_static_pub
            .try_into()
            .map_err(|_| JsError::new("hintServerStaticPub must be exactly 32 bytes"))?;
        let query_pub: [u8; 32] = query_server_static_pub
            .try_into()
            .map_err(|_| JsError::new("queryServerStaticPub must be exactly 32 bytes"))?;
        let eph_seed_hint = take_attest_seed(&mut self.attest_eph_seeds, 0).ok_or_else(|| {
            JsError::new(
                "upgradeToSecureChannel: must call attest(0) on the hint server first \
                 (eph_seed binding required)",
            )
        })?;
        let eph_seed_query = take_attest_seed(&mut self.attest_eph_seeds, 1).ok_or_else(|| {
            JsError::new(
                "upgradeToSecureChannel: must call attest(1) on the query server first \
                 (eph_seed binding required)",
            )
        })?;
        let mut hs_nonce_hint = [0u8; 32];
        let mut hs_nonce_query = [0u8; 32];
        getrandom::getrandom(&mut hs_nonce_hint)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut hs_nonce_query)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        self.inner
            .upgrade_to_secure_channel_with_seeds(
                hint_pub,
                eph_seed_hint,
                hs_nonce_hint,
                query_pub,
                eph_seed_query,
                hs_nonce_query,
            )
            .await
            .map_err(err_to_js)?;
        Ok(())
    }

    /// Wrap both server connections (hint + query) with the hybrid X25519 +
    /// ML-KEM-768 encrypted channel. See
    /// [`WasmDpfClient::upgrade_to_secure_channel_v2`]; arguments are
    /// `(hint, query)`.
    #[wasm_bindgen(js_name = upgradeToSecureChannelV2)]
    pub async fn upgrade_to_secure_channel_v2(
        &mut self,
        hint_server_static_pub: &[u8],
        hint_server_static_kem_ek: &[u8],
        query_server_static_pub: &[u8],
        query_server_static_kem_ek: &[u8],
    ) -> Result<(), JsError> {
        let (hint_pub, hint_kem_ek) =
            hybrid_server_keys(hint_server_static_pub, hint_server_static_kem_ek)
                .map_err(|e| JsError::new(&format!("upgradeToSecureChannelV2: hint server {e}")))?;
        let (query_pub, query_kem_ek) =
            hybrid_server_keys(query_server_static_pub, query_server_static_kem_ek).map_err(
                |e| JsError::new(&format!("upgradeToSecureChannelV2: query server {e}")),
            )?;
        let hint_seeds = take_hybrid_attest_seeds(&mut self.attest_hybrid_seeds, 0);
        let query_seeds = take_hybrid_attest_seeds(&mut self.attest_hybrid_seeds, 1);
        let (Some(hint_seeds), Some(query_seeds)) = (hint_seeds, query_seeds) else {
            return Err(JsError::new(
                "upgradeToSecureChannelV2: attestV3(0) and attestV3(1) must both return a \
                 result first (ephemeral-key binding required)",
            ));
        };
        self.inner
            .upgrade_to_secure_channel_v2_with_seeds(
                hint_pub,
                &hint_kem_ek,
                *hint_seeds.x25519,
                *hint_seeds.kem,
                random_32()?,
                random_32()?,
                query_pub,
                &query_kem_ek,
                *query_seeds.x25519,
                *query_seeds.kem,
                random_32()?,
                random_32()?,
            )
            .await
            .map_err(err_to_js)
    }

    /// Query with inspector state. See
    /// [`WasmDpfClient::query_batch_verified`].
    ///
    /// 🔒 Padding invariants are preserved (K=75 INDEX / K_CHUNK=80
    /// CHUNK groups) — padding lives in the native `HarmonyClient` query
    /// path that this wrapper delegates to.
    #[wasm_bindgen(js_name = queryBatchVerified)]
    pub async fn query_batch_verified(
        &mut self,
        script_hashes: &Uint8Array,
        db_id: u8,
        schema_version: Option<u8>,
    ) -> Result<JsValue, JsError> {
        let packed = script_hashes.to_vec();
        let results = if let Some(version) = schema_version {
            let keys = unpack_script_keys(&packed, version).map_err(|e| JsError::new(&e))?;
            self.inner
                .query_keys_with_inspector(&keys, db_id)
                .await
                .map_err(err_to_js)?
        } else {
            let script_hashes = unpack_script_hashes(&packed).map_err(|e| JsError::new(&e))?;
            self.inner
                .query_batch_with_inspector(&script_hashes, db_id)
                .await
                .map_err(err_to_js)?
        };
        let arr = Array::new();
        for result in results {
            arr.push(&JsValue::from(WasmQueryResult::from_native(result)));
        }
        Ok(arr.into())
    }

    /// Get the currently-loaded `db_id`, or `null` if no hints are
    /// loaded. See [`HarmonyClient::db_id`] for semantics.
    #[wasm_bindgen(js_name = dbId)]
    pub fn db_id(&self) -> Option<u8> {
        self.inner.db_id()
    }

    /// Pin this client's hint state to `db_id`. If hints for a different
    /// db are currently loaded, invalidates them — the next
    /// `sync`/`queryBatch`/`queryBatchVerified` will re-fetch (or restore
    /// from the hint cache if configured).
    ///
    /// Idempotent when `db_id` already matches the loaded state.
    #[wasm_bindgen(js_name = setDbId)]
    pub fn set_db_id(&mut self, db_id: u8) {
        self.inner.set_db_id(db_id);
    }

    /// Minimum remaining per-group query budget across every loaded
    /// `HarmonyGroup`. Returns `null` when nothing is loaded — callers
    /// should treat that as "unknown, call `sync` or `queryBatch` first".
    ///
    /// UI surfaces use this to decide when to proactively refresh hints.
    #[wasm_bindgen(js_name = minQueriesRemaining)]
    pub fn min_queries_remaining(&self) -> Option<u32> {
        self.inner.min_queries_remaining()
    }

    /// Byte size the blob [`save_hints`](Self::save_hints) would produce
    /// right now. Returns `0` when no state is loaded or the client is
    /// in an inconsistent state (e.g. catalog missing).
    ///
    /// O(total hint bytes); fine for UI-polling cadence but not for
    /// the hot query path.
    #[wasm_bindgen(js_name = estimateHintSizeBytes)]
    pub fn estimate_hint_size_bytes(&self) -> u32 {
        // `usize` is 32-bit on wasm32; on native unit tests we truncate.
        // Hints are capped far below u32::MAX in practice so this is
        // always accurate in realistic deployments.
        self.inner.estimate_hint_size_bytes() as u32
    }

    /// 16-byte fingerprint of the cache key for the given catalog +
    /// `db_id`, under this client's current master key and PRP backend.
    /// Returns a fresh `Uint8Array` of length 16 on success.
    ///
    /// Rejects with `JsError` when the catalog doesn't carry `db_id`.
    /// The fingerprint matches the one embedded in the `saveHints` blob
    /// header and the on-disk cache filename stem, so the JS-side
    /// IndexedDB bridge can key cache entries on it directly.
    #[wasm_bindgen(js_name = fingerprint)]
    pub fn fingerprint(
        &self,
        catalog: &WasmDatabaseCatalog,
        db_id: u8,
    ) -> Result<Uint8Array, JsError> {
        let db_info = catalog
            .inner()
            .get(db_id)
            .ok_or_else(|| JsError::new(&format!("no database with db_id={}", db_id)))?;
        let fp = self.inner.cache_fingerprint(db_info);
        Ok(Uint8Array::from(&fp[..]))
    }

    /// Serialise the currently-loaded hint state to a self-describing
    /// binary blob. Returns a fresh `Uint8Array`, or `null` if no hints
    /// are loaded.
    ///
    /// The blob embeds a 16-byte fingerprint (see
    /// [`fingerprint`](Self::fingerprint)) so a later `loadHints` call
    /// against a mismatched database or master key fails cleanly
    /// instead of returning corrupted state. Safe to persist to
    /// IndexedDB as an opaque byte array.
    #[wasm_bindgen(js_name = saveHints)]
    pub fn save_hints(&self) -> Result<JsValue, JsError> {
        match self.inner.save_hints_bytes().map_err(err_to_js)? {
            Some(bytes) => Ok(Uint8Array::from(&bytes[..]).into()),
            None => Ok(JsValue::NULL),
        }
    }

    /// Restore hint state from a blob previously produced by
    /// [`saveHints`](Self::save_hints).
    ///
    /// The blob's embedded fingerprint is cross-checked against
    /// `(masterKey, prpBackend, catalog.get(db_id))`: a mismatch (wrong
    /// db shape, different master key, etc.) rejects with `JsError`
    /// rather than silently loading stale hints. Rejects with `JsError`
    /// when the catalog doesn't carry `db_id`.
    ///
    /// On success the client transitions into the same state it would
    /// be in after a fresh `sync` / `queryBatch` against `db_id` — i.e.
    /// `dbId() === db_id`, main `HarmonyGroup`s are populated, and the
    /// next query skips the hint-fetch network roundtrips.
    #[wasm_bindgen(js_name = loadHints)]
    pub fn load_hints(
        &mut self,
        bytes: &[u8],
        catalog: &WasmDatabaseCatalog,
        db_id: u8,
    ) -> Result<(), JsError> {
        let db_info = catalog
            .inner()
            .get(db_id)
            .ok_or_else(|| JsError::new(&format!("no database with db_id={}", db_id)))?;
        self.inner
            .load_hints_bytes(bytes, db_info)
            .map_err(err_to_js)
    }

    /// Same as `loadHints` (kept for existing callers).
    #[wasm_bindgen(js_name = loadCompleteHints)]
    pub fn load_complete_hints(
        &mut self,
        bytes: &[u8],
        catalog: &WasmDatabaseCatalog,
        db_id: u8,
    ) -> Result<(), JsError> {
        let db_info = catalog
            .inner()
            .get(db_id)
            .ok_or_else(|| JsError::new(&format!("no database with db_id={}", db_id)))?;
        self.inner
            .load_hints_bytes(bytes, db_info)
            .map_err(err_to_js)
    }

    /// Whether hints for `dbId` are loaded.
    #[wasm_bindgen(js_name = hasCompleteHints)]
    pub fn has_complete_hints(
        &self,
        catalog: &WasmDatabaseCatalog,
        db_id: u8,
    ) -> Result<bool, JsError> {
        let db_info = catalog
            .inner()
            .get(db_id)
            .ok_or_else(|| JsError::new(&format!("no database with db_id={}", db_id)))?;
        Ok(self.inner.has_hints_for(db_info))
    }

    /// Install a [`WasmAtomicMetrics`] recorder.
    ///
    /// See [`WasmDpfClient::set_metrics_recorder`] for the full
    /// install + aggregation contract — the Harmony implementation
    /// propagates the handle to both transports (hint + query) with
    /// the `"harmony"` backend label, so a single
    /// [`WasmAtomicMetrics`] installed on a DPF and a Harmony client
    /// simultaneously can aggregate counters across both backends.
    ///
    /// 🔒 Padding invariants unaffected.
    #[wasm_bindgen(js_name = setMetricsRecorder)]
    pub fn set_metrics_recorder(&mut self, metrics: &WasmAtomicMetrics) {
        self.inner
            .set_metrics_recorder(Some(metrics.recorder_handle()));
    }

    /// Uninstall the currently-registered metrics recorder. See
    /// [`WasmDpfClient::clear_metrics_recorder`].
    #[wasm_bindgen(js_name = clearMetricsRecorder)]
    pub fn clear_metrics_recorder(&mut self) {
        self.inner.set_metrics_recorder(None);
    }
}

/// wasm32-only: progress-aware sync and state-change observer for
/// HarmonyPIR. Mirrors [`WasmDpfClient`]'s wasm32 extension block —
/// same [`JsSyncProgress`] / [`JsStateListener`] bridges, same callback
/// contract. See the DPF version for the full event shape reference.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl WasmHarmonyClient {
    /// Run an end-to-end sync, firing progress events to the given JS
    /// callback for every step transition. See
    /// [`WasmDpfClient::sync_with_progress`] for the full argument +
    /// event-shape contract.
    #[wasm_bindgen(js_name = syncWithProgress)]
    pub async fn sync_with_progress(
        &mut self,
        script_hashes: &Uint8Array,
        last_height: Option<u32>,
        progress: js_sys::Function,
        schema_version: Option<u8>,
    ) -> Result<WasmSyncResult, JsError> {
        let packed = script_hashes.to_vec();
        let prog = JsSyncProgress {
            cb: SendWrapper::new(progress),
        };
        let result = if let Some(version) = schema_version {
            let keys = unpack_script_keys(&packed, version).map_err(|e| JsError::new(&e))?;
            self.inner
                .sync_keys_with_progress(&keys, last_height, &prog)
                .await
                .map_err(err_to_js)?
        } else {
            let script_hashes = unpack_script_hashes(&packed).map_err(|e| JsError::new(&e))?;
            self.inner
                .sync_with_progress(&script_hashes, last_height, &prog)
                .await
                .map_err(err_to_js)?
        };
        Ok(WasmSyncResult { inner: result })
    }

    /// Register a JS callback to be invoked on every
    /// [`ConnectionState`](pir_sdk::ConnectionState) transition. See
    /// [`WasmDpfClient::on_state_change`].
    #[wasm_bindgen(js_name = onStateChange)]
    pub fn on_state_change(&mut self, cb: js_sys::Function) {
        let listener = Arc::new(JsStateListener {
            cb: SendWrapper::new(cb),
        });
        self.inner.set_state_listener(Some(listener));
    }

    /// Pre-fetch the main hint state for `dbId`, firing `progress` after
    /// each per-group response is loaded. Replaces the legacy "issue a
    /// dummy query to warm hints" pattern with a dedicated entry point
    /// that surfaces per-group progress directly.
    ///
    /// `progress` is invoked with one argument:
    /// `{ done, total, phase }` (see `JsHintProgress` for the contract).
    /// `total` equals `index_k + chunk_k` for the active database
    /// (typically 75 + 80 = 155). On a cache hit / already-loaded
    /// state, `progress` fires once with `done === total`.
    ///
    /// Rejects with `JsError` if the catalog doesn't carry `dbId` or
    /// the client isn't connected.
    ///
    /// 🔒 Padding invariants are unaffected — wire shape matches the
    /// no-progress hint-fetch path.
    #[wasm_bindgen(js_name = fetchHintsWithProgress)]
    pub async fn fetch_hints_with_progress(
        &mut self,
        catalog: &WasmDatabaseCatalog,
        db_id: u8,
        progress: js_sys::Function,
    ) -> Result<(), JsError> {
        let db_info = catalog
            .inner()
            .get(db_id)
            .ok_or_else(|| JsError::new(&format!("no database with db_id={}", db_id)))?
            .clone();
        let prog = JsHintProgress {
            cb: SendWrapper::new(progress),
        };
        self.inner
            .fetch_hints_with_progress(&db_info, &prog)
            .await
            .map_err(err_to_js)
    }

    /// Pre-fetch every main and Merkle-sibling hint group, so the set can be
    /// cached and no later query downloads hints.
    #[wasm_bindgen(js_name = fetchCompleteHintsWithProgress)]
    pub async fn fetch_complete_hints_with_progress(
        &mut self,
        catalog: &WasmDatabaseCatalog,
        db_id: u8,
        progress: js_sys::Function,
    ) -> Result<(), JsError> {
        let db_info = catalog
            .inner()
            .get(db_id)
            .ok_or_else(|| JsError::new(&format!("no database with db_id={}", db_id)))?
            .clone();
        let prog = JsHintProgress {
            cb: SendWrapper::new(progress),
        };
        self.inner
            .fetch_complete_hints_with_progress(&db_info, &prog)
            .await
            .map_err(err_to_js)
    }
}

#[cfg(test)]
impl WasmHarmonyClient {
    /// Drive the wrapped client over injected transports (hint, query).
    pub(super) fn connect_with_transport(
        &mut self,
        hint: Box<dyn pir_sdk_client::PirTransport>,
        query: Box<dyn pir_sdk_client::PirTransport>,
    ) {
        self.inner.connect_with_transport(hint, query);
    }

    /// The hybrid binding cached for `server_index` (0 = hint, 1 = query).
    pub(super) fn hybrid_binding(&self, server_index: usize) -> Option<&HybridAttestSeeds> {
        self.attest_hybrid_seeds[server_index].as_ref()
    }
}
