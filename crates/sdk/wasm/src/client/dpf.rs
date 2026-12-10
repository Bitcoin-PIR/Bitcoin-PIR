use super::*;

// ─── WasmDpfClient ──────────────────────────────────────────────────────────

/// Two-server DPF-PIR client exposed to JavaScript.
///
/// On the browser this is the recommended backend: stateless per query,
/// no FHE keys to register, and the fastest query round-trip of the
/// three backends. Construct with two `ws://` / `wss://` URLs, `connect`,
/// then call `sync` / `queryBatch`.
///
/// ```javascript
/// import init, { WasmDpfClient } from 'pir-sdk-wasm';
/// await init();
/// const client = new WasmDpfClient('wss://pir1...', 'wss://pir2...');
/// await client.connect();
/// const res = await client.sync(scriptHashesU8, null);
/// ```
#[wasm_bindgen]
pub struct WasmDpfClient {
    inner: DpfClient,
    /// Per-server cache of the handshake-eph seed committed-to in the
    /// most recent `attest()` call's REPORT_DATA. Threaded into
    /// `upgradeToSecureChannel` so the chip-signed report binds the
    /// exact eph_pub used in the handshake. Cleared after a successful
    /// upgrade. JS callers never see these bytes.
    attest_eph_seeds: [Option<[u8; 32]>; 2],
    /// The same cache for the hybrid channel: the ephemeral secrets of the
    /// most recent `attestV3()` call, consumed by `upgradeToSecureChannelV2`.
    attest_hybrid_seeds: HybridAttestSeedSlots,
}

#[wasm_bindgen]
impl WasmDpfClient {
    /// Create a new DPF client. No network I/O happens until `connect` is
    /// called.
    #[wasm_bindgen(constructor)]
    pub fn new(server0_url: &str, server1_url: &str) -> Self {
        Self {
            inner: DpfClient::new(server0_url, server1_url),
            attest_eph_seeds: [None, None],
            attest_hybrid_seeds: [None, None],
        }
    }

    /// Open WebSocket connections to both servers and run the PIR
    /// handshake. Idempotent — calling twice is safe (the second call
    /// returns early via `PirClient::is_connected`).
    ///
    /// Rejects on malformed URL, CORS violation, or server refusal.
    #[wasm_bindgen(js_name = connect)]
    pub async fn connect(&mut self) -> Result<(), JsError> {
        self.inner.connect().await.map_err(err_to_js)
    }

    /// Connect both DPF legs through Iroh's public relay preset. Tickets are
    /// used only for this session and are not retained by the transport.
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = connectIroh)]
    pub async fn connect_iroh(&mut self, ticket0: String, ticket1: String) -> Result<(), JsError> {
        self.inner.disconnect().await.map_err(err_to_js)?;
        self.attest_eph_seeds = [None, None];
        self.attest_hybrid_seeds = [None, None];
        let (conn0, conn1) = WasmIrohTransport::connect_pair(&ticket0, &ticket1)
            .await
            .map_err(err_to_js)?;
        self.inner
            .connect_with_transport(Box::new(conn0), Box::new(conn1));
        Ok(())
    }

    /// Close both WebSocket connections. After this the client returns
    /// `isConnected === false` and `connect` must be called before the
    /// next query.
    #[wasm_bindgen(js_name = disconnect)]
    pub async fn disconnect(&mut self) -> Result<(), JsError> {
        self.attest_eph_seeds = [None, None];
        self.attest_hybrid_seeds = [None, None];
        self.inner.disconnect().await.map_err(err_to_js)
    }

    /// True while both `conn0` and `conn1` are live.
    #[wasm_bindgen(getter, js_name = isConnected)]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Fetch the database catalog from the server.
    ///
    /// Returns a [`WasmDatabaseCatalog`] wrapping the native catalog.
    #[wasm_bindgen(js_name = fetchCatalog)]
    pub async fn fetch_catalog(&mut self) -> Result<WasmDatabaseCatalog, JsError> {
        let catalog = self.inner.fetch_catalog().await.map_err(err_to_js)?;
        Ok(WasmDatabaseCatalog::from_native(catalog))
    }

    /// Fetch and verify the attested-builder proof bundle for `dbId`.
    ///
    /// The proof is checked against the database catalog plus the supplied
    /// production policy pins. `expectedParamsHashHex`,
    /// `allowedBuilderBinarySha256Hex`, and `allowedBuilderGitCommit` may be
    /// `undefined` / empty to skip that particular policy check. Mainnet
    /// network magic is always enforced.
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

    /// End-to-end sync: fetch catalog, plan, execute all steps, merge
    /// deltas. Returns a [`WasmSyncResult`] whose `results[i]`
    /// corresponds to the i-th script hash in the packed input.
    ///
    /// # Arguments
    /// * `script_hashes` — packed `Uint8Array` of length `20 * N`
    /// * `last_height` — must be `null`/`undefined`: the client keeps no
    ///   previous results, so it always syncs from the best full snapshot.
    ///   A height is rejected before anything is sent (a delta chain only
    ///   carries changes and needs the previous results to apply them to)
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

    /// Low-level: query a single database by `db_id` without the
    /// catalog/plan orchestration. Matches
    /// `PirClient::query_batch`.
    ///
    /// Returns a JSON array of length `N`, each element either `null`
    /// (not found) or a `QueryResult` JSON object (see
    /// `WasmQueryResult.toJson()` for the shape).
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

    /// Send REQ_ATTEST to one of the connected servers and return a
    /// [`WasmAttestVerification`] handle covering the response.
    ///
    /// `serverIndex` selects 0 (first URL) or 1 (second URL). Internally
    /// the 32-byte nonce is *bound* to the X25519 handshake ephemeral
    /// the client will use in the subsequent `upgradeToSecureChannel`:
    ///
    /// ```text
    /// eph_seed       = OsRng()                                  (cached per-server)
    /// client_eph_pub = X25519(eph_seed)
    /// random_32      = OsRng()
    /// nonce          = sha256("BPIR-ATTEST-NONCE-V1" || client_eph_pub || random_32)
    /// ```
    ///
    /// Caching the `eph_seed` here lets `upgradeToSecureChannel` reuse
    /// the same pubkey the report committed to, so the chip-signed
    /// REPORT_DATA covers *this* handshake — not a stale or replayed
    /// one. The `eph_seed` is never exposed to JS.
    ///
    /// Calling `attest(serverIndex)` twice for the same server rotates
    /// the cached seed (the prior eph is dropped). Callers should call
    /// `attest` for *both* servers before `upgradeToSecureChannel`.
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
        // Only cache on a successful attest call so a network failure
        // doesn't leave a stale seed behind that a subsequent upgrade
        // would silently use.
        self.attest_eph_seeds[server_index as usize] = Some(eph_seed);
        Ok(WasmAttestVerification::from_inner(v))
    }

    /// Hybrid counterpart of [`Self::attest`]: sends `REQ_ATTEST_V3`, whose
    /// REPORT_DATA also binds the server's ML-KEM-768 key. The nonce commits
    /// to both ephemeral keys (X25519 and ML-KEM-768) of the coming
    /// `upgradeToSecureChannelV2`; their secrets stay in WASM.
    ///
    /// The result is the handle `attest` returns, with `serverStaticKemEk`
    /// set, so the same report checks apply.
    ///
    /// Resolves to `undefined` when the server answers with an error frame:
    /// it has no hybrid channel. `attest` and `upgradeToSecureChannel` still
    /// work on the same connection. An attestation of either kind replaces
    /// the previous one for that server.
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

    /// Send REQ_ANNOUNCE to one of the connected servers and return a
    /// [`WasmAnnounceVerification`] with the parsed operator-signed
    /// identity bundle.
    ///
    /// Errors with the server's RESP_ERROR text ("announce not
    /// configured") if the server doesn't have an identity key + cert
    /// installed. That's a soft state — attest / handshake / queries
    /// still work as normal.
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

    /// Pay one server's metered frames from `provider` when that server
    /// requires credits (docs/CREDITS.md). `provider(credits)` returns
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

    /// Present credits (docs/CREDITS.md) on one server (`serverIndex` ∈
    /// {0, 1}): `kind` 1 is a Cashu token (`cashuB…` as UTF-8). Resolves to
    /// `{ gasAdded, gasBalance }`. Bearer material: call after
    /// [`Self::upgrade_to_secure_channel`].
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

    /// Present an operator-issued API key on one server (`serverIndex` ∈
    /// {0, 1}; docs/CREDITS.md "API keys"). Once accepted, that connection
    /// is served unmetered, so skip `enableCredits` for it. Bearer
    /// material: call after [`Self::upgrade_to_secure_channel`].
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

    /// Wrap both server connections with the encrypted-channel
    /// transport.
    ///
    /// `serverStaticPub0` and `serverStaticPub1` are the X25519 pubkeys
    /// the caller obtained (and verified) via [`Self::attest`]. Each
    /// must be exactly 32 bytes; shorter or longer rejects with a
    /// JsError. After this returns, every subsequent query through
    /// this client is AEAD-sealed via `pir_channel`'s ChaCha20-Poly1305
    /// frame format — cloudflared (or any other transport-layer
    /// intermediary) sees only ciphertext.
    ///
    /// Uses the eph_seeds cached by [`Self::attest`] so the handshake's
    /// `client_eph_pub` matches the one the SEV-SNP REPORT_DATA
    /// committed to. **You MUST call `attest(0)` and `attest(1)` before
    /// this method**, otherwise it rejects with a JsError. On success
    /// the cached seeds are cleared (one-shot per attest call).
    ///
    /// Errors if either connection isn't established, either cached
    /// eph_seed is missing, or either handshake fails. On error, the
    /// connections are dropped — call [`Self::connect`] to re-establish.
    #[wasm_bindgen(js_name = upgradeToSecureChannel)]
    pub async fn upgrade_to_secure_channel(
        &mut self,
        server_static_pub_0: &[u8],
        server_static_pub_1: &[u8],
    ) -> Result<(), JsError> {
        let pub0: [u8; 32] = server_static_pub_0
            .try_into()
            .map_err(|_| JsError::new("serverStaticPub0 must be exactly 32 bytes"))?;
        let pub1: [u8; 32] = server_static_pub_1
            .try_into()
            .map_err(|_| JsError::new("serverStaticPub1 must be exactly 32 bytes"))?;
        let eph_seed_0 = take_attest_seed(&mut self.attest_eph_seeds, 0).ok_or_else(|| {
            JsError::new(
                "upgradeToSecureChannel: must call attest(0) first (eph_seed binding required)",
            )
        })?;
        let eph_seed_1 = take_attest_seed(&mut self.attest_eph_seeds, 1).ok_or_else(|| {
            JsError::new(
                "upgradeToSecureChannel: must call attest(1) first (eph_seed binding required)",
            )
        })?;
        let mut hs_nonce_0 = [0u8; 32];
        let mut hs_nonce_1 = [0u8; 32];
        getrandom::getrandom(&mut hs_nonce_0)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut hs_nonce_1)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        self.inner
            .upgrade_to_secure_channel_with_seeds(
                pub0, eph_seed_0, hs_nonce_0, pub1, eph_seed_1, hs_nonce_1,
            )
            .await
            .map_err(err_to_js)?;
        // One-shot: consume the cached seeds so a follow-up reconnect
        // is forced to re-attest before another upgrade.
        Ok(())
    }

    /// Wrap both server connections with the hybrid X25519 + ML-KEM-768
    /// encrypted channel (`REQ_HANDSHAKE_V2`): traffic recorded today stays
    /// sealed against an attacker who later breaks X25519.
    ///
    /// Each server's two keys are the `serverStaticPub` (32 bytes) and
    /// `serverStaticKemEk` (1184 bytes) of its verified `attestV3` result.
    /// **`attestV3(0)` and `attestV3(1)` must both have returned a result
    /// first**: the handshake uses the ephemeral keys their nonces committed
    /// to, once.
    ///
    /// On error the connections are dropped; call [`Self::connect`] again.
    #[wasm_bindgen(js_name = upgradeToSecureChannelV2)]
    pub async fn upgrade_to_secure_channel_v2(
        &mut self,
        server_static_pub_0: &[u8],
        server_static_kem_ek_0: &[u8],
        server_static_pub_1: &[u8],
        server_static_kem_ek_1: &[u8],
    ) -> Result<(), JsError> {
        let (pub0, kem_ek_0) = hybrid_server_keys(server_static_pub_0, server_static_kem_ek_0)
            .map_err(|e| JsError::new(&format!("upgradeToSecureChannelV2: server 0 {e}")))?;
        let (pub1, kem_ek_1) = hybrid_server_keys(server_static_pub_1, server_static_kem_ek_1)
            .map_err(|e| JsError::new(&format!("upgradeToSecureChannelV2: server 1 {e}")))?;
        let seeds0 = take_hybrid_attest_seeds(&mut self.attest_hybrid_seeds, 0);
        let seeds1 = take_hybrid_attest_seeds(&mut self.attest_hybrid_seeds, 1);
        let (Some(seeds0), Some(seeds1)) = (seeds0, seeds1) else {
            return Err(JsError::new(
                "upgradeToSecureChannelV2: attestV3(0) and attestV3(1) must both return a \
                 result first (ephemeral-key binding required)",
            ));
        };
        self.inner
            .upgrade_to_secure_channel_v2_with_seeds(
                pub0,
                &kem_ek_0,
                *seeds0.x25519,
                *seeds0.kem,
                random_32()?,
                random_32()?,
                pub1,
                &kem_ek_1,
                *seeds1.x25519,
                *seeds1.kem,
                random_32()?,
                random_32()?,
            )
            .await
            .map_err(err_to_js)
    }

    /// Query with inspector state: like `queryBatch`, verified the same way,
    /// but every slot is a non-null [`WasmQueryResult`] carrying the bins
    /// the query probed (`indexBins`, `chunkBins`, `matchedIndexIdx`). A
    /// not-found query is an empty result holding its two INDEX bins. Each
    /// result's `merkleVerified` is its own verdict.
    ///
    /// 🔒 Padding invariants are preserved (K=75 INDEX / K_CHUNK=80
    /// CHUNK groups), including when most queries are not-found — the
    /// wire-level batch is unchanged.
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

    /// Install a [`WasmAtomicMetrics`] recorder. All subsequent
    /// connect / disconnect / byte / query-lifecycle events are
    /// recorded on the shared atomic counters.
    ///
    /// Pre- and post-connect installs both work: if the client is
    /// already connected, the recorder is pushed to both transports
    /// immediately so it starts seeing byte traffic on the very next
    /// frame; otherwise the handle is held until `connect` wires up
    /// the fresh transports.
    ///
    /// The recorder is held behind an `Arc`, so installing the same
    /// [`WasmAtomicMetrics`] on multiple clients aggregates counters
    /// across all of them. Call [`clearMetricsRecorder`](Self::clear_metrics_recorder)
    /// to uninstall.
    ///
    /// 🔒 Padding invariants unaffected — the metrics surface is
    /// observational only and cannot influence the number or content
    /// of padding queries sent.
    #[wasm_bindgen(js_name = setMetricsRecorder)]
    pub fn set_metrics_recorder(&mut self, metrics: &WasmAtomicMetrics) {
        self.inner
            .set_metrics_recorder(Some(metrics.recorder_handle()));
    }

    /// Uninstall the currently-registered metrics recorder. Subsequent
    /// events are silenced on this client — any previously-shared
    /// [`WasmAtomicMetrics`] handle held by JS continues to reflect
    /// the last observed state and can still be installed on other
    /// clients.
    #[wasm_bindgen(js_name = clearMetricsRecorder)]
    pub fn clear_metrics_recorder(&mut self) {
        self.inner.set_metrics_recorder(None);
    }
}

/// wasm32-only: progress-aware sync and state-change observer.
///
/// These take `js_sys::Function` arguments and install wasm32-only
/// bridges ([`JsSyncProgress`] / [`JsStateListener`]) into the native
/// client. Both bridges rely on `send_wrapper::SendWrapper`, which is
/// sound only on single-threaded wasm32; that's why the whole block is
/// cfg-gated. Native callers use `DpfClient::set_state_listener` /
/// `DpfClient::sync_with_progress` directly.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl WasmDpfClient {
    /// Run an end-to-end sync, firing progress events to the given JS
    /// callback for every step transition.
    ///
    /// The callback receives a single argument — a plain JS object —
    /// whose `type` discriminates: `"step_start"`, `"step_progress"`,
    /// `"step_complete"`, `"complete"`, or `"error"`. See
    /// [`JsSyncProgress`] for the exact field set per event type.
    ///
    /// Argument semantics match [`sync`](Self::sync) otherwise.
    /// Callback exceptions are swallowed — a broken progress sink must
    /// not take the sync down.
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
    /// [`ConnectionState`](pir_sdk::ConnectionState) transition.
    ///
    /// The callback receives a single `string` argument: one of
    /// `"connecting"`, `"connected"`, `"disconnected"` (see
    /// [`ConnectionState::as_str`](pir_sdk::ConnectionState::as_str)).
    /// Replaces any previously registered callback — only one listener
    /// per client. Pass-through behaviour matches the underlying
    /// [`DpfClient::set_state_listener`].
    ///
    /// Callback exceptions are swallowed.
    #[wasm_bindgen(js_name = onStateChange)]
    pub fn on_state_change(&mut self, cb: js_sys::Function) {
        let listener = Arc::new(JsStateListener {
            cb: SendWrapper::new(cb),
        });
        self.inner.set_state_listener(Some(listener));
    }
}

#[cfg(test)]
impl WasmDpfClient {
    /// Drive the wrapped client over injected transports.
    pub(super) fn connect_with_transport(
        &mut self,
        conn0: Box<dyn pir_sdk_client::PirTransport>,
        conn1: Box<dyn pir_sdk_client::PirTransport>,
    ) {
        self.inner.connect_with_transport(conn0, conn1);
    }

    /// The hybrid binding cached for `server_index`.
    pub(super) fn hybrid_binding(&self, server_index: usize) -> Option<&HybridAttestSeeds> {
        self.attest_hybrid_seeds[server_index].as_ref()
    }
}
