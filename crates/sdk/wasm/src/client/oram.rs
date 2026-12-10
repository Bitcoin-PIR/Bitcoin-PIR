use super::*;

// ─── WasmOramClient ─────────────────────────────────────────────────────────

/// Single-server ORAM client exposed to JavaScript.
///
/// This is the TEE backend path: JavaScript authenticates one attested server,
/// upgrades that WebSocket to the encrypted channel, then sends plaintext
/// script hashes inside the channel. Server-side ORAM hides the INDEX and
/// CHUNK address trace. Unlike DPF/Harmony, this path does not use the PBC
/// cuckoo-bucket layout on the client boundary; `queryBatch` returns decoded
/// direct-entry CHUNK results.
#[wasm_bindgen]
pub struct WasmOramClient {
    inner: OramClient,
    attest_eph_seed: Option<[u8; 32]>,
    /// Ephemeral secrets of the last `attestV3()`, for the hybrid upgrade.
    attest_hybrid_seeds: Option<HybridAttestSeeds>,
}

#[wasm_bindgen]
impl WasmOramClient {
    /// Create a new ORAM client. No network I/O happens until `connect`.
    #[wasm_bindgen(constructor)]
    pub fn new(server_url: &str) -> Self {
        Self {
            inner: OramClient::new(server_url),
            attest_eph_seed: None,
            attest_hybrid_seeds: None,
        }
    }

    /// Open the WebSocket connection.
    #[wasm_bindgen(js_name = connect)]
    pub async fn connect(&mut self) -> Result<(), JsError> {
        self.inner.connect().await.map_err(err_to_js)
    }

    /// Close the WebSocket connection and clear cached catalog state.
    #[wasm_bindgen(js_name = disconnect)]
    pub async fn disconnect(&mut self) -> Result<(), JsError> {
        self.inner.disconnect().await.map_err(err_to_js)
    }

    /// True while the single ORAM server connection is live.
    #[wasm_bindgen(getter, js_name = isConnected)]
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    /// Fetch the database catalog from the ORAM server.
    #[wasm_bindgen(js_name = fetchCatalog)]
    pub async fn fetch_catalog(&mut self) -> Result<WasmDatabaseCatalog, JsError> {
        let catalog = self.inner.fetch_catalog().await.map_err(err_to_js)?;
        Ok(WasmDatabaseCatalog::from_native(catalog))
    }

    /// Fetch and verify the attested-builder proof bundle for `dbId`.
    ///
    /// Uses the same production policy pins and catalog cross-check as
    /// `WasmDpfClient.verifyDatabaseProof` and
    /// `WasmHarmonyClient.verifyDatabaseProof`.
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

    /// Install a proof only after JavaScript has checked production pins.
    #[wasm_bindgen(js_name = installVerifiedDatabaseProof)]
    pub fn install_verified_database_proof(
        &mut self,
        proof: WasmDatabaseProof,
    ) -> Result<(), JsError> {
        self.inner
            .install_verified_database_roots(proof.inner)
            .map_err(err_to_js)
    }

    /// Low-level ORAM batch query against one database.
    ///
    /// Returns a JSON array of length `N`, each element either `null`
    /// (not found) or the same `QueryResult` JSON object returned by the
    /// DPF/Harmony wrappers.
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
            self.inner
                .query_keys(&keys, db_id)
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

    /// Low-level ORAM batch query padded to `paddedSlots`.
    ///
    /// The JS input contains only real script hashes. The native ORAM client
    /// appends explicit empty slots before sending `REQ_ORAM_LOOKUP`, so the
    /// TEE spends the same INDEX schedule without treating padding as keys.
    /// The returned JSON array contains only the real input results.
    #[wasm_bindgen(js_name = queryBatchPadded)]
    pub async fn query_batch_padded(
        &mut self,
        script_hashes: &Uint8Array,
        db_id: u8,
        padded_slots: usize,
        schema_version: Option<u8>,
    ) -> Result<JsValue, JsError> {
        let packed = script_hashes.to_vec();
        let results = if let Some(version) = schema_version {
            let keys = unpack_script_keys(&packed, version).map_err(|e| JsError::new(&e))?;
            self.inner
                .query_keys_padded(&keys, padded_slots, db_id)
                .await
                .map_err(err_to_js)?
        } else {
            let script_hashes = unpack_script_hashes(&packed).map_err(|e| JsError::new(&e))?;
            self.inner
                .query_batch_padded(&script_hashes, padded_slots, db_id)
                .await
                .map_err(err_to_js)?
        };
        Ok(to_js_object(&query_results_to_json(&results)))
    }

    /// Send REQ_ATTEST and return the parsed verification result.
    ///
    /// The nonce is bound to the X25519 ephemeral public key that
    /// `upgradeToSecureChannel` will use next, matching the DPF/Harmony
    /// bound-attestation flow.
    #[wasm_bindgen(js_name = attest)]
    pub async fn attest(&mut self) -> Result<WasmAttestVerification, JsError> {
        // The last attestation alone decides which upgrade can run.
        self.attest_hybrid_seeds = None;
        let mut eph_seed = [0u8; 32];
        let mut random_32 = [0u8; 32];
        getrandom::getrandom(&mut eph_seed)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut random_32)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        let client_eph_pub = pir_channel::eph_pub_from_seed(eph_seed);
        let nonce = pir_core::attest::derive_attest_nonce(client_eph_pub, random_32);
        let v = self.inner.attest(nonce).await.map_err(err_to_js)?;
        self.attest_eph_seed = Some(eph_seed);
        Ok(WasmAttestVerification::from_inner(v))
    }

    /// Hybrid counterpart of [`Self::attest`] (`REQ_ATTEST_V3`); `undefined`
    /// when the server has no hybrid channel. See
    /// [`WasmDpfClient::attest_v3`].
    #[wasm_bindgen(js_name = attestV3)]
    pub async fn attest_v3(&mut self) -> Result<Option<WasmAttestVerification>, JsError> {
        self.attest_eph_seed = None;
        self.attest_hybrid_seeds = None;
        let seeds = HybridAttestSeeds::generate()?;
        let nonce = seeds.attest_nonce();
        let result = self.inner.attest_v3(nonce).await;
        let Some(verified) = hybrid_attest_outcome(result).map_err(err_to_js)? else {
            return Ok(None);
        };
        self.attest_hybrid_seeds = Some(seeds);
        Ok(Some(WasmAttestVerification::from_v3(verified)))
    }

    /// Send REQ_ANNOUNCE and return the parsed operator-signed identity
    /// bundle.
    #[wasm_bindgen(js_name = announce)]
    pub async fn announce(&mut self) -> Result<WasmAnnounceVerification, JsError> {
        let v = self.inner.announce().await.map_err(err_to_js)?;
        Ok(WasmAnnounceVerification { inner: v })
    }

    /// Pay the server's metered frames from `provider` when it requires
    /// credits; see [`WasmDpfClient::enable_credits`].
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_name = enableCredits)]
    pub async fn enable_credits(&mut self, provider: js_sys::Function) -> Result<String, JsError> {
        let provider = Arc::new(crate::credit::JsCreditProvider::new(provider));
        let status = self
            .inner
            .enable_credits(provider)
            .await
            .map_err(err_to_js)?;
        Ok(crate::credit::credit_status_str(status).to_owned())
    }

    /// Present credits (docs/CREDITS.md) on the connection; resolves to
    /// `{ gasAdded, gasBalance }`. See [`WasmDpfClient::present_credits`].
    #[wasm_bindgen(js_name = presentCredits)]
    pub async fn present_credits(&mut self, kind: u8, payload: &[u8]) -> Result<JsValue, JsError> {
        let receipt = self
            .inner
            .present_credits(kind, payload)
            .await
            .map_err(err_to_js)?;
        Ok(crate::credit::credit_receipt_to_js(receipt))
    }

    /// Present an operator-issued API key on the connection. See
    /// [`WasmDpfClient::present_api_key`].
    #[wasm_bindgen(js_name = presentApiKey)]
    pub async fn present_api_key(&mut self, key: String) -> Result<(), JsError> {
        self.inner.present_api_key(&key).await.map_err(err_to_js)
    }

    /// Wrap the single server connection with the encrypted-channel transport.
    ///
    /// `serverStaticPub` must be the 32-byte key from a verified attestation
    /// or announcement. `attest()` must be called first so the channel
    /// ephemeral key is bound into the SEV-SNP report nonce.
    #[wasm_bindgen(js_name = upgradeToSecureChannel)]
    pub async fn upgrade_to_secure_channel(
        &mut self,
        server_static_pub: &[u8],
    ) -> Result<(), JsError> {
        let server_pub: [u8; 32] = server_static_pub
            .try_into()
            .map_err(|_| JsError::new("serverStaticPub must be exactly 32 bytes"))?;
        let eph_seed = self.attest_eph_seed.ok_or_else(|| {
            JsError::new(
                "upgradeToSecureChannel: must call attest() first (eph_seed binding required)",
            )
        })?;
        let mut hs_nonce = [0u8; 32];
        getrandom::getrandom(&mut hs_nonce)
            .map_err(|e| JsError::new(&format!("getrandom: {}", e)))?;
        self.inner
            .upgrade_to_secure_channel_with_seeds(server_pub, eph_seed, hs_nonce)
            .await
            .map_err(err_to_js)?;
        self.attest_eph_seed = None;
        Ok(())
    }

    /// Wrap the connection with the hybrid X25519 + ML-KEM-768 encrypted
    /// channel. `attestV3()` must have returned a result first; pass its
    /// `serverStaticPub` and `serverStaticKemEk`. See
    /// [`WasmDpfClient::upgrade_to_secure_channel_v2`].
    #[wasm_bindgen(js_name = upgradeToSecureChannelV2)]
    pub async fn upgrade_to_secure_channel_v2(
        &mut self,
        server_static_pub: &[u8],
        server_static_kem_ek: &[u8],
    ) -> Result<(), JsError> {
        let (server_pub, kem_ek) = hybrid_server_keys(server_static_pub, server_static_kem_ek)
            .map_err(|e| JsError::new(&format!("upgradeToSecureChannelV2: server {e}")))?;
        let seeds = self.attest_hybrid_seeds.take().ok_or_else(|| {
            JsError::new(
                "upgradeToSecureChannelV2: attestV3() must return a result first \
                 (ephemeral-key binding required)",
            )
        })?;
        self.inner
            .upgrade_to_secure_channel_v2_with_seeds(
                server_pub,
                &kem_ek,
                *seeds.x25519,
                *seeds.kem,
                random_32()?,
                random_32()?,
            )
            .await
            .map_err(err_to_js)
    }

    /// Install a [`WasmAtomicMetrics`] recorder.
    #[wasm_bindgen(js_name = setMetricsRecorder)]
    pub fn set_metrics_recorder(&mut self, metrics: &WasmAtomicMetrics) {
        self.inner
            .set_metrics_recorder(Some(metrics.recorder_handle()));
    }

    /// Uninstall the currently-registered metrics recorder.
    #[wasm_bindgen(js_name = clearMetricsRecorder)]
    pub fn clear_metrics_recorder(&mut self) {
        self.inner.set_metrics_recorder(None);
    }
}

// ─── PRP backend constants (re-exported as JS number constants) ─────────────

/// PRP backend constant for the reference `HMR12` implementation.
/// Always available.
#[wasm_bindgen(js_name = PRP_HMR12)]
pub fn prp_hmr12() -> u8 {
    PRP_HMR12
}

/// PRP backend constant for `FastPRP`. Requires the `fastprp` cargo
/// feature on the enclosing build.
#[wasm_bindgen(js_name = PRP_FASTPRP)]
pub fn prp_fastprp() -> u8 {
    PRP_FASTPRP
}

/// Post-quantum AES-256 PRP backend constant for `HMR12`.
#[wasm_bindgen(js_name = PRP_HMR12_256)]
pub fn prp_hmr12_256() -> u8 {
    PRP_HMR12_256
}

/// Post-quantum AES-256 PRP backend constant for `FastPRP`.
#[wasm_bindgen(js_name = PRP_FASTPRP_256)]
pub fn prp_fastprp_256() -> u8 {
    PRP_FASTPRP_256
}

// PRP_ALF (= 2) was removed 2026-05-12 — see crates/sdk/client/src/harmony/mod.rs.
// The JS-side `PRP_ALF` accessor is intentionally removed. JS callers that
// pass `2` will hit `validate_prp_backend` and get a clean error.

#[cfg(test)]
impl WasmOramClient {
    /// Drive the wrapped client over an injected transport.
    pub(super) fn connect_with_transport(&mut self, conn: Box<dyn pir_sdk_client::PirTransport>) {
        self.inner.connect_with_transport(conn);
    }

    /// The hybrid binding cached by the last `attestV3`.
    pub(super) fn hybrid_binding(&self) -> Option<&HybridAttestSeeds> {
        self.attest_hybrid_seeds.as_ref()
    }
}
