use super::helpers::*;
use super::*;

impl DpfClient {
    /// The two server URLs this client was configured with, in
    /// `(server0, server1)` order. Useful for display-only surfaces that
    /// want to show "connected to …" without reconstructing the URLs
    /// from caller state.
    pub fn server_urls(&self) -> (&str, &str) {
        (&self.server0_url, &self.server1_url)
    }

    /// Send REQ_ATTEST to one of the connected servers (`server_index ∈
    /// {0, 1}`) and return the verification result. The caller picks
    /// the nonce — typically 32 bytes from a CSPRNG.
    ///
    /// Use this before [`Self::upgrade_to_secure_channel`] to recover
    /// the server's `server_static_pub` and verify the V2 REPORT_DATA
    /// binding. (Slice D will add an out-of-band AMD VCEK chain check
    /// for the SEV-SNP report itself; until then the binding proves
    /// internal consistency only.)
    pub async fn attest(
        &mut self,
        server_index: u8,
        nonce: [u8; 32],
    ) -> PirResult<crate::attest::AttestVerification> {
        let conn = match server_index {
            0 => self
                .conn0
                .as_mut()
                .ok_or_else(|| PirError::Protocol("attest: server0 not connected".into()))?,
            1 => self
                .conn1
                .as_mut()
                .ok_or_else(|| PirError::Protocol("attest: server1 not connected".into()))?,
            _ => {
                return Err(PirError::Protocol(format!(
                    "attest: server_index must be 0 or 1, got {}",
                    server_index
                )))
            }
        };
        crate::attest::attest(conn.as_mut(), nonce).await
    }

    /// Hybrid counterpart of [`Self::attest`]: sends `REQ_ATTEST_V3`, whose
    /// REPORT_DATA also binds the server's ML-KEM-768 encapsulation key. The
    /// response carries the two keys [`Self::upgrade_to_secure_channel_v2`]
    /// takes.
    ///
    /// A server without a hybrid channel answers with an error frame, which
    /// comes back as [`PirError::ServerError`]; the connection stays usable
    /// for [`Self::attest`].
    pub async fn attest_v3(
        &mut self,
        server_index: u8,
        nonce: [u8; 32],
    ) -> PirResult<crate::attest::AttestV3Verification> {
        let conn = match server_index {
            0 => self
                .conn0
                .as_mut()
                .ok_or_else(|| PirError::Protocol("attest_v3: server0 not connected".into()))?,
            1 => self
                .conn1
                .as_mut()
                .ok_or_else(|| PirError::Protocol("attest_v3: server1 not connected".into()))?,
            _ => {
                return Err(PirError::Protocol(format!(
                    "attest_v3: server_index must be 0 or 1, got {}",
                    server_index
                )))
            }
        };
        crate::attest::attest_v3(conn.as_mut(), nonce).await
    }

    /// Send REQ_ANNOUNCE to the chosen server and parse the
    /// operator-signed identity bundle. See
    /// [`crate::announce::announce`] for the verification semantics.
    /// The returned [`AnnounceVerification`](crate::announce::AnnounceVerification)
    /// carries the parsed bundle plus the in-bundle chain check
    /// result; operator-pubkey pinning is a caller-driven step on top.
    pub async fn announce(
        &mut self,
        server_index: u8,
    ) -> PirResult<crate::announce::AnnounceVerification> {
        let conn = match server_index {
            0 => self
                .conn0
                .as_mut()
                .ok_or_else(|| PirError::Protocol("announce: server0 not connected".into()))?,
            1 => self
                .conn1
                .as_mut()
                .ok_or_else(|| PirError::Protocol("announce: server1 not connected".into()))?,
            _ => {
                return Err(PirError::Protocol(format!(
                    "announce: server_index must be 0 or 1, got {}",
                    server_index
                )))
            }
        };
        crate::announce::announce(conn.as_mut()).await
    }

    /// Present credits (`kind` and `payload` per [`crate::credits`]) on one
    /// server (`server_index` ∈ {0, 1}) and return its receipt. Bearer
    /// material: call this after [`Self::upgrade_to_secure_channel`].
    pub async fn present_credits(
        &mut self,
        server_index: u8,
        kind: u8,
        payload: &[u8],
    ) -> PirResult<crate::credits::CreditReceipt> {
        let conn = match server_index {
            0 => self.conn0.as_mut().ok_or_else(|| {
                PirError::Protocol("present_credits: server0 not connected".into())
            })?,
            1 => self.conn1.as_mut().ok_or_else(|| {
                PirError::Protocol("present_credits: server1 not connected".into())
            })?,
            _ => {
                return Err(PirError::Protocol(format!(
                    "present_credits: server_index must be 0 or 1, got {}",
                    server_index
                )))
            }
        };
        crate::credits::present_credits(conn.as_mut(), kind, payload).await
    }

    /// Present an operator-issued API key on one server (`server_index` ∈
    /// {0, 1}); that connection is then served unmetered (docs/CREDITS.md
    /// "API keys"), so skip [`Self::enable_credits`] for it. Bearer
    /// material: call this after [`Self::upgrade_to_secure_channel`].
    pub async fn present_api_key(&mut self, server_index: u8, key: &str) -> PirResult<()> {
        let conn = match server_index {
            0 => self.conn0.as_mut(),
            1 => self.conn1.as_mut(),
            _ => {
                return Err(PirError::Protocol(format!(
                    "present_api_key: server_index must be 0 or 1, got {server_index}"
                )))
            }
        }
        .ok_or_else(|| {
            PirError::Protocol(format!(
                "present_api_key: server{server_index} not connected"
            ))
        })?;
        crate::credits::present_api_key(conn.as_mut(), key).await
    }

    /// Pay one server's metered frames from `provider` when that server
    /// requires credits (docs/CREDITS.md): reads its info JSON over the
    /// connection and, if credits are required there, wraps the connection
    /// so every metered frame is funded before it goes out. Call after
    /// [`Self::upgrade_to_secure_channel`]; servers that do not require
    /// credits are left as they are.
    pub async fn enable_credits(
        &mut self,
        server_index: u8,
        provider: std::sync::Arc<dyn crate::credit_transport::CreditProvider>,
    ) -> PirResult<crate::credit_transport::CreditStatus> {
        let slot = match server_index {
            0 => &mut self.conn0,
            1 => &mut self.conn1,
            _ => {
                return Err(PirError::Protocol(format!(
                    "enable_credits: server_index must be 0 or 1, got {}",
                    server_index
                )))
            }
        };
        let conn = slot.take().ok_or_else(|| {
            PirError::Protocol(format!(
                "enable_credits: server{server_index} not connected"
            ))
        })?;
        let (conn, status) =
            crate::credit_transport::enable_credits(conn, provider, pir_credit::Backend::Dpf).await;
        *slot = Some(conn);
        status
    }

    /// Replace both server connections with secure-channel-wrapped
    /// versions. Sends REQ_HANDSHAKE on each, derives the per-session
    /// AEAD key, and stores `SecureChannelTransport` wrappers in place
    /// of the raw transports. After this returns, every subsequent
    /// PIR request goes through `pir_channel`'s ChaCha20-Poly1305
    /// frame wrapping — cloudflared (or any other transport-layer
    /// intermediary) sees only ciphertext.
    ///
    /// Caller is responsible for verifying `server_static_pub_0` /
    /// `server_static_pub_1` came from a trustworthy source (the
    /// recommended path: call [`Self::attest`] first, verify the
    /// SEV-SNP REPORT_DATA binding, optionally cross-check the AMD
    /// VCEK chain, then pass the pubkeys here).
    ///
    /// Errors if either connection is unestablished or if either
    /// handshake fails. On error the connections are restored to their
    /// pre-call state (cleartext) so the caller can retry.
    ///
    /// **Note:** this overload mints fresh ephemeral seeds internally, so
    /// the handshake's `client_eph_pub` is *unbound* from any prior
    /// REQ_ATTEST. For the binding flow (attest nonce committed to the
    /// same eph_pub used in the handshake), call
    /// [`Self::upgrade_to_secure_channel_with_seeds`] instead, threading
    /// the same `eph_seed` you passed to
    /// [`crate::attest::attest_with_eph_binding`].
    pub async fn upgrade_to_secure_channel(
        &mut self,
        server_static_pub_0: [u8; 32],
        server_static_pub_1: [u8; 32],
    ) -> PirResult<()> {
        // Mint fresh ephemeral seed + nonce per server.
        let mut eph0 = [0u8; 32];
        let mut nonce0 = [0u8; 32];
        let mut eph1 = [0u8; 32];
        let mut nonce1 = [0u8; 32];
        getrandom::getrandom(&mut eph0)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut nonce0)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut eph1)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut nonce1)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;

        self.upgrade_to_secure_channel_with_seeds(
            server_static_pub_0,
            eph0,
            nonce0,
            server_static_pub_1,
            eph1,
            nonce1,
        )
        .await
    }

    /// Same as [`Self::upgrade_to_secure_channel`] but lets the caller
    /// supply the handshake ephemeral seeds + HKDF nonces. **Production
    /// callers SHOULD use this overload** and pass the same `eph_seed`
    /// they fed to [`crate::attest::attest_with_eph_binding`] for the
    /// matching server — otherwise the attestation does not bind to the
    /// handshake (a stale captured report could be replayed against a
    /// fresh handshake undetected).
    ///
    /// `hs_nonce_0` / `hs_nonce_1` are HKDF salts for session-key
    /// derivation (not the attest nonce). They MUST be CSPRNG-fresh per
    /// call.
    pub async fn upgrade_to_secure_channel_with_seeds(
        &mut self,
        server_static_pub_0: [u8; 32],
        eph_seed_0: [u8; 32],
        hs_nonce_0: [u8; 32],
        server_static_pub_1: [u8; 32],
        eph_seed_1: [u8; 32],
        hs_nonce_1: [u8; 32],
    ) -> PirResult<()> {
        // Take out both transports up front. If either is missing we
        // re-store what we took before bailing.
        let raw0 = self
            .conn0
            .take()
            .ok_or_else(|| PirError::Protocol("upgrade: server0 not connected".into()))?;
        let raw1 = match self.conn1.take() {
            Some(c) => c,
            None => {
                self.conn0 = Some(raw0);
                return Err(PirError::Protocol("upgrade: server1 not connected".into()));
            }
        };

        // Run the two handshakes. If either fails, leave both connections
        // in self.conn0/conn1 as None — the caller knows from the error
        // that the connection state is now invalid (and should reconnect
        // before retrying).
        let wrapped0 =
            crate::channel::establish(raw0, server_static_pub_0, eph_seed_0, hs_nonce_0).await?;
        let wrapped1 =
            crate::channel::establish(raw1, server_static_pub_1, eph_seed_1, hs_nonce_1).await?;

        self.conn0 = Some(Box::new(wrapped0));
        self.conn1 = Some(Box::new(wrapped1));
        Ok(())
    }

    /// Upgrade both server connections using the 1-RTT hybrid X25519 +
    /// ML-KEM-768 channel handshake (`REQ_HANDSHAKE_V2`), minting fresh OS
    /// randomness internally.
    pub async fn upgrade_to_secure_channel_v2(
        &mut self,
        server_static_pub_0: [u8; 32],
        server_static_kem_ek_0: &[u8; crate::channel::MLKEM768_EK_LEN],
        server_static_pub_1: [u8; 32],
        server_static_kem_ek_1: &[u8; crate::channel::MLKEM768_EK_LEN],
    ) -> PirResult<()> {
        let mut x25519_0 = [0u8; 32];
        let mut kem_0 = [0u8; crate::channel::MLKEM768_SEED_LEN];
        let mut encap_0 = [0u8; crate::channel::MLKEM768_ENCAP_RAND_LEN];
        let mut nonce_0 = [0u8; 32];
        let mut x25519_1 = [0u8; 32];
        let mut kem_1 = [0u8; crate::channel::MLKEM768_SEED_LEN];
        let mut encap_1 = [0u8; crate::channel::MLKEM768_ENCAP_RAND_LEN];
        let mut nonce_1 = [0u8; 32];
        for buf in [
            &mut x25519_0[..],
            &mut kem_0[..],
            &mut encap_0[..],
            &mut nonce_0[..],
            &mut x25519_1[..],
            &mut kem_1[..],
            &mut encap_1[..],
            &mut nonce_1[..],
        ] {
            getrandom::getrandom(buf)
                .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        }
        self.upgrade_to_secure_channel_v2_with_seeds(
            server_static_pub_0,
            server_static_kem_ek_0,
            x25519_0,
            kem_0,
            encap_0,
            nonce_0,
            server_static_pub_1,
            server_static_kem_ek_1,
            x25519_1,
            kem_1,
            encap_1,
            nonce_1,
        )
        .await
    }

    /// Binding-friendly hybrid upgrade using caller-supplied ephemeral seeds
    /// so `REQ_ATTEST_V3` can commit to `(x25519_eph, kem_eph_ek)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upgrade_to_secure_channel_v2_with_seeds(
        &mut self,
        server_static_pub_0: [u8; 32],
        server_static_kem_ek_0: &[u8; crate::channel::MLKEM768_EK_LEN],
        x25519_seed_0: [u8; 32],
        kem_seed_0: [u8; crate::channel::MLKEM768_SEED_LEN],
        static_encap_rand_0: [u8; crate::channel::MLKEM768_ENCAP_RAND_LEN],
        hs_nonce_0: [u8; 32],
        server_static_pub_1: [u8; 32],
        server_static_kem_ek_1: &[u8; crate::channel::MLKEM768_EK_LEN],
        x25519_seed_1: [u8; 32],
        kem_seed_1: [u8; crate::channel::MLKEM768_SEED_LEN],
        static_encap_rand_1: [u8; crate::channel::MLKEM768_ENCAP_RAND_LEN],
        hs_nonce_1: [u8; 32],
    ) -> PirResult<()> {
        let raw0 = self
            .conn0
            .take()
            .ok_or_else(|| PirError::Protocol("upgrade: server0 not connected".into()))?;
        let raw1 = match self.conn1.take() {
            Some(c) => c,
            None => {
                self.conn0 = Some(raw0);
                return Err(PirError::Protocol("upgrade: server1 not connected".into()));
            }
        };

        let wrapped0 = crate::channel::establish_v2(
            raw0,
            server_static_pub_0,
            server_static_kem_ek_0,
            x25519_seed_0,
            kem_seed_0,
            static_encap_rand_0,
            hs_nonce_0,
        )
        .await?;
        let wrapped1 = crate::channel::establish_v2(
            raw1,
            server_static_pub_1,
            server_static_kem_ek_1,
            x25519_seed_1,
            kem_seed_1,
            static_encap_rand_1,
            hs_nonce_1,
        )
        .await?;

        self.conn0 = Some(Box::new(wrapped0));
        self.conn1 = Some(Box::new(wrapped1));
        Ok(())
    }

    /// Like [`PirClient::query_batch`], but every slot is `Some` and carries
    /// the bins the query probed (`index_bins`, `chunk_bins`,
    /// `matched_index_idx`) for an inspector. A not-found query is an empty
    /// result holding its two INDEX bins; its `merkle_verified` is the
    /// absence proof's verdict.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(backend = "dpf", db_id, num_queries = script_hashes.len())
    )]
    pub async fn query_batch_with_inspector(
        &mut self,
        script_hashes: &[ScriptHash],
        db_id: u8,
    ) -> PirResult<Vec<QueryResult>> {
        self.query_keys_with_inspector(&v2_script_keys(script_hashes), db_id)
            .await
    }

    pub async fn query_keys_with_inspector(
        &mut self,
        script_hashes: &[ScriptKey],
        db_id: u8,
    ) -> PirResult<Vec<QueryResult>> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        let db_info = self
            .catalog
            .as_ref()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?
            .get(db_id)
            .ok_or(PirError::DatabaseNotFound(db_id))?
            .clone();
        self.preflight_bucket_tree_tops(&db_info).await?;

        let step = SyncStep::from_db_info(&db_info);
        let (results, traces) = self
            .execute_step_traced_keys(script_hashes, &step, &db_info)
            .await?;
        Ok(results
            .into_iter()
            .zip(traces)
            .map(|(result, trace)| {
                // A `None` slot is a not-found whose proof passed (a failed
                // proof is already `Some(merkle_failed())`).
                let mut result = result.unwrap_or_else(|| QueryResult {
                    merkle_verified: db_info.has_bucket_merkle,
                    ..QueryResult::empty()
                });
                result.index_bins = trace
                    .index_bins
                    .iter()
                    .map(index_trace_to_bucket_ref)
                    .collect();
                result.chunk_bins = trace
                    .chunk_bins
                    .iter()
                    .map(chunk_trace_to_bucket_ref)
                    .collect();
                result.matched_index_idx = trace.matched_index_idx;
                result
            })
            .collect())
    }

    /// Like [`PirClient::sync`], but drives a [`SyncProgress`] observer
    /// through every step of the computed [`SyncPlan`]. Intended for UI
    /// surfaces (terminal spinner, JS `onProgress` callback) that want
    /// granular feedback on multi-step sync chains.
    ///
    /// Progress events fire in this order:
    /// 1. Per step, `on_step_start(step_index, total_steps, description)`
    ///    where `description` is the [`SyncStep::name`]
    ///    (e.g. `"full @940611"` or `"delta 940611→944000"`).
    /// 2. Per step, `on_step_progress(step_index, 1.0)` once the step's
    ///    PIR + Merkle work returns (step granularity — sub-step progress
    ///    isn't wired through the current `execute_step` because the
    ///    inner loop is bounded by `script_hashes.len()` × K and driven
    ///    synchronously).
    /// 3. Per step, `on_step_complete(step_index)`.
    /// 4. Once all steps succeed, `on_complete(synced_height)`.
    /// 5. On any error, `on_error(&e)` before the error is propagated.
    ///
    /// Padding invariants are preserved — progress is purely
    /// observational and doesn't change what's sent on the wire.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(backend = "dpf", num_queries = script_hashes.len(), last_height = ?last_height)
    )]
    pub async fn sync_with_progress(
        &mut self,
        script_hashes: &[ScriptHash],
        last_height: Option<u32>,
        progress: &dyn SyncProgress,
    ) -> PirResult<SyncResult> {
        let run = async {
            require_fresh_sync(last_height)?;
            if !self.is_connected() {
                self.connect().await?;
            }

            let catalog = match &self.catalog {
                Some(c) => c.clone(),
                None => self.fetch_catalog().await?,
            };

            let plan = self.compute_sync_plan(&catalog, last_height)?;
            self.run_sync_plan(script_hashes, &plan, None, progress)
                .await
        }
        .await;

        if let Err(e) = &run {
            progress.on_error(e);
        }
        run
    }

    /// Dual-schema progress-aware sync, preserving the V2 observer contract.
    pub async fn sync_keys_with_progress(
        &mut self,
        script_keys: &[ScriptKey],
        last_height: Option<u32>,
        progress: &dyn SyncProgress,
    ) -> PirResult<SyncResult> {
        let run = async {
            require_fresh_sync(last_height)?;
            if !self.is_connected() {
                self.connect().await?;
            }
            let catalog = match &self.catalog {
                Some(catalog) => catalog.clone(),
                None => self.fetch_catalog().await?,
            };
            let plan =
                compute_sync_plan_for_schema(&catalog, batch_schema(script_keys)?, last_height)?;
            self.run_sync_plan_keys(script_keys, &plan, None, progress)
                .await
        }
        .await;
        if let Err(error) = &run {
            progress.on_error(error);
        }
        run
    }

    /// Run `plan` on top of `cached_results` (see [`require_sync_base`]),
    /// firing `progress` per step. Shared by `sync`, `sync_with_plan` and
    /// [`sync_with_progress`](Self::sync_with_progress).
    pub(super) async fn run_sync_plan(
        &mut self,
        script_hashes: &[ScriptHash],
        plan: &SyncPlan,
        cached_results: Option<&[Option<QueryResult>]>,
        progress: &dyn SyncProgress,
    ) -> PirResult<SyncResult> {
        self.run_sync_plan_keys(
            &v2_script_keys(script_hashes),
            plan,
            cached_results,
            progress,
        )
        .await
    }

    pub(super) async fn run_sync_plan_keys(
        &mut self,
        script_hashes: &[ScriptKey],
        plan: &SyncPlan,
        cached_results: Option<&[Option<QueryResult>]>,
        progress: &dyn SyncProgress,
    ) -> PirResult<SyncResult> {
        require_sync_base(plan, script_hashes.len(), cached_results)?;
        if plan.is_empty() {
            progress.on_complete(plan.target_height);
            return Ok(SyncResult {
                results: cached_results
                    .map(|r| r.to_vec())
                    .unwrap_or_else(|| vec![None; script_hashes.len()]),
                synced_height: plan.target_height,
                was_fresh_sync: false,
            });
        }

        let catalog = self
            .catalog
            .clone()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?;

        let mut merged: Vec<Option<QueryResult>> = cached_results
            .map(|r| r.to_vec())
            .unwrap_or_else(|| vec![None; script_hashes.len()]);

        validate_sync_plan(&catalog, plan, script_hashes)?;
        for step in &plan.steps {
            let db = catalog
                .get(step.db_id)
                .ok_or(PirError::DatabaseNotFound(step.db_id))?
                .clone();
            self.preflight_bucket_tree_tops(&db).await?;
        }

        let total = plan.steps.len();
        for (step_idx, step) in plan.steps.iter().enumerate() {
            progress.on_step_start(step_idx, total, &step.name);
            log::info!(
                "[{}/{}] Querying {} (db_id={}, height={})",
                step_idx + 1,
                total,
                step.name,
                step.db_id,
                step.tip_height
            );

            let db_info = catalog
                .get(step.db_id)
                .ok_or(PirError::DatabaseNotFound(step.db_id))?
                .clone();

            let step_results = self
                .execute_step_keys(script_hashes, step, &db_info)
                .await?;
            // Single coarse tick per step: `execute_step` reports no finer progress.
            progress.on_step_progress(step_idx, 1.0);

            if step.is_full() {
                merged = step_results;
            } else {
                merged = merge_delta_batch(&merged, &step_results)?;
            }
            progress.on_step_complete(step_idx);
        }

        progress.on_complete(plan.target_height);
        Ok(SyncResult {
            results: merged,
            synced_height: plan.target_height,
            was_fresh_sync: plan.is_fresh_sync,
        })
    }
}

#[async_trait]
impl PirClient for DpfClient {
    fn backend_type(&self) -> PirBackendType {
        PirBackendType::Dpf
    }

    #[tracing::instrument(level = "info", skip_all, fields(backend = "dpf", server0 = %self.server0_url, server1 = %self.server1_url))]
    async fn connect(&mut self) -> PirResult<()> {
        // A second connect on an already complete session is an idempotent
        // no-op.  If only part of a previous dial remains, however, this is a
        // real session replacement and all transport-bound trust must go.
        if self.is_connected() {
            return Ok(());
        }
        self.close_transport_slots().await;
        self.invalidate_session_bindings();

        log::info!(
            "Connecting to servers: {}, {}",
            self.server0_url,
            self.server1_url
        );
        self.notify_state(ConnectionState::Connecting);

        // Dial both servers in parallel. On native we use `tokio::try_join!`
        // (runs on the tokio reactor); on wasm32 we use
        // `futures::future::try_join` (runs on the browser's single-threaded
        // event loop via `wasm-bindgen-futures`). Both complete when the
        // second handshake finishes, short-circuiting on the first error.
        #[cfg(not(target_arch = "wasm32"))]
        let dial_result: PirResult<(Box<dyn PirTransport>, Box<dyn PirTransport>)> = async {
            let (c0, c1) = tokio::try_join!(
                WsConnection::connect(&self.server0_url),
                WsConnection::connect(&self.server1_url),
            )?;
            Ok((
                Box::new(c0) as Box<dyn PirTransport>,
                Box::new(c1) as Box<dyn PirTransport>,
            ))
        }
        .await;
        #[cfg(target_arch = "wasm32")]
        let dial_result: PirResult<(Box<dyn PirTransport>, Box<dyn PirTransport>)> = async {
            use crate::wasm_transport::WasmWebSocketTransport;
            let (c0, c1) = futures::future::try_join(
                WasmWebSocketTransport::connect(&self.server0_url),
                WasmWebSocketTransport::connect(&self.server1_url),
            )
            .await?;
            Ok((
                Box::new(c0) as Box<dyn PirTransport>,
                Box::new(c1) as Box<dyn PirTransport>,
            ))
        }
        .await;

        let (conn0, conn1) = match dial_result {
            Ok(v) => v,
            Err(e) => {
                // Handshake failed — fall back to `Disconnected`, not
                // `Connecting`, so observers don't get stuck on an
                // intermediate state if they didn't install a catch-all.
                self.notify_state(ConnectionState::Disconnected);
                return Err(e);
            }
        };

        self.conn0 = Some(conn0);
        self.conn1 = Some(conn1);

        // Propagate any installed recorder to the fresh transports so
        // per-frame byte counts start flowing immediately. Done *after*
        // both `conn0`/`conn1` slots are populated so a mid-connect
        // observer can't see half-installed state.
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(ref mut c) = self.conn0 {
                c.set_metrics_recorder(Some(rec.clone()), "dpf");
            }
            if let Some(ref mut c) = self.conn1 {
                c.set_metrics_recorder(Some(rec), "dpf");
            }
        }

        log::info!("Connected to both servers");
        self.fire_connect(&self.server0_url);
        self.fire_connect(&self.server1_url);
        self.notify_state(ConnectionState::Connected);
        Ok(())
    }

    #[tracing::instrument(level = "info", skip_all, fields(backend = "dpf"))]
    async fn disconnect(&mut self) -> PirResult<()> {
        self.close_transport_slots().await;
        self.invalidate_session_bindings();
        self.fire_disconnect();
        self.notify_state(ConnectionState::Disconnected);
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.conn0.is_some() && self.conn1.is_some()
    }

    #[tracing::instrument(level = "debug", skip_all, fields(backend = "dpf"))]
    async fn fetch_catalog(&mut self) -> PirResult<DatabaseCatalog> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }

        // Each server answers for its own catalog, and a query needs the
        // database on both: the client's catalog is what the two share.
        let conn0 = self.conn0.as_mut().ok_or(PirError::NotConnected)?;
        let catalog0 = request_catalog(conn0.as_mut(), &mut Vec::new()).await?;
        let conn1 = self.conn1.as_mut().ok_or(PirError::NotConnected)?;
        let catalog1 = request_catalog(conn1.as_mut(), &mut Vec::new()).await?;
        let catalog = catalog0.shared_with(&catalog1);
        self.verified_roots.reconcile_catalog(&catalog);
        self.verified_tree_tops
            .retain(|db_id, _| self.verified_roots.get(*db_id).is_some());
        self.catalog = Some(catalog.clone());
        Ok(catalog)
    }

    fn cached_catalog(&self) -> Option<&DatabaseCatalog> {
        self.catalog.as_ref()
    }

    fn compute_sync_plan(
        &self,
        catalog: &DatabaseCatalog,
        last_height: Option<u32>,
    ) -> PirResult<SyncPlan> {
        compute_sync_plan(catalog, last_height)
    }

    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(backend = "dpf", num_queries = script_hashes.len(), last_height = ?last_height)
    )]
    async fn sync(
        &mut self,
        script_hashes: &[ScriptHash],
        last_height: Option<u32>,
    ) -> PirResult<SyncResult> {
        self.sync_with_progress(script_hashes, last_height, &NoProgress)
            .await
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            backend = "dpf",
            num_queries = script_hashes.len(),
            num_steps = plan.steps.len(),
            target_height = plan.target_height,
            is_fresh_sync = plan.is_fresh_sync,
        )
    )]
    async fn sync_with_plan(
        &mut self,
        script_hashes: &[ScriptHash],
        plan: &SyncPlan,
        cached_results: Option<&[Option<QueryResult>]>,
    ) -> PirResult<SyncResult> {
        self.run_sync_plan(script_hashes, plan, cached_results, &NoProgress)
            .await
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(backend = "dpf", db_id, num_queries = script_hashes.len())
    )]
    async fn query_batch(
        &mut self,
        script_hashes: &[ScriptHash],
        db_id: u8,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }

        let catalog = self
            .catalog
            .clone()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?;

        let db_info = catalog
            .get(db_id)
            .ok_or(PirError::DatabaseNotFound(db_id))?
            .clone();

        self.preflight_bucket_tree_tops(&db_info).await?;

        // Fire `on_query_start` before the step kicks off and
        // `on_query_end` after it resolves either way. The
        // `Option<Instant>` returned by `fire_query_start` carries the
        // start moment when a recorder is installed (and is `None`
        // when no recorder is installed, leaving the timing path at
        // zero overhead). `fire_query_end` computes the wall-clock
        // duration from it and forwards to `PirMetrics::on_query_end`.
        let num_queries = script_hashes.len();
        let started_at = self.fire_query_start(db_id, num_queries);
        let step = SyncStep::from_db_info(&db_info);
        let result = self.execute_step(script_hashes, &step, &db_info).await;
        self.fire_query_end(db_id, num_queries, result.is_ok(), started_at);
        result
    }
}
