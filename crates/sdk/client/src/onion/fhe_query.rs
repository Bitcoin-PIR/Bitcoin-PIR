#[allow(unused_imports)]
use super::helpers::*;
use super::*;

impl OnionClient {
    // ─── FHE helpers (onion feature only) ───────────────────────────────────

    #[cfg(feature = "onion")]
    pub(super) fn ensure_fhe_initialised(&mut self) -> PirResult<()> {
        if self.fhe.is_some() {
            return Ok(());
        }
        // Pick an arbitrary DB for key generation — keys are independent of
        // num_entries, so we just need something to instantiate the client.
        let any_db_id = *self
            .onion_params
            .keys()
            .next()
            .ok_or_else(|| PirError::InvalidState("no OnionPIR databases known".into()))?;
        let num_entries = self.num_entries_for_level(any_db_id, /* chunk */ false);

        // Override client_id with a cryptographic-quality random u64 — the
        // C++ default uses rand() which is non-crypto and can collide.
        let client_id: u64 = rand::random();

        // Allocate a temporary `Client` just for keygen + secret-key export,
        // then drop it. Per-level clients are created lazily from the exported
        // secret key as queries come in.
        // OnionPIRv2 port (commit 1, 2026-05-14):
        //   * renamed `new_from_secret_key` → `from_secret_key`
        //   * return type changed from `Self` to `Option<Self>` (size/format check).
        // `.expect()` is fine here because we just generated the secret key via
        // `Client::new(...).export_secret_key()` on the line below — it cannot
        // be malformed.
        let keygen = onionpir::Client::from_secret_key(
            num_entries as u64,
            client_id,
            &onionpir::Client::new(num_entries as u64).export_secret_key(),
        )
        .expect("freshly-exported secret key must round-trip");
        // The above pattern (new + export + new_from_sk) is what the reference
        // onionpir_client does to decouple key ownership from num_entries.
        // We create one keygen client with our client_id bound to the newly
        // generated secret key, then pull keys + sk out of it.
        // OnionPIRv2 port: renamed `generate_galois_keys` → `galois_keys`,
        // `generate_gsw_keys` → `gsw_key` (singular).
        let galois_keys = keygen.galois_keys();
        let gsw_keys = keygen.gsw_key();
        let secret_key = keygen.export_secret_key();

        self.fhe = Some(FheState {
            client_id,
            secret_key,
            galois_keys,
            gsw_keys,
            level_clients: HashMap::new(),
            registered: HashSet::new(),
        });
        log::info!(
            "[PIR-AUDIT] OnionPIR generated FHE keys (client_id=0x{:016x})",
            client_id
        );
        Ok(())
    }

    /// Register keys for a given database if we haven't already on this
    /// connection.
    #[cfg(feature = "onion")]
    pub(super) async fn ensure_keys_registered(&mut self, db_info: &DatabaseInfo) -> PirResult<()> {
        let already = self
            .fhe
            .as_ref()
            .map(|f| f.registered.contains(&db_info.db_id))
            .unwrap_or(false);
        if already {
            return Ok(());
        }
        self.register_keys(db_info.db_id).await
    }

    #[cfg(feature = "onion")]
    pub(super) async fn register_keys(&mut self, db_id: u8) -> PirResult<()> {
        let (galois_keys, gsw_keys) = {
            let fhe = self
                .fhe
                .as_ref()
                .ok_or_else(|| PirError::InvalidState("FHE not initialised".into()))?;
            (fhe.galois_keys.clone(), fhe.gsw_keys.clone())
        };

        let payload = encode_register_keys(&galois_keys, &gsw_keys, db_id);
        let request_bytes = payload.len() as u64;
        let conn = self.conn.as_mut().ok_or(PirError::NotConnected)?;
        let response = conn.roundtrip(&payload).await?;
        self.record_round(RoundProfile {
            kind: RoundKind::OnionKeyRegister,
            server_id: 0,
            db_id: Some(db_id),
            request_bytes,
            response_bytes: (response.len() as u64).saturating_add(4),
            items: Vec::new(),
        });

        decode_register_keys_ack(&response)?;

        self.fhe
            .as_mut()
            .expect("fhe present")
            .registered
            .insert(db_id);
        log::info!("[PIR-AUDIT] OnionPIR registered keys for db_id={}", db_id);
        Ok(())
    }

    /// Number of packed entries in a DB at a particular level (false=index, true=chunk).
    #[cfg(feature = "onion")]
    pub(super) fn num_entries_for_level(&self, db_id: u8, chunk: bool) -> usize {
        let db = self.catalog.as_ref().and_then(|c| c.get(db_id));
        match db {
            Some(d) if chunk => d.chunk_bins as usize,
            Some(d) => d.index_bins as usize,
            None => 1,
        }
    }

    /// Send one OnionPIR batch and parse its response. An all-empty batch is
    /// the server's key-eviction signal: register the keys again and retry
    /// the same batch once. A second all-empty batch is a
    /// [`PirError::SessionEvicted`] (usually FHE parameter drift or an
    /// overloaded server), distinct from a generic server error so a caller
    /// can reconnect on this cause specifically.
    ///
    /// This is the single chokepoint for INDEX and CHUNK. The Merkle path
    /// independently fails verification on an empty ciphertext result.
    #[cfg(feature = "onion")]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn onionpir_batch_rpc(
        &mut self,
        msg: &[u8],
        expected_variant: u8,
        expected_round_id: u16,
        db_id: u8,
        variant_name: &'static str,
        round_kind: RoundKind,
        items_per_group: &[u32],
    ) -> PirResult<Vec<Vec<u8>>> {
        let batch = self
            .onionpir_batch_rpc_once(
                msg,
                expected_variant,
                expected_round_id,
                variant_name,
                round_kind,
                items_per_group,
                db_id,
            )
            .await?;
        if !batch_looks_evicted(&batch) {
            return Ok(batch);
        }
        log::warn!(
            "[PIR-AUDIT] OnionPIR: all-empty {} for db_id={} — assuming the \
             server evicted our keys. Re-registering and retrying once.",
            variant_name,
            db_id,
        );
        self.register_keys(db_id).await?;
        let batch = self
            .onionpir_batch_rpc_once(
                msg,
                expected_variant,
                expected_round_id,
                variant_name,
                round_kind,
                items_per_group,
                db_id,
            )
            .await?;
        if batch_looks_evicted(&batch) {
            return Err(PirError::SessionEvicted(format!(
                "OnionPIR {} returned all-empty batch for db_id={} \
                 even after re-registering keys — the server may be \
                 overloaded, or FHE parameters may have drifted",
                variant_name, db_id,
            )));
        }
        Ok(batch)
    }

    /// One-shot sender for `onionpir_batch_rpc`: single roundtrip, no retry.
    /// Emits exactly one `RoundProfile` for the one actual roundtrip.
    #[cfg(feature = "onion")]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn onionpir_batch_rpc_once(
        &mut self,
        msg: &[u8],
        expected_variant: u8,
        expected_round_id: u16,
        variant_name: &'static str,
        round_kind: RoundKind,
        items_per_group: &[u32],
        db_id: u8,
    ) -> PirResult<Vec<Vec<u8>>> {
        let expected_results = items_per_group.iter().try_fold(0usize, |total, count| {
            total.checked_add(*count as usize).ok_or_else(|| {
                PirError::Protocol(format!("{variant_name}: expected result count overflow"))
            })
        })?;
        let request_bytes = msg.len() as u64;
        let conn = self.conn.as_mut().ok_or(PirError::NotConnected)?;
        let response = conn.roundtrip(msg).await?;
        self.record_round(RoundProfile {
            kind: round_kind,
            server_id: 0,
            db_id: Some(db_id),
            request_bytes,
            response_bytes: (response.len() as u64).saturating_add(4),
            items: items_per_group.to_vec(),
        });
        decode_onionpir_batch_response(
            &response,
            expected_variant,
            expected_round_id,
            expected_results,
            variant_name,
        )
    }

    /// Get or create a per-level `onionpir::Client` for (db_id, level).
    #[cfg(feature = "onion")]
    pub(super) fn get_level_client(
        &mut self,
        db_id: u8,
        chunk: bool,
    ) -> PirResult<&mut onionpir::Client> {
        let key = (db_id, if chunk { 1u8 } else { 0u8 });
        let num_entries = self.num_entries_for_level(db_id, chunk) as u64;
        let fhe = self
            .fhe
            .as_mut()
            .ok_or_else(|| PirError::InvalidState("FHE not initialised".into()))?;

        if !fhe.level_clients.contains_key(&key) {
            // OnionPIRv2 port: rename + return type changed to `Option<Self>`.
            // The secret key in `fhe.secret_key` was generated by
            // `Client::new(...).export_secret_key()` earlier in this same
            // session (see `init_fhe_state` / `generate_keys`), so
            // `from_secret_key` returning None here would indicate one of:
            //   1. CONFIG drift — the secret key was produced under a
            //      different `ACTIVE_CONFIG` than the current binary
            //      (`onionpir` rev vs. its compile-time DB shape).
            //   2. Truncation — `fhe.secret_key.len()` got clipped after
            //      generation (memory corruption / bad serialization on
            //      a future persistence layer).
            //   3. Stale persisted key from the pre-port SEAL build —
            //      not currently a concern since pir-sdk-client doesn't
            //      persist keys across process boundaries, but listed
            //      here so a future persistence layer remembers to
            //      version-tag the blob.
            // None of these are recoverable without re-generating the
            // session keys; surface a typed PirError so the caller can
            // tear down the session and retry from scratch.
            let client =
                onionpir::Client::from_secret_key(num_entries, fhe.client_id, &fhe.secret_key)
                    .ok_or_else(|| {
                        PirError::InvalidState(format!(
                            "OnionPIR Client::from_secret_key returned None for \
                     (num_entries={}, client_id={}, sk_len={}). \
                     Most likely cause: the secret key was generated under \
                     a different onionpir rev / ACTIVE_CONFIG than the \
                     currently-loaded library, or a future persistence \
                     layer wrote a pre-port SEAL-serialized key. \
                     Recovery: drop the FheState and call keygen fresh.",
                            num_entries,
                            fhe.client_id,
                            fhe.secret_key.len()
                        ))
                    })?;
            fhe.level_clients.insert(key, SendClient(client));
        }
        Ok(&mut fhe.level_clients.get_mut(&key).unwrap().0)
    }

    #[cfg(feature = "onion")]
    #[tracing::instrument(level = "trace", skip_all, fields(backend = "onion", db_id = db_info.db_id, num_queries = script_hashes.len()))]
    pub(super) async fn query_index_level(
        &mut self,
        script_hashes: &[ScriptHash],
        db_info: &DatabaseInfo,
        params: &OnionDbParams,
    ) -> PirResult<(Vec<Option<IndexResult>>, Vec<IndexBinMerkle>)> {
        let k = db_info.index_k as usize;
        let bins = db_info.index_bins as usize;
        let tag_seed = db_info.tag_seed;
        let master_seed = db_info.index_master_seed;

        // Plan PBC rounds.
        let groups_per_sh: Vec<[usize; NUM_HASHES]> = script_hashes
            .iter()
            .map(|sh| pir_core::hash::derive_groups_3(sh, k))
            .collect();
        let rounds = pir_core::pbc::pbc_plan_rounds(&groups_per_sh, k, NUM_HASHES, 500);

        let mut results: Vec<Option<IndexResult>> =
            (0..script_hashes.len()).map(|_| None).collect();
        // INDEX Merkle traces: always `INDEX_CUCKOO_NUM_HASHES = 2` entries
        // per scripthash so Merkle item-count is uniform across found /
        // not-found / whale (CLAUDE.md: "Merkle INDEX Item-Count Symmetry").
        let mut index_traces: Vec<IndexBinMerkle> =
            Vec::with_capacity(script_hashes.len() * INDEX_CUCKOO_NUM_HASHES);
        let mut rng = SimpleRng::new();

        for (round_id, round) in rounds.iter().enumerate() {
            let mut group_to_sh: HashMap<usize, usize> = HashMap::new();
            for &(sh_idx, group) in round {
                group_to_sh.insert(group, sh_idx);
            }

            // Generate 2*K queries: [g0_h0, g0_h1, g1_h0, g1_h1, ...]
            let mut query_bins: Vec<u64> = Vec::with_capacity(2 * k);
            for g in 0..k {
                for h in 0..INDEX_CUCKOO_NUM_HASHES {
                    let bin = if let Some(&sh_idx) = group_to_sh.get(&g) {
                        let key = pir_core::hash::derive_cuckoo_key(master_seed, g, h);
                        pir_core::hash::cuckoo_hash(&script_hashes[sh_idx], key, bins) as u64
                    } else {
                        rng.next_u64() % bins as u64
                    };
                    query_bins.push(bin);
                }
            }

            // Encrypt queries.
            let index_client = self.get_level_client(db_info.db_id, false)?;
            let mut queries = Vec::with_capacity(2 * k);
            for &bin in &query_bins {
                queries.push(index_client.generate_query(bin));
            }

            // `onionpir_batch_rpc` re-registers keys and retries once on
            // eviction.
            let msg = encode_onionpir_batch_query(
                REQ_ONIONPIR_INDEX_QUERY,
                round_id as u16,
                &queries,
                db_info.db_id,
            );
            // Per-group item count: every group sends exactly
            // INDEX_CUCKOO_NUM_HASHES queries (the same Merkle INDEX
            // Item-Count Symmetry invariant DPF / Harmony preserve).
            let items_per_group: Vec<u32> =
                (0..k).map(|_| INDEX_CUCKOO_NUM_HASHES as u32).collect();
            let batch = self
                .onionpir_batch_rpc(
                    &msg,
                    RESP_ONIONPIR_INDEX_RESULT,
                    round_id as u16,
                    db_info.db_id,
                    "RESP_ONIONPIR_INDEX_RESULT",
                    RoundKind::Index,
                    &items_per_group,
                )
                .await?;

            // Decrypt both cuckoo positions for every real scripthash in this
            // round. We DO NOT early-exit on match — both bins must be tracked
            // so the INDEX Merkle leaf count is 2 per query regardless of
            // outcome (see CLAUDE.md "Merkle INDEX Item-Count Symmetry"). The
            // second decrypt costs ~100ms FHE but closes the side channel
            // where sibling-round pass counts would otherwise leak
            // found-vs-not-found and h-position.
            let index_client = self.get_level_client(db_info.db_id, false)?;
            for &(sh_idx, group) in round {
                let tag = pir_core::hash::compute_tag(tag_seed, &script_hashes[sh_idx]);
                for h in 0..INDEX_CUCKOO_NUM_HASHES {
                    let qi = group * INDEX_CUCKOO_NUM_HASHES + h;
                    if qi >= batch.len() {
                        return Err(PirError::Protocol(format!(
                            "result batch truncated: qi={} len={}",
                            qi,
                            batch.len()
                        )));
                    }
                    let bin = query_bins[qi];
                    // OnionPIRv2 port (commit 2): unpack the raw plaintext
                    // returned by `decrypt_response`. Replaces the
                    // pre-port API which returned entry bytes for the
                    // given bin index directly. `entry` is now
                    // `params.entry_size` bytes (3328 with the default
                    // post-port config; was 3840 pre-port). Downstream
                    // PACKED_ENTRY_SIZE-based slicing remains until
                    // commit 5 sweeps capacity math.
                    let _ = bin;
                    let raw_pt = index_client.decrypt_response(&batch[qi]);
                    let pinfo = onionpir::params_info(bins as u64);
                    let entry = pir_core::onion_unpack::unpack_onion_plaintext(
                        &raw_pt,
                        pinfo.poly_degree as usize,
                        pinfo.entry_size as usize,
                    )
                    .ok_or_else(|| {
                        PirError::Protocol(format!(
                            "onion_unpack rejected INDEX plaintext (len={} N={} es={})",
                            raw_pt.len(),
                            pinfo.poly_degree,
                            pinfo.entry_size
                        ))
                    })?;

                    // Emit a Merkle trace for EVERY probed bin (not just the
                    // matching one). The Phase-3 per-group OnionPIR Merkle
                    // keys leaves by `(pbc_group, bin)`: `group` selects the
                    // per-group INDEX tree, `bin` is the leaf index in it.
                    //
                    // OnionPIRv2 port (commit 5): the bin is exactly
                    // `pinfo.entry_size` bytes after `onion_unpack`, so
                    // the pre-port `if len >= PACKED_ENTRY_SIZE { trim }
                    // else { full }` guard collapses to just the full
                    // slice. We hash the full bin unconditionally.
                    let entry_for_hash: &[u8] = &entry;
                    index_traces.push(IndexBinMerkle {
                        sh_idx,
                        pbc_group: group,
                        bin: bin as u32,
                        bin_hash: pir_core::merkle::sha256(entry_for_hash),
                    });

                    // Only record the first matching index result — the
                    // second probe is tracking-only for Merkle symmetry.
                    if results[sh_idx].is_none() {
                        if let Some(ir) = scan_index_bin(
                            &entry,
                            tag,
                            params.index_slots_per_bin,
                            params.index_slot_size,
                        ) {
                            results[sh_idx] = Some(ir);
                        }
                    }
                }
            }
        }

        Ok((results, index_traces))
    }

    #[cfg(feature = "onion")]
    #[tracing::instrument(level = "trace", skip_all, fields(backend = "onion", db_id = db_info.db_id))]
    pub(super) async fn query_chunk_level(
        &mut self,
        index_results: &[Option<IndexResult>],
        db_info: &DatabaseInfo,
        params: &OnionDbParams,
    ) -> PirResult<ChunkLevelOutput> {
        // Collect each query's *real* chunk entry_ids. Phase 3 / WS-A
        // removed the M=16 chunk-Merkle padding (see docs/VERIFICATION_OVERVIEW.md):
        // a query now fetches its real chunk count — found-with-N → N
        // reals, not-found / whale → 0. The newly-admitted leak (per-query
        // real chunk count becomes observable) is intended and tracked in
        // the leakage spec; ~99% of addresses have exactly 1 chunk.
        //
        // Round-presence is preserved *separately* from M-padding:
        //   - CHUNK PIR round-presence — kept below: every non-empty batch
        //     issues ≥1 K_CHUNK CHUNK PIR round even when all-not-found.
        //   - CHUNK-Merkle round-presence — kept by the per-group verifier
        //     (`onion_merkle::verify_sub_tree` always issues ≥1 all-dummy
        //     sibling pass for the DATA tree).
        // Together they keep found-vs-not-found hidden without M=16.
        let total_packed = params.total_packed.max(1) as u32;

        let mut unique: Vec<u32> = Vec::new();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut owned_per_query: Vec<Vec<u32>> = Vec::with_capacity(index_results.len());

        for ir_opt in index_results.iter() {
            let real_chunks: Vec<u32> = match ir_opt {
                Some(ir) if ir.num_entries > 0 => (0..ir.num_entries as u32)
                    .map(|i| ir.entry_id + i)
                    .collect(),
                _ => Vec::new(),
            };
            for &eid in &real_chunks {
                if eid < total_packed && seen.insert(eid) {
                    unique.push(eid);
                }
            }
            owned_per_query.push(real_chunks);
        }

        log::info!(
            "[PIR-AUDIT] OnionPIR CHUNK: {} queries, {} unique real chunk entry_ids",
            index_results.len(),
            unique.len(),
        );

        let mut decrypted: HashMap<u32, Vec<u8>> = HashMap::new();
        // entry_id → (SHA256(decrypted_bin), pbc_group, bin) — the per-group
        // OnionPIR Merkle leaf key. Populated per DATA bin fetched; later
        // fed to the per-group Merkle verifier.
        let mut data_merkle: HashMap<u32, (Hash256, usize, u32)> = HashMap::new();

        // 🔒 CHUNK Round-Presence Symmetry (CLAUDE.md / docs/VERIFICATION_OVERVIEW.md
        // cross-cutting invariant C.1). A genuinely empty batch (no
        // scripthashes) has nothing to hide → no CHUNK round. But a batch
        // whose scripthashes are *all* not-found / whale (`unique` empty)
        // MUST still issue exactly one all-dummy K_CHUNK CHUNK PIR round —
        // skipping it would leak found-vs-not-found via CHUNK round absence.
        if index_results.is_empty() {
            return Ok((decrypted, data_merkle, owned_per_query));
        }

        let chunk_k = db_info.chunk_k as usize;
        let chunk_bins = db_info.chunk_bins as usize;

        // Plan PBC rounds over the real chunk entry_ids. An all-not-found
        // batch has `unique` empty → no real PBC rounds; substitute a single
        // empty round so exactly one all-dummy K_CHUNK CHUNK PIR round still
        // goes out (round-presence, above). The round body handles an empty
        // `round` natively — every group falls through to a random dummy.
        let rounds: Vec<Vec<(usize, usize)>> = if unique.is_empty() {
            vec![Vec::new()]
        } else {
            let entry_groups: Vec<[usize; NUM_HASHES]> = unique
                .iter()
                .map(|&eid| pir_core::hash::derive_int_groups_3(eid, chunk_k))
                .collect();
            pir_core::pbc::pbc_plan_rounds(&entry_groups, chunk_k, NUM_HASHES, 500)
        };

        // The reverse index only locates *real* entries; an all-not-found
        // batch never indexes it, so skip the (total-entries-scale) build.
        let reverse_index: Vec<Vec<u32>> = if unique.is_empty() {
            Vec::new()
        } else {
            build_chunk_reverse_index(params.total_packed, chunk_k)
        };

        let mut cuckoo_cache: HashMap<usize, Vec<u32>> = HashMap::new();
        let mut rng = SimpleRng::new();

        for (round_id, round) in rounds.iter().enumerate() {
            struct Q {
                entry_id: u32,
                group: usize,
                bin: usize,
            }
            let mut round_queries: Vec<Q> = Vec::new();
            let mut group_bin: HashMap<usize, usize> = HashMap::new();

            for &(ei, group) in round {
                let eid = unique[ei];
                cuckoo_cache.entry(group).or_insert_with(|| {
                    build_chunk_cuckoo_for_group(
                        db_info.chunk_master_seed,
                        group,
                        &reverse_index,
                        chunk_bins,
                    )
                });

                let keys = chunk_derive_keys(db_info.chunk_master_seed, group);
                let bin =
                    find_in_chunk_cuckoo(cuckoo_cache.get(&group).unwrap(), eid, &keys, chunk_bins)
                        .ok_or_else(|| {
                            PirError::InvalidState(format!(
                                "entry_id {} not in chunk cuckoo for group {}",
                                eid, group
                            ))
                        })?;

                round_queries.push(Q {
                    entry_id: eid,
                    group,
                    bin,
                });
                group_bin.insert(group, bin);
            }

            // Generate K_CHUNK queries with dummies in empty groups.
            let chunk_client = self.get_level_client(db_info.db_id, true)?;
            let mut queries = Vec::with_capacity(chunk_k);
            for g in 0..chunk_k {
                let bin = if let Some(&b) = group_bin.get(&g) {
                    b as u64
                } else {
                    rng.next_u64() % chunk_bins as u64
                };
                queries.push(chunk_client.generate_query(bin));
            }

            // Same eviction handling as the INDEX round.
            let msg = encode_onionpir_batch_query(
                REQ_ONIONPIR_CHUNK_QUERY,
                round_id as u16,
                &queries,
                db_info.db_id,
            );
            // OnionPIR CHUNK sends one query per group (different from
            // DPF / Harmony which send `CHUNK_CUCKOO_NUM_HASHES = 2`
            // per group); items[g] = 1 captures that wire shape.
            let items_per_group: Vec<u32> = (0..chunk_k).map(|_| 1u32).collect();
            let batch = self
                .onionpir_batch_rpc(
                    &msg,
                    RESP_ONIONPIR_CHUNK_RESULT,
                    round_id as u16,
                    db_info.db_id,
                    "RESP_ONIONPIR_CHUNK_RESULT",
                    RoundKind::Chunk,
                    &items_per_group,
                )
                .await?;

            let chunk_client = self.get_level_client(db_info.db_id, true)?;
            for q in &round_queries {
                if q.group >= batch.len() {
                    return Err(PirError::Protocol(format!(
                        "chunk result truncated: group={} len={}",
                        q.group,
                        batch.len()
                    )));
                }
                // OnionPIRv2 port (commit 2): see INDEX block above —
                // unpack the raw plaintext.
                let _ = q.bin;
                let raw_pt = chunk_client.decrypt_response(&batch[q.group]);
                let pinfo = onionpir::params_info(chunk_bins as u64);
                let bytes = pir_core::onion_unpack::unpack_onion_plaintext(
                    &raw_pt,
                    pinfo.poly_degree as usize,
                    pinfo.entry_size as usize,
                )
                .ok_or_else(|| {
                    PirError::Protocol(format!(
                        "onion_unpack rejected CHUNK plaintext (len={} N={} es={})",
                        raw_pt.len(),
                        pinfo.poly_degree,
                        pinfo.entry_size
                    ))
                })?;
                // OnionPIRv2 port (commit 5): after `onion_unpack`,
                // `bytes.len() == pinfo.entry_size` exactly, so the
                // pre-port short-bytes guard collapses to a redundant
                // equality. We keep an assertion for defensive sanity
                // — a server bug returning a wrong-shape plaintext
                // would otherwise propagate silently into the Merkle
                // hashes.
                debug_assert_eq!(
                    bytes.len(),
                    pinfo.entry_size as usize,
                    "CHUNK decrypt produced {} bytes, expected entry_size={}",
                    bytes.len(),
                    pinfo.entry_size
                );
                let packed: &[u8] = &bytes;
                decrypted.insert(q.entry_id, packed.to_vec());
                // DATA Merkle trace: one leaf per fetched entry_id, keyed by
                // `(pbc_group, bin)` for the per-group OnionPIR Merkle —
                // `q.group` selects the per-group DATA tree, `q.bin` is the
                // leaf index within it.
                data_merkle.insert(
                    q.entry_id,
                    (pir_core::merkle::sha256(packed), q.group, q.bin as u32),
                );
            }
        }

        Ok((decrypted, data_merkle, owned_per_query))
    }
}

// ─── PirClient trait impl ───────────────────────────────────────────────────

#[async_trait]
impl PirClient for OnionClient {
    fn backend_type(&self) -> PirBackendType {
        PirBackendType::Onion
    }

    #[tracing::instrument(level = "info", skip_all, fields(backend = "onion", server = %self.server_url))]
    async fn connect(&mut self) -> PirResult<()> {
        // Match DPF/Harmony semantics: duplicate connect on a complete live
        // session is idempotent, not an implicit transport replacement.
        if self.is_connected() {
            return Ok(());
        }
        self.invalidate_session_bindings();

        log::info!("Connecting to OnionPIR server: {}", self.server_url);

        // Native → tokio-tungstenite; WASM → web-sys WebSocket. OnionPIR
        // has a single server so no try_join is needed.
        #[cfg(not(target_arch = "wasm32"))]
        let conn: Box<dyn PirTransport> =
            { Box::new(WsConnection::connect(&self.server_url).await?) };
        #[cfg(target_arch = "wasm32")]
        let conn: Box<dyn PirTransport> = {
            use crate::wasm_transport::WasmWebSocketTransport;
            Box::new(WasmWebSocketTransport::connect(&self.server_url).await?)
        };

        self.conn = Some(conn);
        // Propagate any installed recorder to the fresh transport so
        // per-frame byte counts start flowing immediately.
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(ref mut c) = self.conn {
                c.set_metrics_recorder(Some(rec), "onion");
            }
        }
        self.fire_connect(&self.server_url);
        #[cfg(not(feature = "onion"))]
        log::warn!(
            "OnionPIR client connected without the `onion` cargo feature — \
             queries will fail closed."
        );
        Ok(())
    }

    #[tracing::instrument(level = "info", skip_all, fields(backend = "onion"))]
    async fn disconnect(&mut self) -> PirResult<()> {
        if let Some(ref mut conn) = self.conn {
            let _ = conn.close().await;
        }
        self.conn = None;
        self.invalidate_session_bindings();
        self.fire_disconnect();
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    #[tracing::instrument(level = "debug", skip_all, fields(backend = "onion"))]
    async fn fetch_catalog(&mut self) -> PirResult<DatabaseCatalog> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        self.fetch_server_info().await?;
        let catalog = self
            .catalog
            .clone()
            .expect("fetch_server_info populates catalog");
        self.verified_roots.reconcile_catalog(&catalog);
        self.verified_tree_tops
            .retain(|db_id| self.verified_roots.get(*db_id).is_some());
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

    #[tracing::instrument(level = "info", skip_all, fields(backend = "onion", num_queries = script_hashes.len(), last_height = ?last_height))]
    async fn sync(
        &mut self,
        script_hashes: &[ScriptHash],
        last_height: Option<u32>,
    ) -> PirResult<SyncResult> {
        require_fresh_sync(last_height)?;
        if !self.is_connected() {
            self.connect().await?;
        }
        let catalog = match &self.catalog {
            Some(c) => c.clone(),
            None => self.fetch_catalog().await?,
        };
        let plan = self.compute_sync_plan(&catalog, last_height)?;
        self.sync_with_plan(script_hashes, &plan, None).await
    }

    #[tracing::instrument(level = "debug", skip_all, fields(backend = "onion", num_queries = script_hashes.len(), num_steps = plan.steps.len(), target_height = plan.target_height, is_fresh_sync = plan.is_fresh_sync))]
    async fn sync_with_plan(
        &mut self,
        script_hashes: &[ScriptHash],
        plan: &SyncPlan,
        cached_results: Option<&[Option<QueryResult>]>,
    ) -> PirResult<SyncResult> {
        require_sync_base(plan, script_hashes.len(), cached_results)?;
        if plan.is_empty() {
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

        for step in &plan.steps {
            self.preflight_trusted_tree_tops(step.db_id).await?;
        }

        for (step_idx, step) in plan.steps.iter().enumerate() {
            log::info!(
                "[{}/{}] OnionPIR querying {} (db_id={}, height={})",
                step_idx + 1,
                plan.steps.len(),
                step.name,
                step.db_id,
                step.tip_height
            );

            let db_info = catalog
                .get(step.db_id)
                .ok_or(PirError::DatabaseNotFound(step.db_id))?
                .clone();

            let step_results = self.execute_step(script_hashes, step, &db_info).await?;

            if step.is_full() {
                merged = step_results;
            } else {
                merged = merge_delta_batch(&merged, &step_results)?;
            }
        }

        Ok(SyncResult {
            results: merged,
            synced_height: plan.target_height,
            was_fresh_sync: plan.is_fresh_sync,
        })
    }

    #[tracing::instrument(level = "debug", skip_all, fields(backend = "onion", db_id, num_queries = script_hashes.len()))]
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
        self.preflight_trusted_tree_tops(db_id).await?;
        // Fire the query lifecycle callbacks so a recorder can time
        // the end-to-end round. `fire_*` is a no-op absent a recorder;
        // the `Option<Instant>` returned by `fire_query_start` carries
        // the start moment when a recorder is installed and is `None`
        // otherwise (zero-overhead no-recorder path).
        let num_queries = script_hashes.len();
        let started_at = self.fire_query_start(db_id, num_queries);
        let step = SyncStep::from_db_info(&db_info);
        let result = self.execute_step(script_hashes, &step, &db_info).await;
        self.fire_query_end(db_id, num_queries, result.is_ok(), started_at);
        result
    }
}
