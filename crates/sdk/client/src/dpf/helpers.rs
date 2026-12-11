use super::*;

// ─── Pure request-shape helpers (extracted for Kani verification) ──────────

// ─── Multi-query INDEX PBC plan (Option B index_max closure) ───────────────

/// Per-scripthash placement output from the INDEX PBC planner.
/// `round_id` indexes into the `rounds` Vec returned alongside; `pbc_group`
/// is the group within `[0, k)` the scripthash was assigned to in that
/// round. Both INDEX bins (h = 0, 1) and both INDEX Merkle items for this
/// scripthash inherit `pbc_group` — that coupling is what
/// `index_max_items_per_group_per_level = 2` relies on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IndexPlanSlot {
    pub round_id: usize,
    pub pbc_group: usize,
}

pub(crate) type IndexPbcRound = Vec<(usize, usize)>;
pub(crate) type IndexPbcPlan = (Vec<IndexPbcRound>, Vec<IndexPlanSlot>);

/// Plan a multi-round INDEX PBC layout for a batch of scripthashes.
///
/// Wraps `pir_core::pbc::pbc_plan_rounds` over each scripthash's three
/// candidate groups and returns BOTH views the call site needs:
///
/// * `rounds[r]` — list of `(sh_idx, pbc_group)` placements for round `r`.
///   Used by the alpha-matrix builder to know which group each round's
///   real query lives in.
/// * `placement[sh_idx]` — `(round_id, pbc_group)` for each scripthash.
///   Used by the per-scripthash decode + Merkle-trace builder so it
///   knows which round's response to read and which group its Merkle
///   items inherit.
///
/// The plan is deterministic over the scripthashes and `k`; with N=1
/// it always returns one round placing the single scripthash in
/// `derive_groups_3(_, k)[0]`, exactly matching the pre-Option-B
/// single-query behaviour. For N≥2 the planner spreads collisions
/// across alternate candidate groups, driving the wire-observable
/// `max_items_per_group_per_level` to 2 regardless of input.
pub(crate) fn plan_index_pbc_rounds(
    candidate_groups: &[[usize; NUM_HASHES]],
    k: usize,
) -> IndexPbcPlan {
    let rounds = pir_core::pbc::pbc_plan_rounds(candidate_groups, k, NUM_HASHES, 500);
    let mut placement = vec![
        IndexPlanSlot {
            round_id: 0,
            pbc_group: 0
        };
        candidate_groups.len()
    ];
    for (round_id, round) in rounds.iter().enumerate() {
        for &(sh_idx, pbc_group) in round {
            placement[sh_idx] = IndexPlanSlot {
                round_id,
                pbc_group,
            };
        }
    }
    (rounds, placement)
}

/// Script-hash entry point shared by the DPF and Harmony query paths.
#[allow(dead_code)]
pub(crate) fn plan_index_pbc_rounds_for_hashes(
    script_hashes: &[ScriptHash],
    k: usize,
) -> PirResult<IndexPbcPlan> {
    plan_index_pbc_rounds_for_keys(&v2_script_keys(script_hashes), k)
}

pub(crate) fn plan_index_pbc_rounds_for_keys(
    script_keys: &[ScriptKey],
    k: usize,
) -> PirResult<IndexPbcPlan> {
    if script_keys.is_empty() {
        return Err(PirError::InvalidState(
            "INDEX PBC planner requires at least one script key".into(),
        ));
    }
    if k < NUM_HASHES {
        return Err(PirError::InvalidState(format!(
            "INDEX PBC planner requires k >= {NUM_HASHES}, got {k}"
        )));
    }
    let candidate_groups: Vec<[usize; NUM_HASHES]> = script_keys
        .iter()
        .map(|script_key| script_key.derive_groups(k))
        .collect();
    Ok(plan_index_pbc_rounds(&candidate_groups, k))
}

/// Build the `K × INDEX_CUCKOO_NUM_HASHES` alpha matrix for ONE PBC round
/// of a batched DPF INDEX request. `placed_locs[g]` carries the cuckoo
/// positions of the scripthash placed in group `g` in this round; groups
/// with no placement get fresh random dummy bins (the K-padding invariant).
///
/// Reduces to the single-query `build_index_alphas` shape when exactly one
/// group has a placement; the batched version generalises to any subset
/// of groups holding real queries within a single round. Same `Vec<Vec<u64>>`
/// shape and same per-group cardinality (= INDEX_CUCKOO_NUM_HASHES), so the
/// wire-format DPF key matrix is identical.
pub(crate) fn build_index_alphas_batched(
    k: usize,
    placed_locs: &[Option<[u64; INDEX_CUCKOO_NUM_HASHES]>],
    bins: usize,
    mut next_random_bin: impl FnMut() -> u64,
) -> Vec<Vec<u64>> {
    debug_assert_eq!(placed_locs.len(), k, "placed_locs must have length k");
    let mut alphas = Vec::with_capacity(k);
    for placed in &placed_locs[..k] {
        let mut group = Vec::with_capacity(INDEX_CUCKOO_NUM_HASHES);
        for h in 0..INDEX_CUCKOO_NUM_HASHES {
            let alpha = match placed {
                Some(locs) => locs[h],
                None => next_random_bin() % bins as u64,
            };
            group.push(alpha);
        }
        alphas.push(group);
    }
    alphas
}

// ─── Merkle verification traces ─────────────────────────────────────────────

/// Record of one INDEX cuckoo bin we checked during a query.
///
/// Populated by `query_index_level` for every cuckoo position it probes.
/// Consumed by the Merkle verifier to prove the bin content (and therefore
/// the FOUND/NOT-FOUND conclusion) is consistent with the published root.
/// One query's INDEX-phase outcome: the matched entry
/// (`start_chunk_id`, `num_chunks`, `is_whale`), the probed bins, and which
/// of them matched.
pub(super) type IndexOutcome = (Option<(u32, u8, bool)>, Vec<IndexBinTrace>, Option<usize>);

#[derive(Clone, Debug)]
pub(super) struct IndexBinTrace {
    /// PBC group this bin belongs to (0..index_k).
    pub(super) pbc_group: usize,
    /// Cuckoo bin index within the group's flat table.
    pub(super) bin_index: u32,
    /// XOR-reconstructed bin content (INDEX_SLOTS_PER_BIN × INDEX_SLOT_SIZE bytes).
    pub(super) bin_content: Vec<u8>,
}

/// Record of one CHUNK cuckoo bin we used to recover a retrieved chunk.
#[derive(Clone, Debug)]
pub(super) struct ChunkBinTrace {
    /// PBC group this bin belongs to (0..chunk_k).
    pub(super) pbc_group: usize,
    /// Cuckoo bin index within the group's flat table.
    pub(super) bin_index: u32,
    /// XOR-reconstructed bin content.
    pub(super) bin_content: Vec<u8>,
}

/// Metadata collected during a `query_single` call that downstream code
/// needs for Merkle verification. Built regardless of whether verification
/// will run — the overhead is negligible (we already have the XOR'd bins).
#[derive(Clone, Debug)]
pub(super) struct QueryTraces {
    /// Every INDEX bin we inspected. For NOT-FOUND this is all
    /// `INDEX_CUCKOO_NUM_HASHES` positions (required for the absence proof);
    /// for FOUND it can be up to the cuckoo position that matched.
    pub(super) index_bins: Vec<IndexBinTrace>,
    /// If the query resolved to a match, the index in `index_bins` of the
    /// matching bin. `None` for NOT-FOUND or whale.
    pub(super) matched_index_idx: Option<usize>,
    /// Per-chunk bin traces — one entry per chunk that was recovered.
    /// Empty for NOT-FOUND, whale, or zero-chunk matches.
    pub(super) chunk_bins: Vec<ChunkBinTrace>,
}

/// Build `BucketMerkleItem`s for one query from its internal trace —
/// emits one item per probed INDEX cuckoo bin, with the query's CHUNK
/// bins attached to the first probed INDEX item (`bi == 0`). The layout
/// preserves the 🔒 Merkle INDEX Item-Count Symmetry invariant: every
/// query contributes exactly `INDEX_CUCKOO_NUM_HASHES` items regardless
/// of found / not-found / whale.
///
/// M=16 padding REMOVED (see docs/VERIFICATION_OVERVIEW.md): `trace.chunk_bins`
/// now holds exactly the query's REAL chunk count — `N` for a found query,
/// `0` for not-found / whale. The chunk-bin attachment stays unconditional
/// (all on `bi == 0`); a not-found query simply attaches zero chunk items,
/// and the per-bucket Merkle still issues >=1 all-dummy CHUNK-Merkle pass.
pub(super) fn items_from_trace(trace: &QueryTraces) -> Vec<BucketMerkleItem> {
    trace
        .index_bins
        .iter()
        .enumerate()
        .map(|(bi, bin)| {
            let mut it = BucketMerkleItem {
                index_pbc_group: bin.pbc_group,
                index_bin_index: bin.bin_index,
                index_bin_content: bin.bin_content.clone(),
                chunk_pbc_groups: Vec::new(),
                chunk_bin_indices: Vec::new(),
                chunk_bin_contents: Vec::new(),
            };
            // Attach all chunk Merkle items to the first INDEX item
            // (`bi == 0`). A found query attaches its real chunks; a
            // not-found / whale query attaches none.
            if bi == 0 {
                for cb in &trace.chunk_bins {
                    it.chunk_pbc_groups.push(cb.pbc_group);
                    it.chunk_bin_indices.push(cb.bin_index);
                    it.chunk_bin_contents.push(cb.bin_content.clone());
                }
            }
            it
        })
        .collect()
}

/// Flatten a per-query traces list into a padded item list plus the
/// `item_index → query_index` backmapping the verifier needs to fold
/// per-item verdicts back to per-query verdicts.
pub(super) fn collect_merkle_items_from_traces(
    traces: &[QueryTraces],
) -> (Vec<BucketMerkleItem>, Vec<usize>) {
    let mut items = Vec::new();
    let mut item_to_query = Vec::new();
    for (qi, trace) in traces.iter().enumerate() {
        for it in items_from_trace(trace) {
            items.push(it);
            item_to_query.push(qi);
        }
    }
    (items, item_to_query)
}

/// Convert an internal `IndexBinTrace` / `ChunkBinTrace` into the public
/// `BucketRef` shape. The public type widens `pbc_group` to `u32` and
/// drops the internal `ChunkBinTrace` vs `IndexBinTrace` distinction —
/// the discriminant is already encoded by which vec the ref lives on
/// (`QueryResult.index_bins` vs `QueryResult.chunk_bins`).
pub(super) fn index_trace_to_bucket_ref(t: &IndexBinTrace) -> BucketRef {
    BucketRef {
        pbc_group: t.pbc_group as u32,
        bin_index: t.bin_index,
        bin_content: t.bin_content.clone(),
    }
}

pub(super) fn chunk_trace_to_bucket_ref(t: &ChunkBinTrace) -> BucketRef {
    BucketRef {
        pbc_group: t.pbc_group as u32,
        bin_index: t.bin_index,
        bin_content: t.bin_content.clone(),
    }
}

// ─── Protocol helpers ───────────────────────────────────────────────────────

/// Encode a batch query request.
///
/// Wire format matches `apps/server/src/protocol.rs::encode_batch_query`:
/// ```text
/// [4B total_len LE][1B variant]
///   [2B round_id LE]
///   [1B num_groups]
///   [1B keys_per_group]     // SINGLE top-level byte, not per-group
///   For each group:
///     For each key (keys_per_group times):
///       [2B key_len LE][key_data]
///   [1B db_id]              // OPTIONAL, only appended when db_id != 0
/// ```
///
/// Note: no `level` byte on the wire — the server distinguishes index
/// (variant=0x11) from chunk (variant=0x21) via the variant byte alone.
/// The `level` field inside `BatchQuery` is reset to 0 by the server
/// decoder and re-derived from the variant.
pub(super) fn encode_batch_query(
    variant: u8,
    _level: u8,
    round_id: u16,
    db_id: u8,
    keys: &[Vec<Vec<u8>>],
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&round_id.to_le_bytes());
    payload.push(keys.len() as u8); // num_groups
    let keys_per_group = keys.first().map_or(0, |k| k.len()) as u8;
    payload.push(keys_per_group);

    for group_keys in keys {
        for key in group_keys {
            payload.extend_from_slice(&(key.len() as u16).to_le_bytes());
            payload.extend_from_slice(key);
        }
    }

    // Trailing db_id byte — only appended when non-zero, matches server
    // backward-compatible decode (`decode_batch_query` defaults to 0 when
    // the byte is absent).
    if db_id != 0 {
        payload.push(db_id);
    }

    let total_len = 1 + payload.len();
    let mut buf = Vec::with_capacity(4 + total_len);
    buf.extend_from_slice(&(total_len as u32).to_le_bytes());
    buf.push(variant);
    buf.extend_from_slice(&payload);
    buf
}

/// Decode one complete length-prefixed batch response into per-group,
/// per-key results.
///
/// Wire format matches `apps/server/src/protocol.rs::encode_batch_result`:
/// ```text
/// [4B body_len LE]
/// [1B variant]
/// [2B round_id LE]
/// [1B num_groups]
/// [1B results_per_group]    // SINGLE top-level byte, not per-group
/// For each group:
///   For each result (results_per_group times):
///     [2B res_len LE][res_data]
/// ```
///
///
/// Note: no `level` byte is present on the wire. The caller supplies the
/// response variant and round ID bound to the request it just sent. Both are
/// authenticated protocol state and therefore must be checked before any
/// attacker-controlled result bytes are accepted.
pub(super) fn decode_batch_response(
    frame: &[u8],
    expected_variant: u8,
    expected_variant_name: &'static str,
    expected_round_id: u16,
    context: &str,
) -> PirResult<Vec<Vec<Vec<u8>>>> {
    // `PirTransport::recv` normally returns exactly one complete record, but
    // keep the decoder independently fail-closed for mock/custom transports.
    if frame.len() < 4 {
        return Err(PirError::Decode(format!(
            "{context}: truncated batch response length prefix"
        )));
    }
    let body_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    let expected_frame_len = 4usize
        .checked_add(body_len)
        .ok_or_else(|| PirError::Decode(format!("{context}: batch response length overflow")))?;
    if frame.len() != expected_frame_len {
        return Err(PirError::Decode(format!(
            "{context}: batch response length mismatch: prefix declares {body_len} body bytes, frame has {}",
            frame.len().saturating_sub(4)
        )));
    }

    let data = &frame[4..];
    if data.is_empty() {
        return Err(PirError::Decode(format!(
            "{context}: empty batch response body"
        )));
    }

    let variant = data[0];
    if variant == RESP_ERROR {
        // Canonical runtime envelope: [0xff][u32 msg_len LE][utf8 msg].
        if data.len() < 5 {
            return Err(PirError::Decode(format!(
                "{context}: truncated RESP_ERROR envelope"
            )));
        }
        let msg_len = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize;
        let expected_error_len = 5usize
            .checked_add(msg_len)
            .ok_or_else(|| PirError::Decode(format!("{context}: RESP_ERROR length overflow")))?;
        if data.len() != expected_error_len {
            return Err(PirError::Decode(format!(
                "{context}: RESP_ERROR length mismatch: envelope declares {msg_len} message bytes, body has {}",
                data.len().saturating_sub(5)
            )));
        }
        let message = std::str::from_utf8(&data[5..]).map_err(|_| {
            PirError::Decode(format!("{context}: RESP_ERROR message is not valid UTF-8"))
        })?;
        return Err(PirError::ServerError(format!("{context}: {message}")));
    }
    if variant != expected_variant {
        return Err(PirError::UnexpectedResponse {
            expected: expected_variant_name,
            actual: format!("0x{variant:02x}"),
        });
    }

    // [variant][round_id][num_groups][results_per_group]
    if data.len() < 5 {
        return Err(PirError::Decode(format!(
            "{context}: truncated batch response header"
        )));
    }
    let round_id = u16::from_le_bytes(data[1..3].try_into().unwrap());
    if round_id != expected_round_id {
        return Err(PirError::Protocol(format!(
            "{context}: batch response round_id mismatch: expected {expected_round_id}, got {round_id}"
        )));
    }
    let num_groups = data[3] as usize;
    let results_per_group = data[4] as usize;
    let mut pos: usize = 5;

    let mut results = Vec::with_capacity(num_groups);

    for _ in 0..num_groups {
        let mut group_results = Vec::with_capacity(results_per_group);
        for _ in 0..results_per_group {
            let length_end = pos.checked_add(2).ok_or_else(|| {
                PirError::Decode(format!("{context}: result length offset overflow"))
            })?;
            if length_end > data.len() {
                return Err(PirError::Decode(format!(
                    "{context}: truncated result length"
                )));
            }
            let result_len = u16::from_le_bytes(data[pos..length_end].try_into().unwrap()) as usize;
            pos = length_end;

            let result_end = pos.checked_add(result_len).ok_or_else(|| {
                PirError::Decode(format!("{context}: result data offset overflow"))
            })?;
            if result_end > data.len() {
                return Err(PirError::Decode(format!(
                    "{context}: truncated result data"
                )));
            }
            group_results.push(data[pos..result_end].to_vec());
            pos = result_end;
        }
        results.push(group_results);
    }

    if pos != data.len() {
        return Err(PirError::Decode(format!(
            "{context}: trailing bytes after batch response: {}",
            data.len() - pos
        )));
    }

    Ok(results)
}

/// Validate a decoded batch response against the shape the request
/// demanded, before any `results[group][h]` double-indexing.
///
/// [`decode_batch_response`] faithfully reproduces whatever shape the
/// server *declared* — `num_groups` / `results_per_group` are
/// attacker-controlled wire bytes with no tie to the K-padded request.
/// Without this check, a malicious server answering with fewer groups
/// (or fewer per-group results) panics the client on the out-of-bounds
/// index (C3, docs/history/CODE_REVIEW_2026-06.md). Both under-delivery and
/// over-delivery are decode errors: the response must be the exact public
/// padded shape requested by the client.
pub(super) fn check_batch_response_shape(
    results: &[Vec<Vec<u8>>],
    expected_groups: usize,
    expected_results_per_group: usize,
    context: &str,
) -> PirResult<()> {
    if results.len() != expected_groups {
        return Err(PirError::Decode(format!(
            "{}: batch response has {} groups, expected exactly {}",
            context,
            results.len(),
            expected_groups
        )));
    }
    for (g, group) in results.iter().enumerate() {
        if group.len() != expected_results_per_group {
            return Err(PirError::Decode(format!(
                "{}: batch response group {} has {} results, expected exactly {}",
                context,
                g,
                group.len(),
                expected_results_per_group
            )));
        }
    }
    Ok(())
}

// ─── PIR helpers ────────────────────────────────────────────────────────────

/// XOR src into dst.
pub(super) fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// Find the slot with the queried tag in an INDEX result. A tag or a slot of
/// another width is an error, not "not found", and so are two matching slots
/// that point to different chunks ([`PirError::ambiguous_index_entry`]).
pub(super) fn find_entry_in_index_result_with_layout(
    result: &[u8],
    expected_tag: &[u8],
    slot_size: usize,
) -> PirResult<Option<(u32, u32)>> {
    if expected_tag.len() != 8 || slot_size != expected_tag.len() + 5 {
        return Err(PirError::InvalidState(format!(
            "INDEX slot size {slot_size} does not match a {}-byte tag",
            expected_tag.len()
        )));
    }
    let mut found = None;
    for slot in 0..INDEX_SLOTS_PER_BIN {
        let base = slot * slot_size;
        if base + slot_size > result.len() {
            break;
        }
        if result[base..base + expected_tag.len()] == *expected_tag {
            let start_at = base + expected_tag.len();
            let start_chunk_id =
                u32::from_le_bytes(result[start_at..start_at + 4].try_into().unwrap());
            let entry = (start_chunk_id, result[start_at + 4] as u32);
            if found.is_some_and(|first| first != entry) {
                return Err(PirError::ambiguous_index_entry());
            }
            found = Some(entry);
        }
    }
    Ok(found)
}

/// Find a chunk_id in a chunk-level result.
pub(super) fn find_chunk_in_result(result: &[u8], chunk_id: u32) -> Option<&[u8]> {
    let target = chunk_id.to_le_bytes();
    for slot in 0..CHUNK_SLOTS_PER_BIN {
        let base = slot * CHUNK_SLOT_SIZE;
        if base + CHUNK_SLOT_SIZE > result.len() {
            break;
        }
        if result[base..base + 4] == target {
            return Some(&result[base + 4..base + CHUNK_SLOT_SIZE]);
        }
    }
    None
}

/// Force at least one CHUNK round on the wire.
///
/// CHUNK Round-Presence Symmetry (CLAUDE.md): a not-found / whale
/// query passes an empty `chunk_ids` slice into `query_chunk_level`,
/// which planned to zero rounds. To keep the wire transcript
/// indistinguishable from a small-found query we upgrade an empty
/// plan to a single empty round; the caller's `for g in 0..k_chunk`
/// loop then emits one fully-synthetic K_CHUNK-padded batch (every
/// group's α is drawn from `SimpleRng`).
///
/// This is a pure transformation on the planned-round list — kept in
/// its own function so a Kani harness can verify the
/// `result.len() >= 1` postcondition without modelling
/// `plan_chunk_rounds` (which dispatches to `pir_core::pbc`).
///
/// Generic so the same helper services any `T` (the actual call site
/// uses `Vec<(u32, usize)>` per round).
pub(super) fn pad_chunk_rounds_for_presence<T>(rounds: Vec<Vec<T>>) -> Vec<Vec<T>> {
    if rounds.is_empty() {
        vec![Vec::new()]
    } else {
        rounds
    }
}

/// Plan multi-round chunk retrieval using PBC.
pub(super) fn plan_chunk_rounds(chunk_ids: &[u32], k: usize) -> Vec<Vec<(u32, usize)>> {
    let cand_groups: Vec<[usize; 3]> = chunk_ids
        .iter()
        .map(|&cid| pir_core::hash::derive_int_groups_3(cid, k))
        .collect();

    let rounds = pir_core::pbc::pbc_plan_rounds(&cand_groups, k, NUM_HASHES, 500);

    rounds
        .into_iter()
        .map(|round| {
            round
                .into_iter()
                .map(|(item_idx, group)| (chunk_ids[item_idx], group))
                .collect()
        })
        .collect()
}

/// Decode UTXO entries from assembled chunk bytes.
///
/// Wire format (matches `tools/db-builder/src/build_utxo_chunks.rs::serialize_group_sorted`
/// and the reference decoder at `pir_core::codec::parse_utxo_data`):
///
///   `[varint num_utxos][per entry: 32B txid | varint vout | varint amount]`
///
/// Padding bytes after the last entry (the assembled chunk_data is an
/// `N * CHUNK_SIZE`-byte buffer; the encoded entries usually don't fill
/// it exactly) are ignored.
///
/// **Bug history (2026-05-13).** The previous in-file decoder assumed
/// fixed 40-byte slots — `[32B txid | 4B vout LE | 4B amount LE]` —
/// which silently produced garbage `vout` / `amount` values from byte
/// ranges that actually held the varint stream's continuation bytes.
/// OnionPIR's decoder (`onion.rs:1892`) and `pir_core::codec::parse_utxo_data`
/// were always correct; the regression only affected DPF + HarmonyPIR.
///
/// The chunk bytes are server-controlled and decoded *before* Merkle
/// verification, so a malformed varint is a `PirError::Decode`, never a
/// panic (C2, docs/history/CODE_REVIEW_2026-06.md).
pub(super) fn decode_utxo_entries(data: &[u8]) -> PirResult<Vec<UtxoEntry>> {
    let mut entries = Vec::new();
    if data.is_empty() {
        return Ok(entries);
    }
    let (count, mut pos) = pir_core::codec::try_read_varint(data)
        .map_err(|e| PirError::Decode(format!("UTXO count varint: {}", e)))?;
    for _ in 0..count {
        if pos + 32 > data.len() {
            break;
        }
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;
        if pos >= data.len() {
            break;
        }
        let (vout, vr) = pir_core::codec::try_read_varint(&data[pos..])
            .map_err(|e| PirError::Decode(format!("UTXO vout varint: {}", e)))?;
        pos += vr;
        if pos >= data.len() {
            break;
        }
        let (amount, ar) = pir_core::codec::try_read_varint(&data[pos..])
            .map_err(|e| PirError::Decode(format!("UTXO amount varint: {}", e)))?;
        pos += ar;
        entries.push(UtxoEntry {
            txid,
            vout: vout as u32,
            amount_sats: amount,
        });
    }
    Ok(entries)
}

// ─── Simple RNG ─────────────────────────────────────────────────────────────

/// Simple PRNG for generating dummy query indices.
pub(super) struct SimpleRng {
    pub(super) state: u64,
}

impl SimpleRng {
    pub(super) fn new() -> Self {
        Self {
            state: pir_core::hash::splitmix64(crate::platform_time::seed_nanos()),
        }
    }

    pub(super) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e3779b97f4a7c15);
        pir_core::hash::splitmix64(self.state)
    }
}

// ─── Kani harnesses ────────────────────────────────────────────────────────
//
// Kani is a bounded-model-checker for Rust: `cargo kani` exhausts every input
// up to a concrete bound and proves the harness's assertions. This complements
// the integration tests in `crates/sdk/client/tests/leakage_integration_test.rs`,
// which exercise specific corpus inputs against a live server but cannot
// enumerate every possible (matched_index_idx, chunk_bins) shape.
//
// Install: `cargo install --locked kani-verifier && cargo kani setup`.
// Run:     `cargo kani -p pir-sdk-client`.
//
// The harnesses live behind `#[cfg(kani)]` so a normal `cargo build` /
// `cargo test` doesn't compile them — Kani's own driver injects the cfg
// when running.

#[cfg(kani)]
pub(super) mod kani_harnesses {
    use super::*;

    /// Pick one of four matched-index cases from a 2-bit symbolic. Keeps
    /// the symbolic state space small — `kani::any::<Option<usize>>()`
    /// expands to `2^64 + None` cases, which is what blew up CBMC on
    /// the first iteration of these harnesses.
    fn symbolic_matched_idx() -> Option<usize> {
        let raw: u8 = kani::any();
        kani::assume(raw < 4);
        match raw {
            0 => Some(0), // matched at h=0
            1 => Some(1), // matched at h=1
            2 => Some(7), // out-of-range (degenerate / bug-shape input)
            _ => None,    // not matched
        }
    }

    /// Prove that `items_from_trace` preserves the length of
    /// `trace.index_bins` (= INDEX_CUCKOO_NUM_HASHES = 2 by caller
    /// contract).
    ///
    /// Why this matters: the Merkle INDEX Item-Count Symmetry invariant
    /// (CLAUDE.md) requires every INDEX query to contribute exactly
    /// `INDEX_CUCKOO_NUM_HASHES = 2` Merkle items. The integration tests
    /// verify the *caller* invariant — that `query_index_level` populates
    /// `trace.index_bins` with exactly 2 entries per query — but the
    /// pure-function transformation in `items_from_trace` is a separate
    /// preservation property: regardless of `matched_index_idx`, output
    /// length must equal input length.
    ///
    /// Bound: `chunk_bins` is empty (its content doesn't affect length
    /// preservation — keeping it empty avoids modelling a symbolic-size
    /// Vec, which exploded CBMC's state space in the first iteration).
    /// `matched_index_idx` ranges over {None, Some(0), Some(1),
    /// Some(out-of-range)}.
    #[kani::proof]
    #[kani::unwind(4)]
    fn items_from_trace_preserves_index_count() {
        let trace = QueryTraces {
            index_bins: vec![
                IndexBinTrace {
                    pbc_group: kani::any(),
                    bin_index: kani::any(),
                    bin_content: Vec::new(),
                },
                IndexBinTrace {
                    pbc_group: kani::any(),
                    bin_index: kani::any(),
                    bin_content: Vec::new(),
                },
            ],
            matched_index_idx: symbolic_matched_idx(),
            chunk_bins: Vec::new(),
        };

        let items = items_from_trace(&trace);

        assert_eq!(
            items.len(),
            INDEX_CUCKOO_NUM_HASHES,
            "items_from_trace must emit INDEX_CUCKOO_NUM_HASHES items \
             per query — Merkle INDEX Item-Count Symmetry invariant",
        );
        assert_eq!(items[0].index_pbc_group, trace.index_bins[0].pbc_group);
        assert_eq!(items[1].index_pbc_group, trace.index_bins[1].pbc_group);
    }

    /// Prove that `collect_merkle_items_from_traces` for a single trace
    /// emits exactly `INDEX_CUCKOO_NUM_HASHES` items with a degenerate
    /// `item_to_query = [0, 0]` backmap.
    ///
    /// (A multi-trace harness would prove the batch-level invariant
    /// `items.len() == n × INDEX_CUCKOO_NUM_HASHES` more powerfully but
    /// blows up CBMC's state space due to the nested Vec<QueryTraces>.
    /// The single-trace base case here, plus the inductive structure
    /// of the wrapper's `for trace in traces` loop, is sufficient to
    /// argue the batch invariant by inspection — a future paper-grade
    /// Kani harness could close this gap with explicit induction
    /// machinery.)

    // No multi-trace `collect_merkle_items_from_traces` harness: Kani
    // CBMC ran past 2.5 minutes with `traces.len() == 2` even after
    // bounding `matched_index_idx` to `None` (the wrapper's flatten
    // produces a Vec<usize> backmap whose equality assertion against
    // a literal generates a large state space). The wrapper's loop
    // structure — `for trace in traces { for it in items_from_trace(trace) {
    // push(it); push(qi) } }` — is trivially correct from the per-trace
    // invariant proven by `items_from_trace_preserves_index_count`,
    // so the marginal Kani coverage doesn't justify the runtime.

    #[kani::proof]
    #[kani::unwind(4)]
    fn collect_merkle_items_single_trace() {
        let traces = vec![QueryTraces {
            index_bins: vec![
                IndexBinTrace {
                    pbc_group: kani::any(),
                    bin_index: kani::any(),
                    bin_content: Vec::new(),
                },
                IndexBinTrace {
                    pbc_group: kani::any(),
                    bin_index: kani::any(),
                    bin_content: Vec::new(),
                },
            ],
            matched_index_idx: symbolic_matched_idx(),
            chunk_bins: Vec::new(),
        }];

        let (items, item_to_query) = collect_merkle_items_from_traces(&traces);

        assert_eq!(items.len(), INDEX_CUCKOO_NUM_HASHES);
        assert_eq!(item_to_query.len(), INDEX_CUCKOO_NUM_HASHES);
        // Both items come from the single trace, so item_to_query is [0, 0].
        assert_eq!(item_to_query[0], 0);
        assert_eq!(item_to_query[1], 0);
    }

    // ─── CHUNK Round-Presence Symmetry (CLAUDE.md) ─────────────────────
    //
    // The "leak being closed" by the 2026-04-28 fix: not-found and whale
    // queries used to skip the CHUNK PIR phase entirely, exposing
    // found-vs-not-found per query at the wire level. The fix forces
    // every INDEX query to emit ≥1 K_CHUNK-padded CHUNK round. The
    // padding decision is split out into the pure helper
    // `pad_chunk_rounds_for_presence`; the harnesses below verify
    // both halves of the two-part theorem from
    // PLAN_CHUNK_ROUND_PRESENCE_VERIFICATION:
    //
    //   P1 (round-count uniformity): for any planned round list (real
    //       or empty), the post-padding round count is ≥ 1.
    //
    //   P2 (wire indistinguishability): when the input is empty, the
    //       padding emits exactly one round whose `Vec<T>` is empty —
    //       i.e. a fully-synthetic round whose downstream
    //       `for g in 0..k_chunk` loop emits all-random alphas. The
    //       payload bytes-per-group are then identical to a real
    //       round's bytes-per-group (DPF gen returns fixed-length
    //       keys).

    /// **P1**: `pad_chunk_rounds_for_presence` always returns at least
    /// one round, regardless of whether the input was empty or
    /// already non-empty. Symbolically explores input lengths
    /// `0..=2`. The bound is small because anything ≥ 0 is enough to
    /// distinguish the empty case from a "nothing to upgrade" case;
    /// 2 also covers the boundary where a single round is already
    /// present (no padding needed).
    #[kani::proof]
    #[kani::unwind(4)]
    fn pad_chunk_rounds_for_presence_emits_at_least_one_round() {
        let n: usize = kani::any();
        kani::assume(n <= 2);
        let mut rounds: Vec<Vec<(u32, usize)>> = Vec::with_capacity(n);
        for _ in 0..n {
            // Inner content is irrelevant to the property; keep empty.
            rounds.push(Vec::new());
        }

        let padded = pad_chunk_rounds_for_presence(rounds);

        assert!(
            !padded.is_empty(),
            "CHUNK Round-Presence Symmetry: pad_chunk_rounds_for_presence \
             must emit ≥1 round so the caller's K_CHUNK-padded loop \
             always runs at least once",
        );
    }

    /// **P2**: when the input is empty (the not-found / whale path),
    /// the output is exactly `[Vec::new()]` — one round whose entries
    /// list is empty, so the caller's `for g in 0..k_chunk` loop
    /// finds no real chunks for any group and falls through to the
    /// random-alpha branch for every group. The wire shape is then
    /// identical to a real round (same K_CHUNK-padded `dpf.gen` calls,
    /// same fixed-length key bytes per group). Anything other than
    /// `[Vec::new()]` would either drop the round (P1 violation) or
    /// inject phantom real entries that change per-group cuckoo
    /// behaviour.
    #[kani::proof]
    #[kani::unwind(4)]
    fn pad_chunk_rounds_for_presence_empty_input_emits_one_empty_round() {
        let rounds: Vec<Vec<(u32, usize)>> = Vec::new();
        let padded = pad_chunk_rounds_for_presence(rounds);
        assert_eq!(padded.len(), 1);
        assert!(
            padded[0].is_empty(),
            "the dummy round must carry zero real entries so every group \
             routes through the random-alpha branch (P2 wire shape)",
        );
    }

    /// **P1 negative**: when the input already has ≥1 round,
    /// padding is a no-op (length preserved). This rules out a
    /// hypothetical regression where padding *replaces* a real plan
    /// with an empty round.
    #[kani::proof]
    #[kani::unwind(4)]
    fn pad_chunk_rounds_for_presence_nonempty_input_is_identity() {
        let n: usize = kani::any();
        kani::assume(n >= 1 && n <= 2);
        let mut rounds: Vec<Vec<(u32, usize)>> = Vec::with_capacity(n);
        for _ in 0..n {
            rounds.push(Vec::new());
        }
        let original_len = rounds.len();
        let padded = pad_chunk_rounds_for_presence(rounds);
        assert_eq!(
            padded.len(),
            original_len,
            "padding must preserve length when input already non-empty",
        );
    }

    // ─── Option B index_max closure: batched PBC plan ────────────────────

    /// Prove the K-padding shape invariant for the BATCHED INDEX alpha
    /// matrix at `k = 4`: regardless of which subset of groups carry
    /// placements vs. dummies, the output has exactly `k` outer entries
    /// with `INDEX_CUCKOO_NUM_HASHES = 2` inner alphas each. This is
    /// the structural prerequisite for the wire-format DPF key matrix
    /// to be byte-identical between batched and single-query rounds —
    /// the server can't tell from request shape whether a round
    /// carries one real query or four.
    #[kani::proof]
    #[kani::unwind(6)]
    fn build_index_alphas_batched_emits_k_groups_two_hashes_each() {
        // 2-bit mask deciding which of the 4 groups carries a placement;
        // covers all 16 (real, dummy) configurations including empty
        // (all-dummy = should-not-happen-in-practice but the helper
        // must still produce the K-padded shape) and full (every
        // group has a placement = adversarial worst-case batch).
        let mask: u8 = kani::any();
        kani::assume(mask < 16);
        let placed_locs: Vec<Option<[u64; INDEX_CUCKOO_NUM_HASHES]>> = (0..4u8)
            .map(|g| {
                if (mask >> g) & 1 == 1 {
                    Some([100 + g as u64, 200 + g as u64])
                } else {
                    None
                }
            })
            .collect();

        let alphas =
            build_index_alphas_batched(/* k */ 4, &placed_locs, /* bins */ 8, || 0u64);

        assert_eq!(alphas.len(), 4);
        for g in 0..4 {
            assert_eq!(alphas[g].len(), INDEX_CUCKOO_NUM_HASHES);
        }
    }

    /// Prove that placed groups carry their `placed_locs[g]` alphas
    /// verbatim (no `% bins` applied). Combined with the shape harness
    /// above, this nails the batched alpha matrix's correctness pointwise:
    /// every placed group reflects the planner's intent; every unplaced
    /// group is a random dummy in `[0, bins)`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn build_index_alphas_batched_placed_groups_use_locs() {
        let raw_g: u8 = kani::any();
        kani::assume(raw_g < 4);
        let g = raw_g as usize;

        let mut placed_locs: Vec<Option<[u64; INDEX_CUCKOO_NUM_HASHES]>> =
            (0..4).map(|_| None).collect();
        placed_locs[g] = Some([7, 11]);

        let alphas =
            build_index_alphas_batched(/* k */ 4, &placed_locs, /* bins */ 8, || 0u64);

        assert_eq!(alphas[g][0], 7);
        assert_eq!(alphas[g][1], 11);
    }

    /// Prove that for unplaced groups the alpha is bounded by `bins`
    /// (the random-dummy branch applies `% bins`). Pinned `bins = 8`
    /// so the modulo math is a constant. Placement of group 0 ensures
    /// the test exercises the unplaced branch on at least one group;
    /// the remaining three groups must all carry dummies < 8.
    #[kani::proof]
    #[kani::unwind(6)]
    fn build_index_alphas_batched_unplaced_groups_bounded_by_bins() {
        let mut placed_locs: Vec<Option<[u64; INDEX_CUCKOO_NUM_HASHES]>> =
            (0..4).map(|_| None).collect();
        placed_locs[0] = Some([0, 0]); // anchor one placement

        // Symbolic random callback; every call returns a fresh symbolic u64.
        let alphas = build_index_alphas_batched(
            /* k */ 4,
            &placed_locs,
            /* bins */ 8,
            || kani::any::<u64>(),
        );

        for g in 1..4 {
            for h in 0..INDEX_CUCKOO_NUM_HASHES {
                assert!(
                    alphas[g][h] < 8,
                    "unplaced group {} hash {}: alpha {} should be < bins=8",
                    g,
                    h,
                    alphas[g][h],
                );
            }
        }
    }
}
