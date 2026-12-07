use super::*;

// ─── Tree-top blob parsing ───────────────────────────────────────────────────

/// Parse the tree-tops blob returned by `REQ_BUCKET_MERKLE_TREE_TOPS`.
///
/// Wire format (matches server `apps/server/src/bin/unified_server/` and
/// the TS parser in `web/src/merkle-verify-bucket.ts`):
///
/// ```text
/// [4B num_trees LE]
/// per tree:
///   [1B cache_from_level]
///   [4B total_nodes LE]       (informational, ignored)
///   [2B arity LE]             (always 8; informational)
///   [1B num_cached_levels]
///   per cached level:
///     [4B num_nodes LE]
///     [num_nodes × 32B hashes]
/// ```
///
/// The server emits K (INDEX) trees followed by K_CHUNK (CHUNK) trees,
/// in that order. Callers slice appropriately: INDEX at `[0..K)`, CHUNK at
/// `[K..K+K_CHUNK)`.
pub fn parse_tree_tops(data: &[u8]) -> PirResult<Vec<TreeTop>> {
    if data.len() < 4 {
        return Err(PirError::Decode("tree-tops blob too short".into()));
    }
    let num_trees = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let max_trees_from_headers = data.len().saturating_sub(4) / 8;
    if num_trees > max_trees_from_headers {
        return Err(PirError::Decode(format!(
            "tree-tops declares {num_trees} trees but only {max_trees_from_headers} headers can fit"
        )));
    }
    let mut off = 4usize;
    let mut out = Vec::with_capacity(num_trees);

    for t in 0..num_trees {
        let header_end = off
            .checked_add(8)
            .ok_or_else(|| PirError::Decode("tree-tops header offset overflow".into()))?;
        if header_end > data.len() {
            return Err(PirError::Decode(format!(
                "tree-tops: truncated header for tree {}",
                t
            )));
        }
        let cache_from_level = data[off] as usize;
        off += 1;
        let _total_nodes = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        off += 4;
        let arity = u16::from_le_bytes(data[off..off + 2].try_into().unwrap());
        off += 2;
        if usize::from(arity) != BUCKET_MERKLE_ARITY {
            return Err(PirError::Decode(format!(
                "tree-tops: tree {t} declares arity {arity}, expected {BUCKET_MERKLE_ARITY}"
            )));
        }
        let num_levels = data[off] as usize;
        off += 1;

        let mut levels = Vec::with_capacity(num_levels);
        for lvl in 0..num_levels {
            let count_end = off
                .checked_add(4)
                .ok_or_else(|| PirError::Decode("tree-tops level-count offset overflow".into()))?;
            if count_end > data.len() {
                return Err(PirError::Decode(format!(
                    "tree-tops: truncated level count for tree {} level {}",
                    t, lvl
                )));
            }
            let n = u32::from_le_bytes(data[off..count_end].try_into().unwrap()) as usize;
            off = count_end;
            let hash_bytes = n
                .checked_mul(32)
                .ok_or_else(|| PirError::Decode("tree-tops hash-byte count overflow".into()))?;
            let hashes_end = off
                .checked_add(hash_bytes)
                .ok_or_else(|| PirError::Decode("tree-tops hash offset overflow".into()))?;
            if hashes_end > data.len() {
                return Err(PirError::Decode(format!(
                    "tree-tops: truncated hashes for tree {} level {}",
                    t, lvl
                )));
            }
            let mut nodes = Vec::with_capacity(n);
            for _ in 0..n {
                let mut h: Hash256 = ZERO_HASH;
                h.copy_from_slice(&data[off..off + 32]);
                nodes.push(h);
                off += 32;
            }
            levels.push(nodes);
        }
        out.push(TreeTop {
            cache_from_level,
            levels,
        });
    }

    if off != data.len() {
        return Err(PirError::Decode(format!(
            "tree-tops: trailing bytes after declared trees: {}",
            data.len() - off
        )));
    }

    Ok(out)
}

// ─── Wire format helpers ────────────────────────────────────────────────────

/// Encode a `REQ_BUCKET_MERKLE_TREE_TOPS` request.
///
/// Wire format:
/// * `db_id == 0`: `[4B len=1][0x34]`
/// * `db_id != 0`: `[4B len=2][0x34][db_id]`
///
/// (Matches the backward-compatible optional-trailing-byte convention used
/// throughout apps/server/src/protocol.rs.)
pub fn encode_tree_tops_request(db_id: u8) -> Vec<u8> {
    let payload: &[u8] = if db_id != 0 {
        &[REQ_BUCKET_MERKLE_TREE_TOPS, db_id]
    } else {
        &[REQ_BUCKET_MERKLE_TREE_TOPS]
    };
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Encode a `REQ_BUCKET_MERKLE_SIB_BATCH` (0x33) request.
///
/// Wire layout — see `apps/server/src/protocol.rs::encode_batch_query`:
///
/// ```text
/// [4B total_len LE]
/// [1B variant = 0x33]
/// [2B round_id LE]
/// [1B num_groups]
/// [1B keys_per_group = 1]
/// per group:
///   [2B key_len LE][key_bytes]
/// [1B db_id]                 (omitted when db_id == 0)
/// ```
pub fn encode_sibling_batch(db_id: u8, round_id: u16, keys_per_group: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(REQ_BUCKET_MERKLE_SIB_BATCH);
    payload.extend_from_slice(&round_id.to_le_bytes());
    payload.push(keys_per_group.len() as u8);
    payload.push(1u8); // 1 DPF key per group (flat table)
    for key in keys_per_group {
        payload.extend_from_slice(&(key.len() as u16).to_le_bytes());
        payload.extend_from_slice(key);
    }
    if db_id != 0 {
        payload.push(db_id);
    }

    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&payload);
    buf
}

/// Decoded sibling-batch response: `[group][key_idx] = result_bytes`.
pub(super) type SiblingResults = Vec<Vec<Vec<u8>>>;

/// Decode a `RESP_BUCKET_MERKLE_SIB_BATCH` (0x33) response.
///
/// Input is the payload AFTER the 4-byte length prefix (raw message body).
#[cfg(test)]
pub fn decode_sibling_batch(data: &[u8]) -> PirResult<SiblingResults> {
    decode_sibling_batch_body(data, None, None, "bucket Merkle sibling")
}

pub(super) fn decode_sibling_batch_body(
    data: &[u8],
    expected_round_id: Option<u16>,
    expected_groups: Option<usize>,
    context: &str,
) -> PirResult<SiblingResults> {
    if data.is_empty() {
        return Err(PirError::Decode(format!(
            "{context}: empty sibling response"
        )));
    }
    if let Some(message) = decode_error_response_message(data, context)? {
        // A canonical server error in the middle of the proof walk means the
        // server did not provide the evidence required to verify the result.
        return Err(PirError::MerkleVerificationFailed(format!(
            "{context}: {message}"
        )));
    }
    if data[0] != RESP_BUCKET_MERKLE_SIB_BATCH {
        return Err(PirError::UnexpectedResponse {
            expected: "RESP_BUCKET_MERKLE_SIB_BATCH",
            actual: format!("{context}: 0x{:02x}", data[0]),
        });
    }
    // Skip variant byte; body matches apps/server/src/protocol.rs::decode_batch_result.
    let body = &data[1..];
    if body.len() < 4 {
        return Err(PirError::Decode("sibling batch body too short".into()));
    }
    let mut pos = 0;
    let round_id = u16::from_le_bytes(body[pos..pos + 2].try_into().unwrap());
    pos += 2;
    if let Some(expected) = expected_round_id {
        if round_id != expected {
            return Err(PirError::Protocol(format!(
                "{context}: sibling round_id mismatch: expected {expected}, got {round_id}"
            )));
        }
    }
    let num_groups = body[pos] as usize;
    pos += 1;
    if let Some(expected) = expected_groups {
        if num_groups != expected {
            return Err(PirError::Protocol(format!(
                "{context}: sibling group count mismatch: expected {expected}, got {num_groups}"
            )));
        }
    }
    let results_per_group = body[pos] as usize;
    pos += 1;
    if results_per_group != 1 {
        return Err(PirError::Protocol(format!(
            "{context}: expected exactly one sibling result per group, got {results_per_group}"
        )));
    }
    let mut results = Vec::with_capacity(num_groups);
    for g in 0..num_groups {
        let mut group = Vec::with_capacity(results_per_group);
        for k in 0..results_per_group {
            let length_end = pos.checked_add(2).ok_or_else(|| {
                PirError::Decode(format!("{context}: sibling result length overflow"))
            })?;
            if length_end > body.len() {
                return Err(PirError::Decode(format!(
                    "{context}: truncated length for group {} key {}",
                    g, k
                )));
            }
            let len = u16::from_le_bytes(body[pos..length_end].try_into().unwrap()) as usize;
            pos = length_end;
            let result_end = pos.checked_add(len).ok_or_else(|| {
                PirError::Decode(format!("{context}: sibling result data overflow"))
            })?;
            if result_end > body.len() {
                return Err(PirError::Decode(format!(
                    "{context}: truncated data for group {} key {}",
                    g, k
                )));
            }
            group.push(body[pos..result_end].to_vec());
            pos = result_end;
        }
        results.push(group);
    }
    if pos != body.len() {
        return Err(PirError::Decode(format!(
            "{context}: trailing bytes after sibling response: {}",
            body.len() - pos
        )));
    }
    Ok(results)
}

pub(super) fn decode_sibling_batch_frame(
    frame: &[u8],
    expected_round_id: u16,
    expected_groups: usize,
    context: &str,
) -> PirResult<SiblingResults> {
    if frame.len() < 4 {
        return Err(PirError::Decode(format!(
            "{context}: sibling response missing length prefix"
        )));
    }
    let body_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    let expected_frame_len = 4usize
        .checked_add(body_len)
        .ok_or_else(|| PirError::Decode(format!("{context}: response length overflow")))?;
    if frame.len() != expected_frame_len {
        return Err(PirError::Decode(format!(
            "{context}: response length mismatch: prefix declares {body_len} body bytes, frame has {}",
            frame.len().saturating_sub(4)
        )));
    }
    decode_sibling_batch_body(
        &frame[4..],
        Some(expected_round_id),
        Some(expected_groups),
        context,
    )
}

// ─── Fetch tree-tops ─────────────────────────────────────────────────────────

/// Fetch and parse the tree-tops blob from server 0.
///
/// Returns all trees concatenated: indices `[0..K)` are INDEX trees,
/// `[K..K+K_CHUNK)` are CHUNK trees (matching web client layout).
///
/// The blob — including the per-group roots the verifier later uses as its
/// comparison anchor — is server-supplied and is not cross-checked against
/// the attested `manifest_roots`; see the module-level trust-model note.
///
/// Takes `&mut dyn PirTransport` so tests can drive this against a mock
/// transport, and a future WASM build can plug in a `web-sys::WebSocket`
/// impl without changing this call site.
pub async fn fetch_tree_tops(
    conn0: &mut dyn PirTransport,
    db_id: u8,
    leakage_recorder: Option<&Arc<dyn LeakageRecorder>>,
    leakage_backend: &'static str,
    leakage_server_id: u8,
) -> PirResult<Vec<TreeTop>> {
    let req = encode_tree_tops_request(db_id);
    let request_bytes = req.len() as u64;
    conn0.send(req).await?;
    let raw = conn0.recv().await?;
    if let Some(rec) = leakage_recorder {
        rec.record_round(
            leakage_backend,
            RoundProfile {
                kind: RoundKind::MerkleTreeTops,
                server_id: leakage_server_id,
                db_id: Some(db_id),
                request_bytes,
                response_bytes: raw.len() as u64,
                items: Vec::new(),
            },
        );
    }
    decode_tree_tops_response(&raw)
}

/// Decode one complete `[4B len][0x34][tree-top blob]` response record.
pub(super) fn decode_tree_tops_response(frame: &[u8]) -> PirResult<Vec<TreeTop>> {
    // Independently validate the record even though the built-in transport
    // normally frames it.
    if frame.len() < 4 {
        return Err(PirError::Decode(
            "tree-tops response missing length prefix".into(),
        ));
    }
    let body_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    let expected_len = 4usize
        .checked_add(body_len)
        .ok_or_else(|| PirError::Decode("tree-tops response length overflow".into()))?;
    if frame.len() != expected_len {
        return Err(PirError::Decode(format!(
            "tree-tops response length mismatch: prefix declares {body_len} body bytes, frame has {}",
            frame.len().saturating_sub(4)
        )));
    }
    let body = &frame[4..];
    if body.is_empty() {
        return Err(PirError::Decode("empty tree-tops response body".into()));
    }
    if let Some(message) = decode_error_response_message(body, "bucket Merkle tree-tops response")?
    {
        // Catalog advertised `has_bucket_merkle = true` but the server
        // rejects the tree-tops request — that's a skew between what
        // the catalog claims and what the server actually implements.
        return Err(PirError::ProtocolSkew {
            expected: "bucket_merkle support (per catalog has_bucket_merkle=true)".into(),
            actual: format!("RESP_ERROR from REQ_BUCKET_MERKLE_TREE_TOPS: {message}"),
        });
    }
    let variant = body[0];
    if variant != RESP_BUCKET_MERKLE_TREE_TOPS {
        return Err(PirError::UnexpectedResponse {
            expected: "RESP_BUCKET_MERKLE_TREE_TOPS",
            actual: format!("0x{:02x}", variant),
        });
    }
    parse_tree_tops(&body[1..])
}
