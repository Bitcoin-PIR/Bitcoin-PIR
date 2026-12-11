use super::*;

// ─── Wire protocol constants ────────────────────────────────────────────────

pub(crate) const REQ_HARMONY_HINTS: u8 = 0x41;
pub(crate) const RESP_HARMONY_HINTS: u8 = 0x41;

/// V2: server generates the PRP key. Request variant.
pub(crate) const REQ_HARMONY_HINTS_V2: u8 = 0x44;
/// V2: key preamble response variant.
pub(crate) const RESP_HARMONY_HINTS_KEY: u8 = 0x44;
/// V3: server generates an AES-256 PRP key. Request and preamble variant.
pub(crate) const REQ_HARMONY_HINTS_V3: u8 = 0x47;
pub(crate) const RESP_HARMONY_HINTS_KEY_V3: u8 = 0x47;
pub(crate) const REQ_HARMONY_HINTS_V3_HALF: u8 = 0x48;
/// On-demand 256-bit hint request (client sends 32-byte key).
pub(crate) const REQ_HARMONY_HINTS_256: u8 = 0x49;
pub(crate) const V2_HINT_POOL_UNAVAILABLE: &str = "V2 hint pool temporarily empty/unavailable";
pub(crate) const V3_HINT_POOL_UNAVAILABLE: &str = "V3 hint pool temporarily empty/unavailable";
#[cfg(not(test))]
pub(crate) const V2_HALF_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
#[cfg(test)]
pub(crate) const V2_HALF_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

pub(crate) const fn prp_backend_is_256(backend: u8) -> bool {
    matches!(backend, PRP_HMR12_256 | PRP_FASTPRP_256)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum V2HintFetchOutcome {
    Loaded,
    PoolUnavailable,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum V2KeyPreambleOutcome {
    Key { prp_backend: u8, prp_key: [u8; 16] },
    PoolUnavailable,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum V3KeyPreambleOutcome {
    Key { prp_backend: u8, prp_key: [u8; 32] },
    PoolUnavailable,
}

pub(crate) enum PoolKeyPreambleOutcome {
    Key { prp_backend: u8, prp_key: Vec<u8> },
    PoolUnavailable,
}

pub(crate) fn v2_record_body<'a>(frame: &'a [u8], label: &str) -> PirResult<&'a [u8]> {
    if frame.len() < 4 {
        return Err(PirError::Protocol(format!(
            "{}: truncated record length prefix",
            label
        )));
    }
    let declared = u32::from_le_bytes(frame[..4].try_into().expect("length checked")) as usize;
    let actual = frame.len() - 4;
    if declared != actual {
        return Err(PirError::Protocol(format!(
            "{}: record length mismatch (declared {}, actual {})",
            label, declared, actual
        )));
    }
    Ok(&frame[4..])
}

#[cfg(test)]
pub(crate) fn parse_v2_key_preamble(
    frame: &[u8],
    expected_total_groups: u8,
    label: &str,
) -> PirResult<V2KeyPreambleOutcome> {
    match parse_pool_key_preamble(frame, false, expected_total_groups, label)? {
        PoolKeyPreambleOutcome::PoolUnavailable => Ok(V2KeyPreambleOutcome::PoolUnavailable),
        PoolKeyPreambleOutcome::Key {
            prp_backend,
            prp_key,
        } => {
            let mut key = [0u8; 16];
            key.copy_from_slice(&prp_key);
            Ok(V2KeyPreambleOutcome::Key {
                prp_backend,
                prp_key: key,
            })
        }
    }
}

#[cfg(test)]
pub(crate) fn parse_v3_key_preamble(
    frame: &[u8],
    expected_total_groups: u8,
    label: &str,
) -> PirResult<V3KeyPreambleOutcome> {
    match parse_pool_key_preamble(frame, true, expected_total_groups, label)? {
        PoolKeyPreambleOutcome::PoolUnavailable => Ok(V3KeyPreambleOutcome::PoolUnavailable),
        PoolKeyPreambleOutcome::Key {
            prp_backend,
            prp_key,
        } => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&prp_key);
            Ok(V3KeyPreambleOutcome::Key {
                prp_backend,
                prp_key: key,
            })
        }
    }
}

pub(crate) fn parse_pool_key_preamble(
    frame: &[u8],
    is_v3: bool,
    expected_total_groups: u8,
    label: &str,
) -> PirResult<PoolKeyPreambleOutcome> {
    let body = v2_record_body(frame, label)?;
    let first = body
        .first()
        .copied()
        .ok_or_else(|| PirError::Protocol(format!("{}: empty response", label)))?;
    if first == RESP_ERROR {
        let reason =
            decode_error_response_message(body, label)?.expect("RESP_ERROR discriminator checked");
        return if is_pool_unavailable_message(reason, is_v3) {
            Ok(PoolKeyPreambleOutcome::PoolUnavailable)
        } else {
            Err(PirError::ServerError(format!("{label}: {reason}")))
        };
    }
    let (expected_opcode, expected_key_len) = if is_v3 {
        (RESP_HARMONY_HINTS_KEY_V3, 32usize)
    } else {
        (RESP_HARMONY_HINTS_KEY, 16usize)
    };
    let expected_body_len = 4 + expected_key_len;
    if first != expected_opcode {
        return Err(PirError::Protocol(format!(
            "{}: expected key preamble (0x{:02x}), got 0x{:02x}",
            label, expected_opcode, first,
        )));
    }
    if body.len() != expected_body_len {
        return Err(PirError::Protocol(format!(
            "{}: key preamble has {} bytes, expected {}",
            label,
            body.len(),
            expected_body_len,
        )));
    }
    let prp_backend = body[1];
    if prp_backend_is_256(prp_backend) != is_v3 {
        return Err(PirError::Protocol(format!(
            "{}: key preamble backend {} disagrees with {} key length",
            label, prp_backend, expected_key_len,
        )));
    }
    if body[2] != 0xFF {
        return Err(PirError::Protocol(format!(
            "{}: key preamble level is 0x{:02x}, expected 0xff",
            label, body[2]
        )));
    }
    if body[3] != expected_total_groups {
        return Err(PirError::Protocol(format!(
            "{}: key preamble declares {} groups, expected {}",
            label, body[3], expected_total_groups
        )));
    }
    Ok(PoolKeyPreambleOutcome::Key {
        prp_backend,
        prp_key: body[4..4 + expected_key_len].to_vec(),
    })
}

pub(crate) fn is_pool_unavailable_message(message: &str, is_v3: bool) -> bool {
    if is_v3 {
        message == V3_HINT_POOL_UNAVAILABLE
    } else {
        message == V2_HINT_POOL_UNAVAILABLE
    }
}

pub(crate) fn encode_on_demand_hint_request(
    master_prp_key: &[u8],
    prp_backend: u8,
    level: u8,
    num_groups: u8,
    db_id: u8,
) -> PirResult<Vec<u8>> {
    let is_256 = prp_backend_is_256(prp_backend);
    let expected_len = if is_256 { 32 } else { 16 };
    if master_prp_key.len() < expected_len {
        return Err(PirError::InvalidState(format!(
            "PRP backend {} requires at least {}-byte key, got {}",
            prp_backend,
            expected_len,
            master_prp_key.len()
        )));
    }
    let mut payload = Vec::with_capacity(expected_len + 1 + 1 + 1 + num_groups as usize + 1);
    payload.extend_from_slice(&master_prp_key[..expected_len]);
    payload.push(prp_backend);
    payload.push(level);
    payload.push(num_groups);
    for g in 0..num_groups {
        payload.push(g);
    }
    if db_id != 0 {
        payload.push(db_id);
    }
    let opcode = if is_256 {
        REQ_HARMONY_HINTS_256
    } else {
        REQ_HARMONY_HINTS
    };
    Ok(encode_request(opcode, &payload))
}

pub(crate) fn validate_v2_terminal(frame: &[u8], label: &str) -> PirResult<()> {
    let body = v2_record_body(frame, label)?;
    reject_error_response(body, label)?;
    if body != [RESP_HARMONY_HINTS, 0xFF] {
        return Err(PirError::Protocol(format!(
            "{}: invalid terminal sentinel (expected [0x{:02x}, 0xff], got {:02x?})",
            label, RESP_HARMONY_HINTS, body
        )));
    }
    Ok(())
}

/// The V2 hint pool serves the default database (db_id 0); other databases
/// fetch hints through the legacy V1 path.
pub(crate) fn should_use_v2_hint_pool(use_v2_protocol: bool, db_id: u8) -> bool {
    use_v2_protocol && db_id == 0
}

#[cfg(test)]
pub(crate) fn is_v2_hint_pool_unavailable_message(message: &str) -> bool {
    is_pool_unavailable_message(message, false)
}

/// V2 half-stream hint request — pairs with `REQ_HARMONY_HINTS_V2` but
/// splits the response into INDEX-only (side=0) or CHUNK-only (side=1)
/// halves. Two parallel requests carrying the same 16-byte session
/// token are matched server-side to the same pool entry, so both halves
/// expose the same PRP key. See
/// [`HarmonyClient::ensure_groups_ready_v2_half`] for the client-side
/// parallel fetch path.
pub(crate) const REQ_HARMONY_HINTS_V2_HALF: u8 = 0x46;

pub(crate) const REQ_HARMONY_BATCH_QUERY: u8 = 0x43;
pub(crate) const RESP_HARMONY_BATCH_QUERY: u8 = 0x43;

// `REQ_GET_DB_CATALOG` / `RESP_DB_CATALOG` / `RESP_ERROR` come from
// `crate::protocol` — shared with `DpfClient` and `OnionClient`.

// PRP_ALF (= 2) was removed 2026-05-12: ALF panicked on domain<65536
// (sibling Merkle tables hit this), causing pir-vpsbg crash loops.

pub(crate) fn new_harmony_group(
    n: u32,
    w: u32,
    t: u32,
    master_key: &[u8],
    group_id: u32,
    backend: u8,
) -> harmonypir::remote::Result<HarmonyGroup> {
    HarmonyGroup::new_with_backend(
        n,
        w,
        t,
        master_key,
        group_id,
        PrpBackend::try_from(backend)?,
    )
}

pub(crate) fn serialize_harmony_group(group: &HarmonyGroup) -> PirResult<Vec<u8>> {
    group
        .serialize_legacy_state()
        .map_err(|error| PirError::BackendState(format!("serialize HarmonyPIR group: {error}")))
}

/// Which group-map `fetch_and_load_hints_into` should write into.
///
/// Keeps the hint-loading plumbing single-purpose — the caller supplies
/// both the wire `level` byte and the matching local destination.
#[derive(Copy, Clone, Debug)]
pub(crate) enum HintTarget {
    /// Main INDEX groups keyed by `group_id` (0..index_k).
    Index,
    /// Main CHUNK groups keyed by `group_id` (0..chunk_k).
    Chunk,
    /// Bucket-Merkle INDEX sibling groups at `sib_level` L (0..).
    IndexSib(usize),
    /// Bucket-Merkle CHUNK sibling groups at `sib_level` L (0..).
    ChunkSib(usize),
}

// ─── Wire protocol helpers ──────────────────────────────────────────────────

pub(crate) struct BatchItem {
    pub(crate) group_id: u8,
    pub(crate) indices: Vec<u32>,
}

/// Wire format (matches `runtime::protocol::HarmonyBatchQuery::encode()`):
///
/// ```text
/// [4B msg_len LE]
/// [1B 0x43]
/// [1B level]
/// [2B round_id LE]
/// [2B num_groups LE]
/// [1B sub_queries_per_group = 1]
/// per group:
///   [1B group_id]
///   [4B count LE]
///   [count × 4B u32 LE]
/// [optional 1B db_id if db_id != 0]
/// ```
pub(crate) fn encode_batch_query(
    level: u8,
    round_id: u16,
    db_id: u8,
    items: &[BatchItem],
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(level);
    payload.extend_from_slice(&round_id.to_le_bytes());
    payload.extend_from_slice(&(items.len() as u16).to_le_bytes());
    payload.push(1u8); // sub_queries_per_group

    for item in items {
        payload.push(item.group_id);
        payload.extend_from_slice(&(item.indices.len() as u32).to_le_bytes());
        for idx in &item.indices {
            payload.extend_from_slice(&idx.to_le_bytes());
        }
    }

    if db_id != 0 {
        payload.push(db_id);
    }

    encode_request(REQ_HARMONY_BATCH_QUERY, &payload)
}

/// Decode a `HarmonyBatchResult` response body after `roundtrip()` has
/// stripped the 4-byte record length. Returns a `group_id -> result` map.
///
/// Wire format:
/// ```text
/// [1B 0x43]
/// [1B level]
/// [2B round_id LE]
/// [2B num_groups LE]
/// [1B sub_results_per_group]
/// per group:
///   [1B group_id]
///   per sub-result:
///     [4B data_len LE]
///     [data_len bytes]
/// ```
pub(crate) fn decode_batch_response_body(
    body: &[u8],
    expected_level: u8,
    expected_round_id: u16,
    expected_groups: usize,
    context: &str,
) -> PirResult<HashMap<u8, Vec<u8>>> {
    if body.is_empty() {
        return Err(PirError::Decode(format!("{context}: empty batch response")));
    }
    reject_error_response(body, context)?;
    if body[0] != RESP_HARMONY_BATCH_QUERY {
        return Err(PirError::UnexpectedResponse {
            expected: "RESP_HARMONY_BATCH_QUERY",
            actual: format!("0x{:02x}", body[0]),
        });
    }
    if body.len() < 7 {
        return Err(PirError::Decode(format!(
            "{context}: batch response header truncated"
        )));
    }
    let mut pos = 1;
    let level = body[pos];
    pos += 1;
    if level != expected_level {
        return Err(PirError::Protocol(format!(
            "{context}: batch response level mismatch: expected {expected_level}, got {level}"
        )));
    }
    let round_id = u16::from_le_bytes(body[pos..pos + 2].try_into().unwrap());
    pos += 2;
    if round_id != expected_round_id {
        return Err(PirError::Protocol(format!(
            "{context}: batch response round_id mismatch: expected {expected_round_id}, got {round_id}"
        )));
    }
    let num_groups = u16::from_le_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    if num_groups != expected_groups {
        return Err(PirError::Protocol(format!(
            "{context}: batch response group count mismatch: expected {expected_groups}, got {num_groups}"
        )));
    }
    let sub_per_group = body[pos] as usize;
    pos += 1;
    if sub_per_group != 1 {
        return Err(PirError::Protocol(format!(
            "{context}: expected exactly one sub-result per group, got {sub_per_group}"
        )));
    }

    let mut out: HashMap<u8, Vec<u8>> = HashMap::with_capacity(num_groups);

    for _ in 0..num_groups {
        if pos >= body.len() {
            return Err(PirError::Decode(format!("{context}: group id truncated")));
        }
        let gid = body[pos];
        pos += 1;
        if usize::from(gid) >= expected_groups {
            return Err(PirError::Protocol(format!(
                "{context}: out-of-range group id {gid} for {expected_groups} groups"
            )));
        }
        if out.contains_key(&gid) {
            return Err(PirError::Protocol(format!(
                "{context}: duplicate group id {gid}"
            )));
        }

        let mut first_sub: Option<Vec<u8>> = None;
        for s in 0..sub_per_group {
            let length_end = pos.checked_add(4).ok_or_else(|| {
                PirError::Decode(format!("{context}: sub-result length overflow"))
            })?;
            if length_end > body.len() {
                return Err(PirError::Decode(format!(
                    "{context}: sub-result length truncated"
                )));
            }
            let dlen = u32::from_le_bytes(body[pos..length_end].try_into().unwrap()) as usize;
            pos = length_end;
            let data_end = pos.checked_add(dlen).ok_or_else(|| {
                PirError::Decode(format!("{context}: sub-result data length overflow"))
            })?;
            if data_end > body.len() {
                return Err(PirError::Decode(format!(
                    "{context}: sub-result data truncated"
                )));
            }
            if s == 0 {
                first_sub = Some(body[pos..data_end].to_vec());
            }
            pos = data_end;
        }

        if let Some(d) = first_sub {
            out.insert(gid, d);
        }
    }

    if pos != body.len() {
        return Err(PirError::Decode(format!(
            "{context}: trailing bytes after batch response: {}",
            body.len() - pos
        )));
    }

    Ok(out)
}

/// Decode a full `recv()` record, independently validating its outer length.
pub(crate) fn decode_batch_response_frame(
    frame: &[u8],
    expected_level: u8,
    expected_round_id: u16,
    expected_groups: usize,
    context: &str,
) -> PirResult<HashMap<u8, Vec<u8>>> {
    if frame.len() < 4 {
        return Err(PirError::Decode(format!(
            "{context}: truncated batch response length prefix"
        )));
    }
    let body_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    let expected_len = 4usize
        .checked_add(body_len)
        .ok_or_else(|| PirError::Decode(format!("{context}: response length overflow")))?;
    if frame.len() != expected_len {
        return Err(PirError::Decode(format!(
            "{context}: response length mismatch: prefix declares {body_len} body bytes, frame has {}",
            frame.len().saturating_sub(4)
        )));
    }
    decode_batch_response_body(
        &frame[4..],
        expected_level,
        expected_round_id,
        expected_groups,
        context,
    )
}

pub(crate) fn bytes_to_u32_vec(data: &[u8]) -> PirResult<Vec<u32>> {
    if data.len() % 4 != 0 {
        return Err(PirError::Encode(format!(
            "request index bytes not a multiple of 4 (got {})",
            data.len()
        )));
    }
    Ok(data
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect())
}

// ─── PIR helpers ────────────────────────────────────────────────────────────

/// Scan the XOR-recovered INDEX bin for an entry matching `expected_tag`.
/// Returns `(start_chunk_id, num_chunks)` if found. A tag or a slot of another
/// width is an error, not "not found", and so are two matching slots that
/// point to different chunks ([`PirError::ambiguous_index_entry`]).
pub(crate) fn find_entry_in_index_result(
    result: &[u8],
    expected_tag: &[u8],
    slot_size: usize,
) -> PirResult<Option<(u32, u8)>> {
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
            let entry = (start_chunk_id, result[start_at + 4]);
            if found.is_some_and(|first| first != entry) {
                return Err(PirError::ambiguous_index_entry());
            }
            found = Some(entry);
        }
    }
    Ok(found)
}

/// Scan a CHUNK bin for the slot whose chunk_id matches `chunk_id`.
pub(crate) fn find_chunk_in_result(result: &[u8], chunk_id: u32) -> Option<&[u8]> {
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

/// Decode concatenated UTXO chunk bytes into a `Vec<UtxoEntry>`.
/// Decode UTXO entries from assembled chunk bytes.
///
/// Wire format (matches the build pipeline at
/// `tools/db-builder/src/build_utxo_chunks.rs::serialize_group_sorted` and the
/// reference decoder at `pir_core::codec::parse_utxo_data`):
///
///   `[varint num_utxos][per entry: 32B txid | varint vout | varint amount]`
///
/// Padding bytes after the last entry (the assembled chunk_data is a
/// `N * CHUNK_SIZE`-byte buffer; the encoded entries usually don't fill
/// it exactly) are ignored.
///
/// **Bug history (2026-05-13).** The old in-file decoder here (and in
/// `dpf.rs`) assumed fixed 40-byte slots — `[32B txid | 4B vout LE |
/// 4B amount LE]` — which silently produced garbage `vout` / `amount`
/// values from byte ranges that actually held the varint stream's
/// continuation bytes. OnionPIR's decoder (`onion.rs:1892`) and
/// `pir_core::codec::parse_utxo_data` were always correct; the
/// regression only affected DPF + HarmonyPIR.
///
/// The chunk bytes are server-controlled and decoded *before* Merkle
/// verification, so a malformed varint is a `PirError::Decode`, never a
/// panic (C2, docs/history/CODE_REVIEW_2026-06.md).
pub(crate) fn decode_utxo_entries(data: &[u8]) -> PirResult<Vec<UtxoEntry>> {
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
