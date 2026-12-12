use super::*;

// ─── INDEX-level scan result ────────────────────────────────────────────────

#[cfg(feature = "onion")]
#[derive(Clone, Debug)]
pub(super) struct IndexResult {
    pub(super) entry_id: u32,
    pub(super) byte_offset: u16,
    pub(super) num_entries: u8,
}

/// What the INDEX level returns: per script the slot it matched, the Merkle
/// trace of every probed bin, and per script whether its probed bins hold
/// its tag with two different entries (`tag_matches`).
#[cfg(feature = "onion")]
pub(super) type IndexLevelOutput = (Vec<Option<IndexResult>>, Vec<IndexBinMerkle>, Vec<bool>);

/// Per-group INDEX Merkle trace entry.
///
/// Emitted for **every** probed cuckoo bin so the INDEX leaf count is uniform
/// across found / not-found / whale — see CLAUDE.md's
/// "Merkle INDEX Item-Count Symmetry" invariant. One of these is pushed per
/// INDEX bin we inspect.
///
/// Keyed by `(pbc_group, bin)` for the Phase-3 per-group OnionPIR Merkle: the
/// PBC group selects the per-group tree, `bin` is the leaf index within it.
#[cfg(feature = "onion")]
#[derive(Clone, Debug)]
pub(super) struct IndexBinMerkle {
    /// Back-reference to which scripthash (query index) this bin belongs to.
    pub(super) sh_idx: usize,
    /// PBC group index (`0..index_k`) — selects the per-group INDEX tree.
    pub(super) pbc_group: usize,
    /// Cuckoo bin within the group = leaf index in that group's per-group tree.
    pub(super) bin: u32,
    /// `SHA256(decrypted_bin)` — OnionPIR's no-prefix leaf hash (§2e). For a
    /// DB V3 bin, `onion_merkle_v3::index_leaf_hash` of its payload.
    pub(super) bin_hash: Hash256,
    /// DB V3: the Merkle path the bin carried after its payload. Empty for
    /// DB V2.
    pub(super) path: Vec<u8>,
}

/// Bytes of a decrypted bin of `bin_len` bytes that hold slots or packed
/// data: all of it in DB V2, all but the trailing Merkle path in DB V3.
#[cfg(feature = "onion")]
pub(super) fn onion_payload_len(db_info: &DatabaseInfo, bin_len: usize) -> PirResult<usize> {
    if db_info.schema_version() != 3 {
        return Ok(bin_len);
    }
    pir_core::onion_merkle_v3::payload_bytes(bin_len).ok_or_else(|| {
        PirError::Protocol(format!(
            "a {bin_len}-byte Onion bin has no room for the DB V3 Merkle path"
        ))
    })
}

/// `num_entries` byte the OnionPIR builder writes for a whale (more than
/// 100 UTXOs, excluded from the CHUNK level), with `entry_id = 0` and
/// `byte_offset = 0` (`tools/db-builder/src/gen_1_onion.rs`). A real group
/// spans at most a few packed entries, so the value is unambiguous.
#[cfg(feature = "onion")]
pub(super) const ONION_WHALE_NUM_ENTRIES: u8 = 0x40;

/// Scan a decrypted INDEX bin (slots_per_bin × slot_size bytes) for a tag.
/// OnionPIR slot layout: `tag(8) | entry_id(4) | byte_offset(2) | num_entries(1)`.
/// A whale slot comes back with `num_entries = 0`, the whale case everywhere
/// else in the client.
#[cfg(feature = "onion")]
#[allow(dead_code)]
pub(super) fn scan_index_bin(
    entry_bytes: &[u8],
    tag: u64,
    slots_per_bin: usize,
    slot_size: usize,
) -> PirResult<Option<IndexResult>> {
    scan_index_bin_with_layout(entry_bytes, &tag.to_le_bytes(), slots_per_bin, slot_size)
}

#[cfg(feature = "onion")]
pub(super) fn scan_index_bin_with_layout(
    entry_bytes: &[u8],
    tag: &[u8],
    slots_per_bin: usize,
    slot_size: usize,
) -> PirResult<Option<IndexResult>> {
    // A tag and a slot size of different schemas is an error, not "not found".
    if tag.len() != 8 || slot_size != tag.len() + 7 {
        return Err(PirError::InvalidState(format!(
            "Onion INDEX slot size {slot_size} does not match a {}-byte tag",
            tag.len()
        )));
    }
    for slot in 0..slots_per_bin {
        let off = slot * slot_size;
        if off + slot_size > entry_bytes.len() {
            break;
        }
        if entry_bytes[off..off + tag.len()] == *tag && tag.iter().any(|&b| b != 0) {
            let entry_id_at = off + tag.len();
            let entry_id = u32::from_le_bytes(
                entry_bytes[entry_id_at..entry_id_at + 4]
                    .try_into()
                    .unwrap(),
            );
            let byte_offset = u16::from_le_bytes(
                entry_bytes[entry_id_at + 4..entry_id_at + 6]
                    .try_into()
                    .unwrap(),
            );
            let num_entries = match entry_bytes[entry_id_at + 6] {
                ONION_WHALE_NUM_ENTRIES => 0,
                n => n,
            };
            return Ok(Some(IndexResult {
                entry_id,
                byte_offset,
                num_entries,
            }));
        }
    }
    Ok(None)
}

/// Stitch raw entry bytes into a single UTXO data blob starting at byte_offset.
#[cfg(feature = "onion")]
pub(super) fn assemble_entry_bytes(
    ir: &IndexResult,
    chunk_data: &HashMap<u32, Vec<u8>>,
    db_id: u8,
) -> PirResult<Vec<u8>> {
    // OnionPIRv2 port (commit 5): capacity hint derived from runtime
    // params instead of the pre-port `PACKED_ENTRY_SIZE = 3840` constant.
    let mut out = Vec::with_capacity(ir.num_entries as usize * packed_entry_size());
    for i in 0..ir.num_entries as u32 {
        let eid = ir.entry_id + i;
        let entry = chunk_data.get(&eid).ok_or_else(|| {
            PirError::InvalidState(format!(
                "missing decrypted entry_id {} (db_id={})",
                eid, db_id
            ))
        })?;
        if i == 0 {
            let start = ir.byte_offset as usize;
            if start > entry.len() {
                return Err(PirError::Protocol(format!(
                    "byte_offset {} exceeds entry size {}",
                    start,
                    entry.len()
                )));
            }
            out.extend_from_slice(&entry[start..]);
        } else {
            out.extend_from_slice(entry);
        }
    }
    Ok(out)
}

/// Decode UTXO entries from assembled entry bytes (varint-encoded).
///
/// Layout: `varint(num_utxos) | [txid(32) | varint(vout) | varint(amount)] * N`.
///
/// The entry bytes are server-controlled and decoded *before* Merkle
/// verification, so a malformed varint is a `PirError::Decode`, never a
/// panic (C2, docs/history/CODE_REVIEW_2026-06.md).
#[cfg(feature = "onion")]
pub(super) fn decode_utxo_entries(data: &[u8]) -> PirResult<Vec<UtxoEntry>> {
    let mut entries = Vec::new();
    if data.is_empty() {
        return Ok(entries);
    }
    let mut pos = 0;
    let (num_utxos, vr) = pir_core::codec::try_read_varint(&data[pos..])
        .map_err(|e| PirError::Decode(format!("UTXO count varint: {}", e)))?;
    pos += vr;

    for _ in 0..num_utxos {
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

// ─── Client-side CHUNK cuckoo (6-hash, slots_per_bin=1) ─────────────────────

#[cfg(feature = "onion")]
/// The CHUNK cuckoo keys of `group_id`, from the database's chunk master
/// seed (chain-derived for anchored builds, the legacy constant before).
pub(super) fn chunk_derive_keys(
    master_seed: u64,
    group_id: usize,
) -> [u64; CHUNK_CUCKOO_NUM_HASHES] {
    let mut keys = [0u64; CHUNK_CUCKOO_NUM_HASHES];
    for (h, k) in keys.iter_mut().enumerate() {
        *k = pir_core::hash::derive_cuckoo_key(master_seed, group_id, h);
    }
    keys
}

#[cfg(feature = "onion")]
#[inline]
pub(super) fn chunk_cuckoo_hash(entry_id: u32, key: u64, num_bins: usize) -> usize {
    (pir_core::hash::splitmix64((entry_id as u64) ^ key) % num_bins as u64) as usize
}

#[cfg(feature = "onion")]
pub(super) fn build_chunk_reverse_index(total_entries: usize, k_chunk: usize) -> Vec<Vec<u32>> {
    let mut index: Vec<Vec<u32>> = (0..k_chunk).map(|_| Vec::new()).collect();
    for eid in 0..total_entries as u32 {
        let groups = pir_core::hash::derive_int_groups_3(eid, k_chunk);
        for &g in &groups {
            index[g].push(eid);
        }
    }
    index
}

#[cfg(feature = "onion")]
pub(super) fn build_chunk_cuckoo_for_group(
    master_seed: u64,
    group_id: usize,
    reverse_index: &[Vec<u32>],
    bins_per_table: usize,
) -> Vec<u32> {
    let entries = &reverse_index[group_id];
    let keys = chunk_derive_keys(master_seed, group_id);
    let mut table = vec![EMPTY; bins_per_table];

    for &entry_id in entries {
        // Try primary placements.
        let mut placed = false;
        for &key in keys.iter() {
            let bin = chunk_cuckoo_hash(entry_id, key, bins_per_table);
            if table[bin] == EMPTY {
                table[bin] = entry_id;
                placed = true;
                break;
            }
        }
        if placed {
            continue;
        }

        // Kick loop — mirrors reference implementation exactly so bin
        // assignments match the server.
        let mut current_id = entry_id;
        let mut current_hash_fn = 0;
        let mut current_bin = chunk_cuckoo_hash(entry_id, keys[0], bins_per_table);
        let mut success = false;

        for kick in 0..CHUNK_CUCKOO_MAX_KICKS {
            let evicted = table[current_bin];
            table[current_bin] = current_id;

            for h in 0..CHUNK_CUCKOO_NUM_HASHES {
                let try_h = (current_hash_fn + 1 + h) % CHUNK_CUCKOO_NUM_HASHES;
                let bin = chunk_cuckoo_hash(evicted, keys[try_h], bins_per_table);
                if bin == current_bin {
                    continue;
                }
                if table[bin] == EMPTY {
                    table[bin] = evicted;
                    success = true;
                    break;
                }
            }
            if success {
                break;
            }

            let alt_h = (current_hash_fn + 1 + kick % (CHUNK_CUCKOO_NUM_HASHES - 1))
                % CHUNK_CUCKOO_NUM_HASHES;
            let alt_bin = chunk_cuckoo_hash(evicted, keys[alt_h], bins_per_table);
            let final_bin = if alt_bin == current_bin {
                let h2 = (alt_h + 1) % CHUNK_CUCKOO_NUM_HASHES;
                chunk_cuckoo_hash(evicted, keys[h2], bins_per_table)
            } else {
                alt_bin
            };

            current_id = evicted;
            current_hash_fn = alt_h;
            current_bin = final_bin;
        }

        if !success {
            // Don't panic — let the caller surface this as a protocol error.
            log::error!(
                "OnionPIR client-side cuckoo failed for entry_id={} group={}",
                entry_id,
                group_id
            );
        }
    }

    table
}

#[cfg(feature = "onion")]
pub(super) fn find_in_chunk_cuckoo(
    table: &[u32],
    entry_id: u32,
    keys: &[u64; CHUNK_CUCKOO_NUM_HASHES],
    bins_per_table: usize,
) -> Option<usize> {
    for &key in keys.iter() {
        let bin = chunk_cuckoo_hash(entry_id, key, bins_per_table);
        if table[bin] == entry_id {
            return Some(bin);
        }
    }
    None
}

// ─── Wire encoding / decoding ──────────────────────────────────────────────

/// Encode a `RegisterKeysMsg`.
#[cfg(feature = "onion")]
pub(super) fn encode_register_keys(galois: &[u8], gsw: &[u8], db_id: u8) -> Vec<u8> {
    let trailing = if db_id != 0 { 1 } else { 0 };
    let payload_len = 1 + 4 + galois.len() + 4 + gsw.len() + trailing;
    let mut buf = Vec::with_capacity(4 + payload_len);
    buf.extend_from_slice(&(payload_len as u32).to_le_bytes());
    buf.push(REQ_REGISTER_KEYS);
    buf.extend_from_slice(&(galois.len() as u32).to_le_bytes());
    buf.extend_from_slice(galois);
    buf.extend_from_slice(&(gsw.len() as u32).to_le_bytes());
    buf.extend_from_slice(gsw);
    if db_id != 0 {
        buf.push(db_id);
    }
    buf
}

/// Encode an `OnionPirBatchQuery` for INDEX (0x51) or CHUNK (0x52) variants.
#[cfg(feature = "onion")]
pub(super) fn encode_onionpir_batch_query(
    variant: u8,
    round_id: u16,
    queries: &[Vec<u8>],
    db_id: u8,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(variant);
    payload.extend_from_slice(&round_id.to_le_bytes());
    payload.push(queries.len() as u8);
    for q in queries {
        payload.extend_from_slice(&(q.len() as u32).to_le_bytes());
        payload.extend_from_slice(q);
    }
    if db_id != 0 {
        payload.push(db_id);
    }
    let mut msg = Vec::with_capacity(4 + payload.len());
    msg.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    msg.extend_from_slice(&payload);
    msg
}

/// Detect whether an OnionPIR batch response signals that the server
/// has lost our keys.
///
/// The server-side `unified_server` loop wraps each `answer_query`
/// call in `catch_unwind` and returns `Vec::new()` on panic. When the
/// SEAL `KeyStore` has evicted our `client_id` (after 100 concurrent
/// clients, FIFO), every `answer_query` for us throws inside SEAL →
/// panics → returns empty. Since all queries in one batch share a
/// `client_id`, either every slot is empty (we've been evicted) or
/// every slot carries a real ciphertext. An all-empty batch with ≥1
/// slot is therefore an unambiguous eviction signal; an empty-length
/// batch is not (it would indicate a decode error in the outer frame,
/// which is handled elsewhere).
///
/// Kept as a free-standing function (rather than `impl OnionClient`)
/// so it can be unit-tested without the `onion` cargo feature.
/// The function itself has no FHE dependencies; the `#[allow(dead_code)]`
/// attribute below silences the spurious "never used" warning on
/// non-onion builds, where the only call sites are cfg-gated out.
#[cfg_attr(not(feature = "onion"), allow(dead_code))]
pub(crate) fn batch_looks_evicted(batch: &[Vec<u8>]) -> bool {
    !batch.is_empty() && batch.iter().all(|r| r.is_empty())
}

#[cfg(feature = "onion")]
pub(super) fn decode_register_keys_ack(body: &[u8]) -> PirResult<()> {
    const CONTEXT: &str = "OnionPIR key registration";
    if body.is_empty() {
        return Err(PirError::Decode(format!("{CONTEXT}: empty response body")));
    }
    reject_error_response(body, CONTEXT)?;
    if body[0] != RESP_KEYS_ACK {
        return Err(PirError::UnexpectedResponse {
            expected: "RESP_KEYS_ACK",
            actual: format!("0x{:02x}", body[0]),
        });
    }
    if body.len() != 1 {
        return Err(PirError::Decode(format!(
            "{CONTEXT}: trailing bytes after ACK: {}",
            body.len() - 1
        )));
    }
    Ok(())
}

/// Decode an `OnionPirBatchResult` payload (after the variant byte).
///
/// Wire format: `[2B round_id][1B num_groups]({ [4B len][bytes] })*`.
#[cfg(feature = "onion")]
pub(super) fn decode_onionpir_batch_result(
    data: &[u8],
    expected_round_id: u16,
    context: &str,
) -> PirResult<Vec<Vec<u8>>> {
    if data.len() < 3 {
        return Err(PirError::Decode(format!(
            "{context}: result batch too short"
        )));
    }
    let round_id = u16::from_le_bytes(data[..2].try_into().unwrap());
    if round_id != expected_round_id {
        return Err(PirError::Protocol(format!(
            "{context}: result round_id mismatch: expected {expected_round_id}, got {round_id}"
        )));
    }
    let mut pos = 2;
    let num_groups = data[pos] as usize;
    pos += 1;
    let mut results = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        let length_end = pos
            .checked_add(4)
            .ok_or_else(|| PirError::Decode(format!("{context}: result length overflow")))?;
        if length_end > data.len() {
            return Err(PirError::Decode(format!("{context}: truncated result len")));
        }
        let len = u32::from_le_bytes(data[pos..length_end].try_into().unwrap()) as usize;
        pos = length_end;
        let result_end = pos
            .checked_add(len)
            .ok_or_else(|| PirError::Decode(format!("{context}: result data length overflow")))?;
        if result_end > data.len() {
            return Err(PirError::Decode(format!(
                "{context}: truncated result bytes"
            )));
        }
        results.push(data[pos..result_end].to_vec());
        pos = result_end;
    }
    if pos != data.len() {
        return Err(PirError::Decode(format!(
            "{context}: trailing bytes after result batch: {}",
            data.len() - pos
        )));
    }
    Ok(results)
}

#[cfg(feature = "onion")]
pub(super) fn decode_onionpir_batch_response(
    body: &[u8],
    expected_variant: u8,
    expected_round_id: u16,
    expected_results: usize,
    context: &'static str,
) -> PirResult<Vec<Vec<u8>>> {
    if body.is_empty() {
        return Err(PirError::Decode(format!("{context}: empty response body")));
    }
    reject_error_response(body, context)?;
    if body[0] != expected_variant {
        return Err(PirError::UnexpectedResponse {
            expected: context,
            actual: format!("0x{:02x}", body[0]),
        });
    }
    let results = decode_onionpir_batch_result(&body[1..], expected_round_id, context)?;
    if results.len() != expected_results {
        return Err(PirError::Protocol(format!(
            "{context}: result count mismatch: expected {expected_results}, got {}",
            results.len()
        )));
    }
    Ok(results)
}

// ─── JSON parsing (minimal, no serde) ───────────────────────────────────────

/// Parse `"key":<number>` or `"key":"0xHEX"` out of a JSON string.
pub(super) fn json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\":", key);
    let pos = json.find(&needle)?;
    let start = pos + needle.len();
    let rest = json[start..].trim_start();
    if let Some(rest) = rest.strip_prefix('"') {
        let end = rest.find('"')?;
        let hex = &rest[..end];
        u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
    } else {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse().ok()
    }
}

/// Find a JSON sub-object `"key":{ ... }` and return its inner slice.
pub(super) fn extract_json_object<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":", key);
    let start = json.find(&needle)?;
    let brace = json[start..].find('{')? + start;
    let mut depth = 0;
    let mut end = brace;
    for (i, c) in json[brace..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = brace + i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    Some(&json[brace..end])
}

/// Parse per-DB OnionPIR params from the JSON info response.
///
/// Looks at the top-level `"onionpir"` (main DB, db_id=0) and each entry in
/// `"databases":[ ... ]` with a nested `"onionpir"` object.
pub(super) fn parse_onion_params_per_db(
    json: &str,
) -> std::collections::HashMap<u8, OnionDbParams> {
    let mut out = std::collections::HashMap::new();

    // Main DB (db_id=0) — only if top-level has an onionpir sub-object.
    if let Some(opi) = extract_json_object(json, "onionpir") {
        if let Some(p) = parse_onion_params_from_opi(opi) {
            out.insert(0u8, p);
        }
    }

    // Per-DB entries. The regex-free path: scan "databases":[...] and find
    // each { db_id:.., onionpir:{...} } block.
    if let Some(dbs) = extract_json_object_array(json, "databases") {
        for entry in dbs {
            let id = match json_u64(entry, "db_id") {
                Some(v) => v as u8,
                None => continue,
            };
            if let Some(opi) = extract_json_object(entry, "onionpir") {
                if let Some(p) = parse_onion_params_from_opi(opi) {
                    out.insert(id, p);
                }
            }
        }
    }

    out
}

pub(super) fn parse_onion_params_from_opi(opi: &str) -> Option<OnionDbParams> {
    Some(OnionDbParams {
        total_packed: json_u64(opi, "total_packed_entries")? as usize,
        index_slots_per_bin: json_u64(opi, "index_slots_per_bin")? as usize,
        index_slot_size: json_u64(opi, "index_slot_size")? as usize,
    })
}

/// Parse per-DB OnionPIR per-bin Merkle info from the JSON info response.
///
/// Looks for a top-level `"onionpir_merkle"` sub-object (main DB, db_id=0)
/// and each entry in `"databases":[ ... ]` with a nested `"onionpir_merkle"`
/// object. Returns an empty map if the server has no Merkle commitment at
/// all — callers treat that as "skip verification" (analogous to
/// `DatabaseInfo::has_bucket_merkle=false`).
#[cfg(feature = "onion")]
pub(super) fn parse_onion_merkle_per_db(
    json: &str,
) -> std::collections::HashMap<u8, OnionMerkleInfo> {
    let mut out = std::collections::HashMap::new();

    // Main DB (db_id=0) — top-level onionpir_merkle.
    if let Some(info) = parse_onionpir_merkle(json) {
        out.insert(0u8, info);
    }

    // Per-DB entries. Each element is a full JSON object so
    // parse_onionpir_merkle can locate the nested "onionpir_merkle" sub-object
    // on its own.
    if let Some(dbs) = extract_json_object_array(json, "databases") {
        for entry in dbs {
            let id = match json_u64(entry, "db_id") {
                Some(v) => v as u8,
                None => continue,
            };
            if let Some(info) = parse_onionpir_merkle(entry) {
                out.insert(id, info);
            }
        }
    }

    out
}

/// Extract array elements of a top-level `"key":[{...},{...},...]` JSON field.
/// Returns each object (including braces) as a `&str`.
pub(super) fn extract_json_object_array<'a>(json: &'a str, key: &str) -> Option<Vec<&'a str>> {
    let needle = format!("\"{}\":", key);
    let pos = json.find(&needle)?;
    let start = pos + needle.len();
    let rest = json[start..].trim_start();
    let rest = rest.strip_prefix('[')?;
    let arr_start = json.len() - rest.len();

    let mut depth = 0i32;
    let mut objs = Vec::new();
    let mut current_start: Option<usize> = None;
    for (i, c) in rest.char_indices() {
        let abs = arr_start + i;
        match c {
            '{' => {
                if depth == 0 {
                    current_start = Some(abs);
                }
                depth += 1;
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = current_start.take() {
                        objs.push(&json[s..abs + 1]);
                    }
                }
            }
            ']' if depth == 0 => return Some(objs),
            _ => {}
        }
    }
    Some(objs)
}

/// Build a [`DatabaseCatalog`] from JSON info + optional DPF catalog.
///
/// Prefers DPF catalog data when present (gives real names and heights);
/// otherwise synthesizes a single full-snapshot entry per OnionPIR DB.
pub(super) fn build_catalog(
    json: &str,
    onion_params: &std::collections::HashMap<u8, OnionDbParams>,
    dc: &DatabaseCatalog,
) -> DatabaseCatalog {
    // Index OnionPIR-level params (index_bins, chunk_bins, index_k, chunk_k,
    // tag_seed) by db_id. Falls back to top-level fields if per-DB missing.
    let top_index_bins = json_u64(json, "index_bins_per_table").unwrap_or(0) as u32;
    let top_chunk_bins = json_u64(json, "chunk_bins_per_table").unwrap_or(0) as u32;
    let top_index_k = json_u64(json, "index_k").unwrap_or(75) as u8;
    let top_chunk_k = json_u64(json, "chunk_k").unwrap_or(80) as u8;
    let top_tag_seed = json_u64(json, "tag_seed").unwrap_or(0);

    let mut dbs = Vec::with_capacity(dc.databases.len());
    {
        for d in &dc.databases {
            if !onion_params.contains_key(&d.db_id) {
                // Skip DBs that don't have OnionPIR data on this server.
                continue;
            }
            // Override index/chunk bins with OnionPIR-specific values if present.
            let (opi_bins_idx, opi_bins_chunk, opi_index_k, opi_chunk_k, opi_tag_seed) =
                onion_level_params(
                    json,
                    d.db_id,
                    top_index_bins,
                    top_chunk_bins,
                    top_index_k,
                    top_chunk_k,
                    top_tag_seed,
                );
            // The server's OnionPIR seeds win; the catalog entry's
            // chain-derived seeds are the fallback (as in the web client).
            let (opi_index_seed, opi_chunk_seed) = onion_master_seeds(json, d.db_id);
            dbs.push(DatabaseInfo {
                db_id: d.db_id,
                kind: d.kind,
                name: d.name.clone(),
                height: d.height,
                index_bins: opi_bins_idx,
                chunk_bins: opi_bins_chunk,
                index_k: opi_index_k,
                chunk_k: opi_chunk_k,
                tag_seed: opi_tag_seed,
                dpf_n_index: pir_core::params::compute_dpf_n(opi_bins_idx as usize),
                dpf_n_chunk: pir_core::params::compute_dpf_n(opi_bins_chunk as usize),
                has_bucket_merkle: false,
                index_master_seed: opi_index_seed.unwrap_or(d.index_master_seed),
                chunk_master_seed: opi_chunk_seed.unwrap_or(d.chunk_master_seed),
                anchor_kind: d.anchor_kind,
                anchor_bytes: d.anchor_bytes.clone(),
                schema: d.schema,
            });
        }
    }

    DatabaseCatalog { databases: dbs }
}

/// The `onionpir` object of a db_id in the info JSON: top level for db 0,
/// else the matching entry of the `databases` array.
pub(super) fn onion_section(json: &str, db_id: u8) -> Option<&str> {
    if db_id == 0 {
        extract_json_object(json, "onionpir")
    } else {
        extract_json_object_array(json, "databases")
            .and_then(|entries| {
                entries
                    .into_iter()
                    .find(|e| json_u64(e, "db_id") == Some(db_id as u64))
            })
            .and_then(|e| extract_json_object(e, "onionpir"))
    }
}

/// The OnionPIR INDEX and CHUNK master seeds a server reports for a db_id
/// (the main database's `onionpir` object carries them; per-database
/// entries do not). Zero counts as absent, as in the web client.
pub(super) fn onion_master_seeds(json: &str, db_id: u8) -> (Option<u64>, Option<u64>) {
    let Some(opi) = onion_section(json, db_id) else {
        return (None, None);
    };
    let seed = |key| json_u64(opi, key).filter(|&v| v != 0);
    (seed("index_master_seed"), seed("chunk_master_seed"))
}

/// Pick OnionPIR level params for a db_id, falling back to top-level defaults.
pub(super) fn onion_level_params(
    json: &str,
    db_id: u8,
    fallback_index_bins: u32,
    fallback_chunk_bins: u32,
    fallback_index_k: u8,
    fallback_chunk_k: u8,
    fallback_tag_seed: u64,
) -> (u32, u32, u8, u8, u64) {
    if let Some(opi) = onion_section(json, db_id) {
        let ib = json_u64(opi, "index_bins_per_table").unwrap_or(fallback_index_bins as u64) as u32;
        let cb = json_u64(opi, "chunk_bins_per_table").unwrap_or(fallback_chunk_bins as u64) as u32;
        let ik = json_u64(opi, "index_k").unwrap_or(fallback_index_k as u64) as u8;
        let ck = json_u64(opi, "chunk_k").unwrap_or(fallback_chunk_k as u64) as u8;
        let ts = json_u64(opi, "tag_seed").unwrap_or(fallback_tag_seed);
        (ib, cb, ik, ck, ts)
    } else {
        (
            fallback_index_bins,
            fallback_chunk_bins,
            fallback_index_k,
            fallback_chunk_k,
            fallback_tag_seed,
        )
    }
}

// ─── Misc helpers ──────────────────────────────────────────────────────────

/// First 8 hex chars of a script hash — for concise audit logs.
#[cfg(feature = "onion")]
pub(super) fn hex_short(sh: &[u8]) -> String {
    let mut s = String::with_capacity(16 + 3);
    for b in sh.iter().take(8) {
        s.push_str(&format!("{:02x}", b));
    }
    s.push('.');
    s.push('.');
    s.push('.');
    s
}

/// Tiny deterministic PRNG (seeded from wall clock) for dummy query bins.
#[cfg(feature = "onion")]
pub(super) struct SimpleRng {
    pub(super) state: u64,
}

#[cfg(feature = "onion")]
impl SimpleRng {
    pub(super) fn new() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xcafebabedeadbeef);
        Self {
            state: pir_core::hash::splitmix64(seed),
        }
    }

    pub(super) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(pir_core::hash::GOLDEN_RATIO);
        pir_core::hash::splitmix64(self.state)
    }
}

// ─── Kani harnesses ─────────────────────────────────────────────────────────
//
// CHUNK Round-Presence Symmetry (CLAUDE.md): the OnionPIR client
// must never skip the CHUNK PIR phase for not-found / whale queries
// — every batch must produce exactly one entry_id per slot in the
// unique-fetch list (real or dummy), so CHUNK round count is a
// function only of batch size, not of which queries matched.
//
// The decision tree lives in `classify_chunk_slots`, which is
// feature-flag-free (the full `IndexResult` is gated on
// `feature = "onion"`, but the projection `ChunkSlotInput` is not),
// so these harnesses run via the default `cargo kani -p pir-sdk-client`
// invocation without pulling SEAL or onionpir into the build.

#[cfg(kani)]
pub(super) mod kani_harnesses {
    use super::*;

    /// Pick a per-slot shape from a 2-bit symbolic. Mirrors the
    /// pattern from `dpf::kani_harnesses::symbolic_matched_idx` —
    /// keeps the symbolic state space small enough for CBMC.
    fn symbolic_slot() -> ChunkSlotInput {
        let raw: u8 = kani::any();
        kani::assume(raw < 4);
        match raw {
            0 => ChunkSlotInput {
                entry_id: 0,
                num_entries: 0,
            }, // not-found sentinel
            1 => ChunkSlotInput {
                entry_id: kani::any(),
                num_entries: 0,
            }, // whale
            2 => ChunkSlotInput {
                entry_id: kani::any(),
                num_entries: 1,
            }, // small-found
            _ => ChunkSlotInput {
                entry_id: kani::any(),
                num_entries: kani::any(),
            }, // generic-found
        }
    }

    /// **P1** — round-count uniformity. For any input list of slots,
    /// the classifier returns exactly `slots.len()` actions. Combined
    /// with the call-site loop in `query_chunk_level` that pushes
    /// ≥1 entry_id per action, this establishes that the unique-fetch
    /// list (and therefore the CHUNK PIR round count) is a function
    /// only of batch size — not of which queries matched.
    ///
    /// Bound: `slots.len() ∈ {0, 1, 2, 3, 4}`. Each slot's
    /// `num_entries` is drawn from a 4-way symbolic via
    /// `symbolic_slot` to cover the not-found / whale / small-found /
    /// generic-found shapes that the classifier dispatches on.
    #[kani::proof]
    #[kani::unwind(6)]
    fn classify_chunk_slots_emits_one_action_per_slot() {
        let n: usize = kani::any();
        kani::assume(n <= 4);
        let mut slots: Vec<ChunkSlotInput> = Vec::with_capacity(n);
        for _ in 0..n {
            slots.push(symbolic_slot());
        }

        let actions = classify_chunk_slots(&slots);

        assert_eq!(
            actions.len(),
            slots.len(),
            "CHUNK Round-Presence Symmetry P1: classifier must emit \
             one action per slot. The pre-fix bug skipped not-found \
             / whale slots entirely — exactly the leak this property \
             rules out.",
        );
    }

    /// **P2** — every action is `AppendReal` iff `num_entries > 0`,
    /// `AppendDummy` otherwise. There is no third "skip" branch.
    /// Captures the structural decision the classifier makes: the
    /// dispatch is purely on `num_entries` and the resulting action
    /// covers every input.
    #[kani::proof]
    #[kani::unwind(4)]
    fn classify_chunk_slots_no_skip_branch() {
        let slot = symbolic_slot();
        let actions = classify_chunk_slots(&[slot]);

        assert_eq!(actions.len(), 1);
        match (slot.num_entries, &actions[0]) {
            (0, ChunkSlotAction::AppendDummy) => {}
            (
                n,
                ChunkSlotAction::AppendReal {
                    num_entries,
                    entry_id,
                },
            ) if n > 0 && *num_entries == n && *entry_id == slot.entry_id => {}
            _ => panic!(
                "CHUNK Round-Presence Symmetry P2: action must be \
                 AppendReal iff num_entries > 0, AppendDummy iff == 0. \
                 No skip branch."
            ),
        }
    }

    /// **P2 corollary** — the classifier's action carries the
    /// correct `entry_id` and `num_entries` through to the wire:
    /// `AppendReal { entry_id, num_entries }` matches the input
    /// slot exactly. Catches a hypothetical regression that
    /// truncates or reorders fields between the projection and the
    /// classifier.
    #[kani::proof]
    #[kani::unwind(4)]
    fn classify_chunk_slots_preserves_real_fields() {
        let entry_id: u32 = kani::any();
        let num_entries: u8 = kani::any();
        kani::assume(num_entries > 0);
        let slot = ChunkSlotInput {
            entry_id,
            num_entries,
        };

        let actions = classify_chunk_slots(&[slot]);

        assert_eq!(actions.len(), 1);
        match actions[0] {
            ChunkSlotAction::AppendReal {
                entry_id: e,
                num_entries: n,
            } => {
                assert_eq!(
                    e, entry_id,
                    "entry_id must round-trip through the classifier"
                );
                assert_eq!(
                    n, num_entries,
                    "num_entries must round-trip through the classifier"
                );
            }
            ChunkSlotAction::AppendDummy => panic!(
                "num_entries > 0 must produce AppendReal — Dummy on a \
                 real slot would shrink the wire fetch list and break \
                 the FOUND path"
            ),
        }
    }

    /// **P2 corollary** — `num_entries == 0` is the universal
    /// dummy-trigger condition, regardless of `entry_id` value.
    /// Covers both not-found (sentinel `entry_id == 0`) and whale
    /// (arbitrary `entry_id`, but `num_entries == 0`) inputs in a
    /// single proof.
    #[kani::proof]
    #[kani::unwind(4)]
    fn classify_chunk_slots_zero_entries_means_dummy() {
        let entry_id: u32 = kani::any();
        let slot = ChunkSlotInput {
            entry_id,
            num_entries: 0,
        };

        let actions = classify_chunk_slots(&[slot]);

        assert_eq!(actions.len(), 1);
        assert!(
            matches!(actions[0], ChunkSlotAction::AppendDummy),
            "num_entries == 0 must trigger AppendDummy — the wire-level \
             fix for CHUNK Round-Presence Symmetry"
        );
    }
}
