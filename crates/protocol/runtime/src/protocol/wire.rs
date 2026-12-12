use super::*;

// ─── Batch encoding helpers ─────────────────────────────────────────────────

/// Bounds on the declared DPF domain exponent (`n`, byte 0 of a
/// serialized key) accepted from clients.
///
/// libdpf keys structurally require `n ≥ 7`: `DpfKey::from_bytes`
/// computes `max_layer = n - 7` in u8 arithmetic, which underflows
/// below that (a panic in debug builds, a bogus 200+-layer key in
/// release). The upper bound caps the tree depth a client can make
/// the server walk and keeps the `1 << (n - 7)` domain-size shifts
/// in libdpf's eval sound. Real tables use `compute_dpf_n` ≈ 20–21;
/// 32 (a 2^32-bin domain) leaves ample headroom for any future table.
pub const MIN_DPF_DOMAIN_N: u8 = 7;
pub const MAX_DPF_DOMAIN_N: u8 = 32;

/// Validate the framing of a client-supplied serialized DPF key
/// without constructing a `DpfKey`.
///
/// Mirrors the layout checks of `libdpf::DpfKey::from_bytes`
/// (`[1B n][16B s0][1B t0][18B × (n−7) layers][16B final]`) plus the
/// domain bounds above, so downstream `from_bytes` + `eval_partial`
/// calls on an accepted blob cannot panic. Key *content* (seeds and
/// correction words) is necessarily opaque — any value is a valid PRG
/// seed.
pub fn validate_dpf_key_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 18 {
        return Err(format!("key too short: {} bytes", bytes.len()));
    }
    let n = bytes[0];
    if !(MIN_DPF_DOMAIN_N..=MAX_DPF_DOMAIN_N).contains(&n) {
        return Err(format!(
            "domain n={} outside [{}, {}]",
            n, MIN_DPF_DOMAIN_N, MAX_DPF_DOMAIN_N
        ));
    }
    let max_layer = (n - 7) as usize; // safe: n ≥ MIN_DPF_DOMAIN_N = 7
    let expected_size = 1 + 16 + 1 + 18 * max_layer + 16;
    if bytes.len() < expected_size {
        return Err(format!(
            "key length {} below expected {} for n={}",
            bytes.len(),
            expected_size,
            n
        ));
    }
    Ok(())
}

/// Wire format:
///   [2B round_id][1B num_groups][1B keys_per_group]
///   For each group:
///     For each key (keys_per_group times):
///       [2B key_len][key_data]
pub(in crate::protocol) fn encode_batch_query(buf: &mut Vec<u8>, q: &BatchQuery) {
    buf.extend_from_slice(&q.round_id.to_le_bytes());
    buf.push(q.keys.len() as u8);
    let keys_per_group = q.keys.first().map_or(0, |k| k.len()) as u8;
    buf.push(keys_per_group);
    for group_keys in &q.keys {
        for k in group_keys {
            buf.extend_from_slice(&(k.len() as u16).to_le_bytes());
            buf.extend_from_slice(k);
        }
    }
    // Trailing db_id byte: only appended when non-zero for backward compatibility.
    if q.db_id != 0 {
        buf.push(q.db_id);
    }
}

/// `min_keys_per_group` lets the opcode-aware caller enforce a per-level
/// floor: INDEX batches must carry both cuckoo-position keys per group
/// (`INDEX_CUCKOO_NUM_HASHES = 2`), or the eval path would index
/// `key_refs[0]`/`key_refs[1]` out of bounds. CHUNK and Merkle sibling
/// batches pass 0 (any count up to the cap is processable).
pub(in crate::protocol) fn decode_batch_query(
    data: &[u8],
    min_keys_per_group: usize,
) -> io::Result<BatchQuery> {
    let mut pos = 0;
    if data.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "batch query too short",
        ));
    }
    let round_id = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap());
    pos += 2;
    let num_groups = data[pos] as usize;
    pos += 1;
    let keys_per_group = data[pos] as usize;
    pos += 1;
    // Cap the attacker-controlled keys_per_group at decode time (S2/S3):
    // the DPF eval fast path tracks per-key bits in a fixed
    // [bool; MAX_KEYS_PER_GROUP] array, so larger counts are unsound
    // downstream. Legitimate clients send 2 keys per group (INDEX/CHUNK
    // cuckoo hashes) or 1 (Merkle sibling batches). `num_groups` needs
    // no extra cap: it is a single wire byte (≤ 255) and handlers clamp
    // it to the table's k.
    if keys_per_group > crate::eval::MAX_KEYS_PER_GROUP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "keys_per_group {} exceeds maximum {}",
                keys_per_group,
                crate::eval::MAX_KEYS_PER_GROUP
            ),
        ));
    }
    if num_groups > 0 && keys_per_group < min_keys_per_group {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "keys_per_group {} below required {}",
                keys_per_group, min_keys_per_group
            ),
        ));
    }
    let mut keys = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        let mut group_keys = Vec::with_capacity(keys_per_group);
        for _ in 0..keys_per_group {
            if pos + 2 > data.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated key"));
            }
            let len = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + len > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated key data",
                ));
            }
            let key = &data[pos..pos + len];
            // Reject malformed DPF key blobs at decode time (S1):
            // `DpfKey::from_bytes` is not panic-safe on adversarial
            // bytes, and the eval layer assumes well-framed keys.
            validate_dpf_key_bytes(key).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad DPF key: {}", e))
            })?;
            group_keys.push(key.to_vec());
            pos += len;
        }
        keys.push(group_keys);
    }
    // Read trailing db_id if present (backward compatible: old clients don't send it).
    let db_id = if pos < data.len() { data[pos] } else { 0 };
    Ok(BatchQuery {
        level: 0,
        round_id,
        db_id,
        keys,
    })
}

pub(in crate::protocol) fn encode_batch_result(buf: &mut Vec<u8>, r: &BatchResult) {
    buf.extend_from_slice(&r.round_id.to_le_bytes());
    buf.push(r.results.len() as u8);
    let results_per_group = r.results.first().map_or(0, |r| r.len()) as u8;
    buf.push(results_per_group);
    for group_results in &r.results {
        for res in group_results {
            buf.extend_from_slice(&(res.len() as u16).to_le_bytes());
            buf.extend_from_slice(res);
        }
    }
}

pub(in crate::protocol) fn decode_batch_result(data: &[u8]) -> io::Result<BatchResult> {
    let mut pos = 0;
    if data.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "batch result too short",
        ));
    }
    let round_id = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap());
    pos += 2;
    let num_groups = data[pos] as usize;
    pos += 1;
    let results_per_group = data[pos] as usize;
    pos += 1;
    let mut results = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        let mut group_results = Vec::with_capacity(results_per_group);
        for _ in 0..results_per_group {
            if pos + 2 > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated result",
                ));
            }
            let len = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + len > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated result data",
                ));
            }
            group_results.push(data[pos..pos + len].to_vec());
            pos += len;
        }
        results.push(group_results);
    }
    Ok(BatchResult {
        level: 0,
        round_id,
        results,
    })
}

// ─── HarmonyPIR encoding helpers ────────────────────────────────────────────

pub(in crate::protocol) fn decode_harmony_hint_request(
    data: &[u8],
) -> io::Result<HarmonyHintRequest> {
    // [16B prp_key][1B prp_backend][1B level][1B num_groups][per group: 1B id]
    // [optional trailing 1B db_id, only when non-zero — backward compatible]
    if data.len() < 19 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "harmony hint request too short",
        ));
    }
    let mut prp_key = [0u8; 16];
    prp_key.copy_from_slice(&data[0..16]);
    let prp_backend = data[16];
    let level = data[17];
    let num_groups = data[18] as usize;
    let pos = 19 + num_groups;
    if data.len() < pos {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated group list",
        ));
    }
    let group_ids = data[19..pos].to_vec();
    // Read trailing db_id if present (backward compatible: old clients don't send it).
    let db_id = if pos < data.len() { data[pos] } else { 0 };
    Ok(HarmonyHintRequest {
        prp_key,
        prp_backend,
        level,
        group_ids,
        db_id,
    })
}

/// V2 hint request wire format:
/// [1B level_sentinel=0xFF][1B reserved=0x00]
/// [optional trailing 1B db_id]
pub(in crate::protocol) fn decode_harmony_hint_request_v2(
    data: &[u8],
) -> io::Result<HarmonyHintRequestV2> {
    // Exact legacy form: sentinel (1) + reserved (1).
    // Exact multi-DB form: the same fields plus one non-zero db_id byte.
    // Reject every other length and redundant zero suffix so one operation has
    // only one wire encoding under the service-admission digest.
    if data.len() != 2 && data.len() != 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "V2 hint request must be exactly 2 or 3 bytes, got {}",
                data.len()
            ),
        ));
    }
    let level_sentinel = data[0];
    if level_sentinel != 0xFF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "V2 hint request expected level_sentinel 0xFF, got 0x{:02x}",
                level_sentinel
            ),
        ));
    }
    if data[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "V2 hint request reserved byte must be zero, got {}",
                data[1]
            ),
        ));
    }
    let db_id = if data.len() == 3 { data[2] } else { 0 };
    if data.len() == 3 && db_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "V2 hint request must omit a zero db_id",
        ));
    }
    Ok(HarmonyHintRequestV2 { db_id })
}

/// V2 half-stream hint request wire format:
/// [16B session_token][1B side: 0=INDEX, 1=CHUNK]
/// [optional trailing 1B db_id]
pub(in crate::protocol) fn decode_harmony_hint_request_v2_half(
    data: &[u8],
) -> io::Result<HarmonyHintRequestV2Half> {
    // Exact legacy form: session_token (16) + side (1).
    // Exact multi-DB form: the same fields plus one non-zero db_id byte.
    // Reject every other length so attacker-controlled trailing bytes cannot
    // produce multiple wire encodings of one pending-pool key.
    if data.len() != 17 && data.len() != 18 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "V2 half hint request must be exactly 17 or 18 bytes, got {}",
                data.len()
            ),
        ));
    }
    let mut session_token = [0u8; 16];
    session_token.copy_from_slice(&data[..16]);
    if session_token.iter().all(|byte| *byte == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "V2 half hint request session token must be non-zero",
        ));
    }
    let side = data[16];
    if side != 0 && side != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("V2 half hint request side must be 0 or 1, got {}", side),
        ));
    }
    let db_id = if data.len() == 18 { data[17] } else { 0 };
    if data.len() == 18 && db_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "V2 half hint request must omit a zero db_id",
        ));
    }
    Ok(HarmonyHintRequestV2Half {
        session_token,
        side,
        db_id,
    })
}

// ─── HarmonyPIR batch encoding helpers ─────────────────────────────────────

/// Encode a `HarmonyBatchQuery` *payload* (no [4B length][1B opcode]
/// envelope — the envelope is owned by `Request::encode`). Exposed as
/// `pub` so out-of-crate callers (notably the WASM wire-explorer
/// decoder in `pir-sdk-wasm`) have a single source-of-truth encoder
/// to test their mirrored decoder against.
pub fn encode_harmony_batch_query(buf: &mut Vec<u8>, q: &HarmonyBatchQuery) {
    buf.push(q.level);
    buf.extend_from_slice(&q.round_id.to_le_bytes());
    buf.extend_from_slice(&(q.items.len() as u16).to_le_bytes());
    buf.push(q.sub_queries_per_group);
    for item in &q.items {
        buf.push(item.group_id);
        for sq in &item.sub_queries {
            buf.extend_from_slice(&(sq.len() as u32).to_le_bytes());
            for &idx in sq {
                buf.extend_from_slice(&idx.to_le_bytes());
            }
        }
    }
    // Trailing db_id byte: only appended when non-zero for backward compatibility.
    if q.db_id != 0 {
        buf.push(q.db_id);
    }
}

/// Decode a `HarmonyBatchQuery` *payload* (no [4B length][1B opcode]
/// envelope — pass `&data[1..]` from a `[opcode][payload]` frame, or
/// just `&payload` from a stripped frame). Exposed as `pub` so
/// out-of-crate callers (the WASM wire-explorer in `pir-sdk-wasm`)
/// share one parser definition with the server side.
pub fn decode_harmony_batch_query(data: &[u8]) -> io::Result<HarmonyBatchQuery> {
    if data.len() < 6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "harmony batch query too short",
        ));
    }
    let level = data[0];
    let round_id = u16::from_le_bytes(data[1..3].try_into().unwrap());
    let num_groups = u16::from_le_bytes(data[3..5].try_into().unwrap()) as usize;
    let sub_queries_per_group = data[5];
    let mut pos = 6;
    let mut items = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        if pos >= data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated batch group",
            ));
        }
        let group_id = data[pos];
        pos += 1;
        let mut sub_queries = Vec::with_capacity(sub_queries_per_group as usize);
        for _ in 0..sub_queries_per_group {
            if pos + 4 > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated batch sub-query count",
                ));
            }
            let count = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + count * 4 > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated batch indices",
                ));
            }
            let mut indices = Vec::with_capacity(count);
            for i in 0..count {
                let off = pos + i * 4;
                indices.push(u32::from_le_bytes(data[off..off + 4].try_into().unwrap()));
            }
            pos += count * 4;
            sub_queries.push(indices);
        }
        items.push(HarmonyBatchItem {
            group_id,
            sub_queries,
        });
    }
    // Read trailing db_id if present (backward compatible: old clients don't send it).
    let db_id = if pos < data.len() { data[pos] } else { 0 };
    Ok(HarmonyBatchQuery {
        level,
        round_id,
        sub_queries_per_group,
        items,
        db_id,
    })
}

pub(in crate::protocol) fn encode_harmony_batch_result(buf: &mut Vec<u8>, r: &HarmonyBatchResult) {
    buf.push(r.level);
    buf.extend_from_slice(&r.round_id.to_le_bytes());
    buf.extend_from_slice(&(r.items.len() as u16).to_le_bytes());
    buf.push(r.sub_results_per_group);
    for item in &r.items {
        buf.push(item.group_id);
        for sr in &item.sub_results {
            buf.extend_from_slice(&(sr.len() as u32).to_le_bytes());
            buf.extend_from_slice(sr);
        }
    }
}

pub(in crate::protocol) fn decode_harmony_batch_result(
    data: &[u8],
) -> io::Result<HarmonyBatchResult> {
    if data.len() < 6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "harmony batch result too short",
        ));
    }
    let level = data[0];
    let round_id = u16::from_le_bytes(data[1..3].try_into().unwrap());
    let num_groups = u16::from_le_bytes(data[3..5].try_into().unwrap()) as usize;
    let sub_results_per_group = data[5];
    let mut pos = 6;
    let mut items = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        if pos >= data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated batch result group",
            ));
        }
        let group_id = data[pos];
        pos += 1;
        let mut sub_results = Vec::with_capacity(sub_results_per_group as usize);
        for _ in 0..sub_results_per_group {
            if pos + 4 > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated batch result len",
                ));
            }
            let len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + len > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated batch result data",
                ));
            }
            sub_results.push(data[pos..pos + len].to_vec());
            pos += len;
        }
        items.push(HarmonyBatchResultItem {
            group_id,
            sub_results,
        });
    }
    Ok(HarmonyBatchResult {
        level,
        round_id,
        sub_results_per_group,
        items,
    })
}

// ─── TEE ORAM encoding helpers ─────────────────────────────────────────────

pub(in crate::protocol) fn encode_oram_lookup_request<const N: usize>(
    buf: &mut Vec<u8>,
    q: &OramLookupRequestT<N>,
) {
    debug_assert!(q.script_hashes.len() <= u16::MAX as usize);
    buf.push(q.db_id);
    if q.all_slots_present() {
        buf.extend_from_slice(&(q.script_hashes.len() as u16).to_le_bytes());
    } else {
        debug_assert_eq!(q.slot_present.len(), q.script_hashes.len());
        buf.extend_from_slice(&ORAM_LOOKUP_PADDED_MARKER.to_le_bytes());
        buf.extend_from_slice(&(q.script_hashes.len() as u16).to_le_bytes());
        for idx in 0..q.script_hashes.len() {
            buf.push(u8::from(q.slot_present(idx)));
        }
    }
    for sh in &q.script_hashes {
        buf.extend_from_slice(sh);
    }
}

pub(in crate::protocol) fn decode_oram_lookup_request(
    data: &[u8],
) -> io::Result<OramLookupRequest> {
    decode_oram_lookup_request_t(data)
}

pub(in crate::protocol) fn decode_oram_lookup_request_v3(
    data: &[u8],
) -> io::Result<OramLookupRequestV3> {
    decode_oram_lookup_request_t(data)
}

fn decode_oram_lookup_request_t<const N: usize>(data: &[u8]) -> io::Result<OramLookupRequestT<N>> {
    if data.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ORAM lookup request too short",
        ));
    }
    let db_id = data[0];
    let raw_count = u16::from_le_bytes(data[1..3].try_into().unwrap());
    let (count, slot_present, mut pos) = if raw_count == ORAM_LOOKUP_PADDED_MARKER {
        if data.len() < 5 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "padded ORAM lookup request too short",
            ));
        }
        let count = u16::from_le_bytes(data[3..5].try_into().unwrap()) as usize;
        if data.len() < 5 + count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ORAM padded slot flags",
            ));
        }
        let mut flags = Vec::with_capacity(count);
        for &flag in &data[5..5 + count] {
            match flag {
                0 => flags.push(false),
                1 => flags.push(true),
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid ORAM padded slot flag {other}"),
                    ));
                }
            }
        }
        (count, flags, 5 + count)
    } else {
        let count = raw_count as usize;
        (count, vec![true; count], 3)
    };
    if count > MAX_ORAM_LOOKUP_SCRIPTHASHES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ORAM lookup request count {} exceeds maximum {}",
                count, MAX_ORAM_LOOKUP_SCRIPTHASHES
            ),
        ));
    }
    let expected = pos + count * N;
    if data.len() < expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ORAM scripthash list",
        ));
    }
    if data.len() > expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes after ORAM scripthash list",
        ));
    }
    let mut script_hashes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut sh = [0u8; N];
        sh.copy_from_slice(&data[pos..pos + N]);
        script_hashes.push(sh);
        pos += N;
    }
    Ok(OramLookupRequestT {
        db_id,
        script_hashes,
        slot_present,
    })
}

pub(in crate::protocol) fn encode_oram_lookup_result(buf: &mut Vec<u8>, r: &OramLookupResult) {
    debug_assert!(r.items.len() <= u16::MAX as usize);
    buf.push(r.db_id);
    buf.extend_from_slice(&(r.items.len() as u16).to_le_bytes());
    for item in &r.items {
        let mut flags = 0u8;
        if item.found {
            flags |= 0x01;
        }
        if item.whale {
            flags |= 0x02;
        }
        buf.push(flags);
        buf.extend_from_slice(&item.start_chunk_id.to_le_bytes());
        buf.push(item.num_chunks);
        buf.extend_from_slice(&(item.raw_chunk_data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&item.raw_chunk_data);
    }
    buf.resize(buf.len() + r.trailing_padding_bytes, 0);
}

pub(in crate::protocol) fn decode_oram_lookup_result(data: &[u8]) -> io::Result<OramLookupResult> {
    if data.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ORAM lookup result too short",
        ));
    }
    let db_id = data[0];
    let count = u16::from_le_bytes(data[1..3].try_into().unwrap()) as usize;
    let mut pos = 3;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 10 > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ORAM lookup item",
            ));
        }
        let flags = data[pos];
        pos += 1;
        let start_chunk_id = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let num_chunks = data[pos];
        pos += 1;
        let data_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + data_len > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated ORAM lookup chunk data",
            ));
        }
        items.push(OramLookupItem {
            found: flags & 0x01 != 0,
            whale: flags & 0x02 != 0,
            start_chunk_id,
            num_chunks,
            raw_chunk_data: data[pos..pos + data_len].to_vec(),
        });
        pos += data_len;
    }
    Ok(OramLookupResult {
        db_id,
        items,
        trailing_padding_bytes: 0,
    })
}

// ─── Database catalog encoding helpers ─────────────────────────────────────

/// Marker that begins the v1 trailing "ext" section appended after all
/// catalog entries. A decoder that doesn't know about the section parses
/// the entries and stops; one that does sees this byte and reads the
/// per-entry master seeds + chain anchors.
pub(in crate::protocol) const CATALOG_EXT_V1: u8 = 0x01;
/// Trailing per-DB script-key schema tuples; emitted only when V3 is present.
pub(in crate::protocol) const CATALOG_EXT_V2: u8 = 0x02;

/// Anchor-kind discriminator inside the ext section.
pub(in crate::protocol) const ANCHOR_KIND_NONE: u8 = 0;
pub(in crate::protocol) const ANCHOR_KIND_SNAPSHOT: u8 = 1;
pub(in crate::protocol) const ANCHOR_KIND_DELTA: u8 = 2;

/// Wire format:
///   [1B num_databases]
///   Per database (v1 entry):
///     [1B db_id][1B db_type][1B name_len][name bytes][4B base_height][4B height]
///     [4B index_bins][4B chunk_bins][1B index_k][1B chunk_k]
///     [8B tag_seed][1B dpf_n_index][1B dpf_n_chunk][1B has_bucket_merkle]
///   Trailing ext section (appended after ALL entries; older decoders
///   stop after the entries above and ignore it):
///     [1B CATALOG_EXT_V1]
///     Per database, in the same order:
///       [8B index_master_seed][8B chunk_master_seed][1B anchor_kind]
///       anchor_kind 1 → [36B ChainAnchor]; 2 → [72B DeltaAnchor]; 0 → none
pub(in crate::protocol) fn encode_db_catalog(buf: &mut Vec<u8>, cat: &DatabaseCatalog) {
    buf.push(cat.databases.len() as u8);
    for entry in &cat.databases {
        buf.push(entry.db_id);
        buf.push(entry.db_type);
        let name_bytes = entry.name.as_bytes();
        buf.push(name_bytes.len() as u8);
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&entry.base_height.to_le_bytes());
        buf.extend_from_slice(&entry.height.to_le_bytes());
        buf.extend_from_slice(&entry.index_bins_per_table.to_le_bytes());
        buf.extend_from_slice(&entry.chunk_bins_per_table.to_le_bytes());
        buf.push(entry.index_k);
        buf.push(entry.chunk_k);
        buf.extend_from_slice(&entry.tag_seed.to_le_bytes());
        buf.push(entry.dpf_n_index);
        buf.push(entry.dpf_n_chunk);
        buf.push(if entry.has_bucket_merkle { 1 } else { 0 });
    }
    // Trailing ext section: per-entry master seeds + chain anchor.
    buf.push(CATALOG_EXT_V1);
    for entry in &cat.databases {
        buf.extend_from_slice(&entry.index_master_seed.to_le_bytes());
        buf.extend_from_slice(&entry.chunk_master_seed.to_le_bytes());
        encode_anchor_ext(buf, &entry.anchor);
    }
    if cat.databases.iter().any(|entry| entry.schema_version >= 3) {
        buf.push(CATALOG_EXT_V2);
        for entry in &cat.databases {
            buf.extend_from_slice(&[entry.schema_version, entry.script_hash_len, entry.tag_size]);
        }
    }
}

pub(in crate::protocol) fn decode_db_catalog(data: &[u8]) -> io::Result<DatabaseCatalog> {
    if data.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "catalog too short",
        ));
    }
    let num_dbs = data[0] as usize;
    let mut pos = 1;
    let mut databases = Vec::with_capacity(num_dbs);
    for _ in 0..num_dbs {
        if pos + 3 > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated catalog entry",
            ));
        }
        let db_id = data[pos];
        pos += 1;
        let db_type = data[pos];
        pos += 1;
        let name_len = data[pos] as usize;
        pos += 1;
        if pos + name_len > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated catalog name",
            ));
        }
        let name = String::from_utf8_lossy(&data[pos..pos + name_len]).to_string();
        pos += name_len;
        // base_height(4) + height(4) + index_bins(4) + chunk_bins(4) + index_k(1) + chunk_k(1) + tag_seed(8) + dpf_n_index(1) + dpf_n_chunk(1) = 28
        // + has_bucket_merkle(1) = 29 (optional for backward compat)
        if pos + 28 > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated catalog fields",
            ));
        }
        let base_height = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let height = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let index_bins_per_table = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let chunk_bins_per_table = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let index_k = data[pos];
        pos += 1;
        let chunk_k = data[pos];
        pos += 1;
        let tag_seed = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let dpf_n_index = data[pos];
        pos += 1;
        let dpf_n_chunk = data[pos];
        pos += 1;
        // has_bucket_merkle: always present in current wire format (1 byte, 0 or 1)
        let has_bucket_merkle = if pos < data.len() {
            let v = data[pos] != 0;
            pos += 1;
            v
        } else {
            false
        };
        databases.push(DatabaseCatalogEntry {
            db_id,
            db_type,
            name,
            base_height,
            height,
            index_bins_per_table,
            chunk_bins_per_table,
            index_k,
            chunk_k,
            tag_seed,
            dpf_n_index,
            dpf_n_chunk,
            has_bucket_merkle,
            schema_version: 2,
            script_hash_len: 20,
            tag_size: 8,
            // Filled from the trailing ext section below (defaults for a
            // legacy server that doesn't emit it).
            index_master_seed: 0,
            chunk_master_seed: 0,
            anchor: None,
        });
    }

    // Trailing ext section (CATALOG_EXT_V1): per-entry master seeds + anchor.
    // Absent when talking to a pre-ext server — leave the defaults above.
    if pos < data.len() && data[pos] == CATALOG_EXT_V1 {
        pos += 1;
        for entry in databases.iter_mut() {
            if pos + 17 > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated catalog ext entry",
                ));
            }
            entry.index_master_seed = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            pos += 8;
            entry.chunk_master_seed = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let anchor_kind = data[pos];
            pos += 1;
            entry.anchor = decode_anchor_ext(anchor_kind, data, &mut pos)?;
        }
    }
    if pos < data.len() && data[pos] == CATALOG_EXT_V2 {
        pos += 1;
        for entry in databases.iter_mut() {
            if pos + 3 > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated catalog schema extension",
                ));
            }
            let tuple = (data[pos], data[pos + 1], data[pos + 2]);
            pos += 3;
            match tuple {
                (2, 20, 8) | (3, 32, 8) => {
                    entry.schema_version = tuple.0;
                    entry.script_hash_len = tuple.1;
                    entry.tag_size = tuple.2;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid catalog schema tuple {tuple:?}"),
                    ));
                }
            }
        }
    }
    Ok(DatabaseCatalog { databases })
}

// ─── Database proof encoding helpers ───────────────────────────────────────

pub(in crate::protocol) fn encode_db_proof_bundle(
    buf: &mut Vec<u8>,
    bundle: &DatabaseProofBundle,
    version: u16,
) {
    buf.extend_from_slice(&version.to_le_bytes());
    buf.push(bundle.db_id);
    encode_lp_bytes_u32(buf, &bundle.build_evidence);
    encode_lp_bytes_u32(buf, &bundle.root_bundle_payload);
    encode_lp_bytes_u32(buf, &bundle.sev_snp_report);
    encode_lp_bytes_u32(buf, &bundle.database_manifest_sha256);
    encode_lp_bytes_u32(buf, &bundle.all_artifacts_manifest_sha256);
    encode_lp_bytes_u32(buf, &bundle.server_db_manifest_toml);
}

pub(in crate::protocol) fn decode_db_proof_bundle(
    data: &[u8],
    expected_version: u16,
) -> io::Result<DatabaseProofBundle> {
    if data.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "db proof bundle too short",
        ));
    }
    let version = u16::from_le_bytes(data[0..2].try_into().unwrap());
    if version != expected_version {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported db proof bundle version: {}", version),
        ));
    }
    let db_id = data[2];
    let mut pos = 3;
    let build_evidence = decode_lp_bytes_u32_required(data, &mut pos, "build_evidence")?;
    let root_bundle_payload = decode_lp_bytes_u32_required(data, &mut pos, "root_bundle_payload")?;
    let sev_snp_report = decode_lp_bytes_u32_required(data, &mut pos, "sev_snp_report")?;
    let database_manifest_sha256 =
        decode_lp_bytes_u32_required(data, &mut pos, "database_manifest_sha256")?;
    let all_artifacts_manifest_sha256 =
        decode_lp_bytes_u32_required(data, &mut pos, "all_artifacts_manifest_sha256")?;
    let server_db_manifest_toml =
        decode_lp_bytes_u32_required(data, &mut pos, "server_db_manifest_toml")?;
    if pos != data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "db proof bundle has trailing bytes",
        ));
    }
    Ok(DatabaseProofBundle {
        db_id,
        build_evidence,
        root_bundle_payload,
        sev_snp_report,
        database_manifest_sha256,
        all_artifacts_manifest_sha256,
        server_db_manifest_toml,
    })
}

/// Encode one anchor record (kind byte + 0/36/72 bytes) into `buf`.
pub(in crate::protocol) fn encode_anchor_ext(
    buf: &mut Vec<u8>,
    anchor: &Option<pir_core::cuckoo::HeaderAnchor>,
) {
    match anchor {
        None => buf.push(ANCHOR_KIND_NONE),
        Some(pir_core::cuckoo::HeaderAnchor::Snapshot(c)) => {
            buf.push(ANCHOR_KIND_SNAPSHOT);
            buf.extend_from_slice(&c.to_bytes());
        }
        Some(pir_core::cuckoo::HeaderAnchor::Delta(d)) => {
            buf.push(ANCHOR_KIND_DELTA);
            buf.extend_from_slice(&d.to_bytes());
        }
    }
}

/// Decode one anchor record from the catalog ext section, advancing `pos`.
pub(in crate::protocol) fn decode_anchor_ext(
    kind: u8,
    data: &[u8],
    pos: &mut usize,
) -> io::Result<Option<pir_core::cuckoo::HeaderAnchor>> {
    use pir_core::seeds::{ChainAnchor, DeltaAnchor, CHAIN_ANCHOR_BYTES, DELTA_ANCHOR_BYTES};
    match kind {
        ANCHOR_KIND_NONE => Ok(None),
        ANCHOR_KIND_SNAPSHOT => {
            if *pos + CHAIN_ANCHOR_BYTES > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated snapshot anchor",
                ));
            }
            let a = ChainAnchor::from_bytes(&data[*pos..*pos + CHAIN_ANCHOR_BYTES])?;
            *pos += CHAIN_ANCHOR_BYTES;
            Ok(Some(pir_core::cuckoo::HeaderAnchor::Snapshot(a)))
        }
        ANCHOR_KIND_DELTA => {
            if *pos + DELTA_ANCHOR_BYTES > data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated delta anchor",
                ));
            }
            let a = DeltaAnchor::from_bytes(&data[*pos..*pos + DELTA_ANCHOR_BYTES])?;
            *pos += DELTA_ANCHOR_BYTES;
            Ok(Some(pir_core::cuckoo::HeaderAnchor::Delta(a)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown catalog anchor kind {}", other),
        )),
    }
}

// ─── Attestation encoding helpers ──────────────────────────────────────────

pub(in crate::protocol) fn encode_attest_head(
    buf: &mut Vec<u8>,
    sev_snp_report: &[u8],
    manifest_roots: &[[u8; 32]],
    binary_sha256: &[u8; 32],
    server_static_pub: &[u8; 32],
) {
    buf.extend_from_slice(&(sev_snp_report.len() as u32).to_le_bytes());
    buf.extend_from_slice(sev_snp_report);
    // Manifest-roots count fits in u8 because db_id is u8 (≤255 DBs).
    let n = manifest_roots.len();
    debug_assert!(n <= u8::MAX as usize, "too many manifest roots");
    buf.push(n as u8);
    for root in manifest_roots {
        buf.extend_from_slice(root);
    }
    buf.extend_from_slice(binary_sha256);
    buf.extend_from_slice(server_static_pub);
}

pub(in crate::protocol) fn encode_attest_tail(
    buf: &mut Vec<u8>,
    git_rev: &str,
    ark_pem: &[u8],
    ask_pem: &[u8],
    vcek_pem: &[u8],
) {
    let git_bytes = git_rev.as_bytes();
    debug_assert!(git_bytes.len() <= u16::MAX as usize, "git_rev too long");
    buf.extend_from_slice(&(git_bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(git_bytes);
    encode_lp_bytes_u32(buf, ark_pem);
    encode_lp_bytes_u32(buf, ask_pem);
    encode_lp_bytes_u32(buf, vcek_pem);
}

pub(in crate::protocol) fn encode_attest_result(buf: &mut Vec<u8>, r: &AttestResult) {
    encode_attest_head(
        buf,
        &r.sev_snp_report,
        &r.manifest_roots,
        &r.binary_sha256,
        &r.server_static_pub,
    );
    encode_attest_tail(buf, &r.git_rev, &r.ark_pem, &r.ask_pem, &r.vcek_pem);
}

/// Length-prefixed bytes write helper (u32 LE length + body), for binary
/// blobs like PEM bytes.
pub(in crate::protocol) fn encode_lp_bytes_u32(buf: &mut Vec<u8>, body: &[u8]) {
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(body);
}

/// The fields every attest response starts with: SEV-SNP report, manifest
/// roots, binary SHA-256, server static X25519 key.
pub(in crate::protocol) type AttestHead = (Vec<u8>, Vec<[u8; 32]>, [u8; 32], [u8; 32]);

/// The fields every attest response ends with: git revision, then the ARK,
/// ASK and VCEK certificates (PEM).
pub(in crate::protocol) type AttestTail = (String, Vec<u8>, Vec<u8>, Vec<u8>);

pub(in crate::protocol) fn decode_attest_head(
    data: &[u8],
    pos: &mut usize,
) -> io::Result<AttestHead> {
    if data.len() - *pos < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "attest result missing sev_report length",
        ));
    }
    let sev_len = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + sev_len > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated sev_snp_report",
        ));
    }
    let sev_snp_report = data[*pos..*pos + sev_len].to_vec();
    *pos += sev_len;

    if *pos >= data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "attest result missing manifest count",
        ));
    }
    let n_roots = data[*pos] as usize;
    *pos += 1;
    if *pos + n_roots * 32 > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated manifest roots",
        ));
    }
    let mut manifest_roots = Vec::with_capacity(n_roots);
    for _ in 0..n_roots {
        let mut root = [0u8; 32];
        root.copy_from_slice(&data[*pos..*pos + 32]);
        manifest_roots.push(root);
        *pos += 32;
    }

    if *pos + 32 > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated binary_sha256",
        ));
    }
    let mut binary_sha256 = [0u8; 32];
    binary_sha256.copy_from_slice(&data[*pos..*pos + 32]);
    *pos += 32;

    if *pos + 32 > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated server_static_pub",
        ));
    }
    let mut server_static_pub = [0u8; 32];
    server_static_pub.copy_from_slice(&data[*pos..*pos + 32]);
    *pos += 32;

    Ok((
        sev_snp_report,
        manifest_roots,
        binary_sha256,
        server_static_pub,
    ))
}

pub(in crate::protocol) fn decode_attest_tail(
    data: &[u8],
    pos: &mut usize,
) -> io::Result<AttestTail> {
    if *pos + 2 > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated git_rev length",
        ));
    }
    let git_len = u16::from_le_bytes(data[*pos..*pos + 2].try_into().unwrap()) as usize;
    *pos += 2;
    if *pos + git_len > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated git_rev bytes",
        ));
    }
    let git_rev = String::from_utf8_lossy(&data[*pos..*pos + git_len]).to_string();
    *pos += git_len;

    let ark_pem = decode_lp_bytes_u32_or_empty(data, pos)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ark_pem: {}", e)))?;
    let ask_pem = decode_lp_bytes_u32_or_empty(data, pos)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ask_pem: {}", e)))?;
    let vcek_pem = decode_lp_bytes_u32_or_empty(data, pos)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("vcek_pem: {}", e)))?;

    Ok((git_rev, ark_pem, ask_pem, vcek_pem))
}

pub(in crate::protocol) fn decode_attest_result(data: &[u8]) -> io::Result<AttestResult> {
    let mut pos = 0;
    let (sev_snp_report, manifest_roots, binary_sha256, server_static_pub) =
        decode_attest_head(data, &mut pos)?;
    let (git_rev, ark_pem, ask_pem, vcek_pem) = decode_attest_tail(data, &mut pos)?;

    Ok(AttestResult {
        sev_snp_report,
        manifest_roots,
        binary_sha256,
        server_static_pub,
        git_rev,
        ark_pem,
        ask_pem,
        vcek_pem,
    })
}

/// Read a length-prefixed binary blob. If `pos` is at end-of-buffer
/// returns empty (back-compat with older servers that don't emit the
/// trailing fields). If `pos` is mid-buffer but the length prefix is
/// truncated or the body would overrun, returns an error.
pub(in crate::protocol) fn decode_lp_bytes_u32_or_empty(
    data: &[u8],
    pos: &mut usize,
) -> Result<Vec<u8>, String> {
    if *pos == data.len() {
        return Ok(Vec::new());
    }
    if *pos + 4 > data.len() {
        return Err(format!(
            "truncated u32 length prefix at pos {} (len={})",
            *pos,
            data.len()
        ));
    }
    let n = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + n > data.len() {
        return Err(format!(
            "body truncated: claimed {} bytes, have {}",
            n,
            data.len() - *pos
        ));
    }
    let body = data[*pos..*pos + n].to_vec();
    *pos += n;
    Ok(body)
}

pub(in crate::protocol) fn decode_lp_bytes_u32_required(
    data: &[u8],
    pos: &mut usize,
    field: &'static str,
) -> io::Result<Vec<u8>> {
    if *pos + 4 > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{field}: missing u32 length prefix"),
        ));
    }
    let len = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + len > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{field}: truncated body"),
        ));
    }
    let out = data[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}
