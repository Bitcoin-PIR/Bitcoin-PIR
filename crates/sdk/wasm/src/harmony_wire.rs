//! Wire-explorer helpers for HarmonyPIR frames.
//!
//! Exposes a `#[wasm_bindgen]` decoder that pulls the per-group sub-query
//! `count` fields out of a `REQ_HARMONY_BATCH_QUERY` (opcode `0x43`)
//! frame so JS consumers — notably the public dev site's wire-explorer at
//! <https://bitcoin-pir.github.io/playground/explorer> — can verify the
//! **HarmonyPIR Per-Group Request-Count Symmetry** privacy invariant
//! ("every per-group query slot, INDEX / CHUNK / sibling, sends exactly
//! `T − 1` sorted distinct `u32` indices") against live captured traffic.
//!
//! Without this decoder the JS side can only see frame envelopes — the
//! per-group `count` lives inside an opaque length-prefixed payload it
//! cannot parse, so the invariant was previously marked `n/a` at the
//! wire layer in the explorer UI.
//!
//! # Source-of-truth pinning
//!
//! The byte layout decoded here MUST stay in lock-step with
//! [`pir_runtime_core::protocol::decode_harmony_batch_query`] (and its
//! companion encoder). To prevent silent drift, the unit test
//! `harmony_decode_counts_matches_native_encoder` round-trips a fake
//! batch through the canonical native encoder and asserts our decoder
//! recovers identical counts. The mirror exists at all because
//! `pir-runtime-core` pulls in `libdpf`/`memmap2`/server-side deps that
//! do not compile to `wasm32-unknown-unknown` — the same reason
//! `pir-sdk-client::attest::decode_attest_response` mirrors
//! `pir_runtime_core::protocol::decode_attest_result`.

use wasm_bindgen::prelude::*;

/// Opcode for `REQ_HARMONY_BATCH_QUERY` — mirrors
/// `pir_runtime_core::protocol::REQ_HARMONY_BATCH_QUERY`.
const OPCODE_HARMONY_BATCH_QUERY: u8 = 0x43;

/// Decode the per-group sub-query `count` fields from a
/// `REQ_HARMONY_BATCH_QUERY` (opcode `0x43`) frame, returning one entry
/// per `(group, sub_query)` slot in declaration order so JS can assert
/// **HarmonyPIR Per-Group Request-Count Symmetry** on observed traffic.
///
/// # Input shapes accepted
///
/// `frame` may be supplied in either of the two shapes a wire-explorer
/// is likely to capture:
///
/// 1. **Full wire frame** — `[4B payload_len LE][1B opcode = 0x43][payload]`,
///    matching the bytes emitted on the WebSocket by
///    `pir_runtime_core::protocol::Request::encode`. Auto-detected when
///    `frame.len() >= 5`, the leading u32 equals `frame.len() - 4`, and
///    `frame[4] == 0x43`.
/// 2. **Stripped payload** — `[1B opcode = 0x43][payload]`, the shape a
///    middleware that already peels the length envelope would expose.
///    Auto-detected when the full-frame check fails but `frame[0] == 0x43`.
/// 3. **Raw payload** — just `[payload]` (no envelope, no opcode). Used
///    as the fallback when neither (1) nor (2) match. Callers who pre-
///    strip the opcode should hit this branch.
///
/// # Output
///
/// A flat `Uint32Array` of length `num_groups × sub_queries_per_group`,
/// in `(group, sub_query)` row-major order — i.e. the first
/// `sub_queries_per_group` entries belong to group 0, the next slab to
/// group 1, and so on. JS callers reshape with the same
/// `sub_queries_per_group` they read elsewhere in the frame.
///
/// Symmetry-check pattern:
/// ```text
/// const counts = harmony_decode_counts(frameBytes);
/// const t = readTFromHintsResponseElsewhere(); // T from REQ_HARMONY_HINTS
/// const ok = counts.every(c => c === t - 1);   // privacy invariant
/// ```
///
/// # Errors
///
/// Returns `Err(JsError)` for: empty input, opcode not `0x43` (when the
/// envelope check fails on a non-payload-shaped buffer), truncated header
/// (< 6 payload bytes), per-group `count` declared larger than the
/// remaining payload, or any other inconsistency that would also trip
/// the canonical native decoder.
#[wasm_bindgen]
pub fn harmony_decode_counts(frame: &[u8]) -> Result<Vec<u32>, JsError> {
    let payload = strip_envelope(frame)
        .map_err(|e| JsError::new(&format!("harmony_decode_counts: {}", e)))?;
    decode_payload_counts(payload)
        .map_err(|e| JsError::new(&format!("harmony_decode_counts: {}", e)))
}

/// Inspect `frame` and return the payload slice — i.e. the bytes after
/// the optional `[4B length][1B opcode = 0x43]` prefix.
///
/// Detection priority:
/// 1. Try the full envelope: `frame.len() >= 5`,
///    `u32::from_le_bytes(frame[0..4]) == frame.len() - 4`, and
///    `frame[4] == 0x43`. Returns `&frame[5..]`.
/// 2. Else if `frame[0] == 0x43`: treat as `[opcode][payload]`,
///    return `&frame[1..]`.
/// 3. Else: treat the whole buffer as a raw payload.
///
/// Pulled into its own function so the unit tests can call it directly
/// without going through `JsError` (which panics on non-wasm targets).
fn strip_envelope(frame: &[u8]) -> Result<&[u8], String> {
    if frame.is_empty() {
        return Err("empty frame".into());
    }
    // Shape 1: full wire frame [4B len LE][1B opcode][payload].
    if frame.len() >= 5 {
        let declared_len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        if declared_len == frame.len() - 4 && frame[4] == OPCODE_HARMONY_BATCH_QUERY {
            return Ok(&frame[5..]);
        }
    }
    // Shape 2: stripped envelope, opcode kept: [1B opcode][payload].
    if frame[0] == OPCODE_HARMONY_BATCH_QUERY {
        return Ok(&frame[1..]);
    }
    // Shape 3: raw payload (no envelope, no opcode). We have no opcode
    // to sanity-check here — the per-group / count consistency checks
    // inside `decode_payload_counts` are what catch a misrouted buffer.
    Ok(frame)
}

/// Walk the `HarmonyBatchQuery` *payload* layout — see
/// `pir_runtime_core::protocol::decode_harmony_batch_query` for the
/// canonical reader. This function only retains the per-group sub-query
/// `count` values; it intentionally drops `level`, `round_id`,
/// `group_id`, the actual index arrays, and the trailing `db_id` byte
/// because the wire-explorer's symmetry check only needs the counts.
///
/// Wire format being decoded (LE everywhere):
/// ```text
/// [1B level]
/// [2B round_id]
/// [2B num_groups]
/// [1B sub_queries_per_group]
/// per group (num_groups times):
///   [1B group_id]
///   per sub_query (sub_queries_per_group times):
///     [4B count][count × 4B u32 indices]
/// [optional 1B db_id, present iff non-zero]
/// ```
fn decode_payload_counts(data: &[u8]) -> Result<Vec<u32>, String> {
    // Header: 1 + 2 + 2 + 1 = 6 bytes.
    if data.len() < 6 {
        return Err("payload too short for HarmonyBatchQuery header (<6 bytes)".into());
    }
    // We don't surface level / round_id from this helper, but we still
    // consume their byte positions so `pos` matches the canonical
    // decoder's cursor exactly.
    let _level = data[0];
    let _round_id = u16::from_le_bytes([data[1], data[2]]);
    let num_groups = u16::from_le_bytes([data[3], data[4]]) as usize;
    let sub_queries_per_group = data[5] as usize;
    let mut pos = 6usize;
    let mut counts = Vec::with_capacity(num_groups.saturating_mul(sub_queries_per_group));
    for g in 0..num_groups {
        if pos >= data.len() {
            return Err(format!(
                "truncated batch: missing group_id for group #{}",
                g
            ));
        }
        // Consume the group_id byte (not surfaced).
        let _group_id = data[pos];
        pos += 1;
        for s in 0..sub_queries_per_group {
            if pos + 4 > data.len() {
                return Err(format!(
                    "truncated batch: missing 4B count for group #{} sub_query #{}",
                    g, s
                ));
            }
            let count =
                u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            // Bounds-check the indices block declared by `count`, even
            // though we skip the bytes themselves. Catching this here
            // (vs. silently returning a count that points past EOF)
            // gives the wire-explorer a clear "frame inconsistent" error
            // instead of an apparently-fine count that fails further on.
            let indices_bytes = (count as usize).checked_mul(4).ok_or_else(|| {
                format!("count overflow in group #{} sub_query #{}: {}", g, s, count)
            })?;
            if pos + indices_bytes > data.len() {
                return Err(format!(
                    "truncated batch: group #{} sub_query #{} declared count={} \
                     needs {} bytes, only {} remain",
                    g,
                    s,
                    count,
                    indices_bytes,
                    data.len() - pos
                ));
            }
            pos += indices_bytes;
            counts.push(count);
        }
    }
    // Trailing `db_id` byte is optional — present iff non-zero in the
    // encoder, absent otherwise. Either way it doesn't affect counts.
    Ok(counts)
}

// Native-only test module — the parity tests below import
// `pir_runtime_core` to round-trip fixtures through the canonical
// encoder, and that crate (libdpf, memmap2, server-side deps) does not
// compile to `wasm32-unknown-unknown`. Matches the dev-dependency
// target-gate in `Cargo.toml`.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
