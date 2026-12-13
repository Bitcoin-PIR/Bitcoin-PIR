//! Shared wire-protocol helpers for PIR clients.
//!
//! All three native clients (`DpfClient`, `HarmonyClient`, `OnionClient`) speak
//! to the same `unified_server` binary and share a handful of primitives:
//!
//! * the `[4B len LE][1B variant][payload]` request frame,
//! * the `REQ_GET_DB_CATALOG` / `RESP_DB_CATALOG` shape defined by
//!   [`runtime::protocol`], and
//! * the generic `RESP_ERROR = 0xff` envelope the server uses for soft errors.
//!
//! Centralising them here keeps the clients in lock-step with the server's
//! wire format — previously each client maintained its own copy of
//! `decode_catalog`, and three separate off-by-one fixes had to be tracked
//! whenever the catalog layout changed.

use crate::transport::PirTransport;
use pir_sdk::{
    DatabaseCatalog, DatabaseInfo, DatabaseKind, DbSchema, PirError, PirResult, ScriptHash,
    ScriptKey, SyncPlan,
};

pub(crate) fn v2_script_keys(script_hashes: &[ScriptHash]) -> Vec<ScriptKey> {
    script_hashes
        .iter()
        .copied()
        .map(ScriptKey::Hash160)
        .collect()
}

pub(crate) fn validate_script_keys(db: &DatabaseInfo, keys: &[ScriptKey]) -> PirResult<()> {
    if let Some((index, _)) = keys
        .iter()
        .enumerate()
        .find(|(_, key)| key.schema() != db.schema)
    {
        return Err(PirError::InvalidScriptHash(format!(
            "script key {index} has schema {}, but DB {} uses schema {}",
            keys[index].schema_version(),
            db.db_id,
            db.schema_version()
        )));
    }
    Ok(())
}

/// The one schema of a key batch. An empty batch plans as DB V3, the schema
/// of the production databases.
pub(crate) fn batch_schema(keys: &[ScriptKey]) -> PirResult<DbSchema> {
    let schema = keys.first().map_or(DbSchema::V3, ScriptKey::schema);
    match keys.iter().position(|key| key.schema() != schema) {
        Some(index) => Err(PirError::InvalidScriptHash(format!(
            "script key {index} has schema {}, but key 0 has schema {}",
            keys[index].schema_version(),
            keys[0].schema_version()
        ))),
        None => Ok(schema),
    }
}

/// Check, before any network work, that every step of `plan` names a catalog
/// database of one schema, the schema of `keys`. A chain never crosses
/// schemas: a snapshot result cannot be merged with a delta of the other.
pub(crate) fn validate_sync_plan(
    catalog: &DatabaseCatalog,
    plan: &SyncPlan,
    keys: &[ScriptKey],
) -> PirResult<()> {
    let mut plan_schema = None;
    for step in &plan.steps {
        let db = catalog
            .get(step.db_id)
            .ok_or(PirError::DatabaseNotFound(step.db_id))?;
        validate_script_keys(db, keys)?;
        if *plan_schema.get_or_insert(db.schema) != db.schema {
            return Err(PirError::InvalidState(format!(
                "sync plan mixes DB schemas at {} (db_id {})",
                step.name, step.db_id
            )));
        }
    }
    Ok(())
}

// ─── Wire constants (mirror `runtime::protocol`) ────────────────────────────

/// Request-catalog variant byte. Supported by both Harmony roles
/// (hint + query) and the DPF/Onion `unified_server` builds — the match arm
/// in `unified_server.rs::REQ_GET_DB_CATALOG` runs before any role check.
pub(crate) const REQ_GET_DB_CATALOG: u8 = 0x02;

/// Successful catalog response variant.
pub(crate) const RESP_DB_CATALOG: u8 = 0x02;

/// Schema-aware catalog: every database, DB V3 included. The legacy
/// `REQ_GET_DB_CATALOG` answer carries the DB V2 entries only.
pub(crate) const REQ_GET_DB_CATALOG_V2: u8 = 0x16;

/// Successful schema-aware catalog response variant.
pub(crate) const RESP_DB_CATALOG_V2: u8 = 0x16;

/// Generic server-side error envelope:
/// `[0xff][4B reason_len LE][UTF-8 reason]`. Clients must short-circuit to a
/// server error before attempting to decode the success body.
pub(crate) const RESP_ERROR: u8 = 0xff;

/// Decode the runtime's canonical `RESP_ERROR` envelope.
///
/// `body` is the complete response body after the transport's outer 4-byte
/// record length has been removed. A malformed error is a decode failure, not
/// a best-effort string: accepting a short or trailing envelope would make it
/// possible for a custom transport to smuggle bytes into the next decoder.
pub(crate) fn decode_error_response_message<'a>(
    body: &'a [u8],
    context: &str,
) -> PirResult<Option<&'a str>> {
    if body.first().copied() != Some(RESP_ERROR) {
        return Ok(None);
    }
    if body.len() < 5 {
        return Err(PirError::Decode(format!(
            "{context}: truncated RESP_ERROR envelope"
        )));
    }
    let message_len = u32::from_le_bytes(body[1..5].try_into().unwrap()) as usize;
    let expected_len = 5usize
        .checked_add(message_len)
        .ok_or_else(|| PirError::Decode(format!("{context}: RESP_ERROR length overflow")))?;
    if body.len() != expected_len {
        return Err(PirError::Decode(format!(
            "{context}: RESP_ERROR length mismatch: envelope declares {message_len} message bytes, body has {}",
            body.len().saturating_sub(5)
        )));
    }
    let message = std::str::from_utf8(&body[5..]).map_err(|_| {
        PirError::Decode(format!("{context}: RESP_ERROR message is not valid UTF-8"))
    })?;
    Ok(Some(message))
}

/// Fail closed when `body` is a canonical `RESP_ERROR` response.
pub(crate) fn reject_error_response(body: &[u8], context: &str) -> PirResult<()> {
    match decode_error_response_message(body, context)? {
        Some(message) => Err(PirError::ServerError(format!("{context}: {message}"))),
        None => Ok(()),
    }
}

// ─── Request framing ────────────────────────────────────────────────────────

/// Build a `[4B len LE][1B variant][payload]` request frame.
///
/// This is the wrapper the server expects on every WebSocket message —
/// `WsConnection::send` just writes the buffer through, and `roundtrip()`
/// strips the outer length prefix from the response before returning.
pub(crate) fn encode_request(variant: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = 1 + payload.len();
    let mut buf = Vec::with_capacity(4 + total_len);
    buf.extend_from_slice(&(total_len as u32).to_le_bytes());
    buf.push(variant);
    buf.extend_from_slice(payload);
    buf
}

// ─── Catalog fetch ──────────────────────────────────────────────────────────

/// Fetch the server's database catalog over `transport`.
///
/// Asks for the schema-aware catalog first. A server that predates it answers
/// `RESP_ERROR` and keeps the connection; the legacy request then returns all
/// such a server can hold, DB V2 entries. `rounds` receives the
/// `(request, response)` wire size of each exchange.
pub(crate) async fn request_catalog(
    transport: &mut dyn PirTransport,
    rounds: &mut Vec<(u64, u64)>,
) -> PirResult<DatabaseCatalog> {
    let mut response = catalog_round(transport, REQ_GET_DB_CATALOG_V2, rounds).await?;
    let mut expected = RESP_DB_CATALOG_V2;
    if response.first() == Some(&RESP_ERROR) {
        response = catalog_round(transport, REQ_GET_DB_CATALOG, rounds).await?;
        expected = RESP_DB_CATALOG;
    }
    reject_error_response(&response, "database catalog")?;
    match response.first() {
        None => Err(PirError::Protocol("empty catalog response".into())),
        Some(&variant) if variant == expected => decode_catalog(&response[1..]),
        Some(&variant) => Err(PirError::UnexpectedResponse {
            expected: "RESP_DB_CATALOG",
            actual: format!("0x{variant:02x}"),
        }),
    }
}

async fn catalog_round(
    transport: &mut dyn PirTransport,
    variant: u8,
    rounds: &mut Vec<(u64, u64)>,
) -> PirResult<Vec<u8>> {
    let request = encode_request(variant, &[]);
    let response = transport.roundtrip(&request).await?;
    // `roundtrip` strips the 4-byte length prefix; add it back so the size
    // matches what a wire-level observer sees.
    rounds.push((
        request.len() as u64,
        (response.len() as u64).saturating_add(4),
    ));
    Ok(response)
}

// ─── Catalog decoding ───────────────────────────────────────────────────────

/// Decode a `DatabaseCatalog` from the body of a `RESP_DB_CATALOG` message.
///
/// `data` is expected to start at the first byte AFTER the `RESP_DB_CATALOG`
/// variant byte — callers slice off the leading byte before calling this.
///
/// Wire format matches `runtime::protocol::encode_db_catalog`:
/// `[1B num_dbs][entry...]*` where each entry is
/// `[1B db_id][1B db_type][1B name_len][name][29B fixed]`.
///
/// `num_dbs` is a single byte — a prior u16 read silently accepted
/// single-entry catalogs (since `db_id == 0x00` made the high byte zero)
/// but then pushed the cursor off-by-one into every subsequent field,
/// producing "truncated catalog name" against real servers.
pub(crate) fn decode_catalog(data: &[u8]) -> PirResult<DatabaseCatalog> {
    if data.is_empty() {
        return Err(PirError::Decode("catalog too short".into()));
    }
    let num_dbs = data[0] as usize;
    let mut pos = 1;
    let mut databases = Vec::with_capacity(num_dbs);

    for _ in 0..num_dbs {
        if pos + 3 > data.len() {
            return Err(PirError::Decode("truncated catalog entry header".into()));
        }
        let db_id = data[pos];
        pos += 1;
        let db_type = data[pos];
        pos += 1;
        let name_len = data[pos] as usize;
        pos += 1;
        if pos + name_len > data.len() {
            return Err(PirError::Decode("truncated catalog name".into()));
        }
        let name = String::from_utf8_lossy(&data[pos..pos + name_len]).into_owned();
        pos += name_len;

        // 29 fixed bytes: base_height(4) + height(4) + index_bins(4)
        // + chunk_bins(4) + index_k(1) + chunk_k(1) + tag_seed(8)
        // + dpf_n_index(1) + dpf_n_chunk(1) + has_bucket_merkle(1).
        if pos + 29 > data.len() {
            return Err(PirError::Decode("truncated catalog fields".into()));
        }
        let base_height = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let height = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let index_bins = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let chunk_bins = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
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
        let has_bucket_merkle = data[pos] != 0;
        pos += 1;

        let kind = if db_type == 1 {
            DatabaseKind::Delta { base_height }
        } else {
            DatabaseKind::Full
        };

        databases.push(DatabaseInfo {
            db_id,
            kind,
            name,
            height,
            index_bins,
            chunk_bins,
            index_k,
            chunk_k,
            tag_seed,
            dpf_n_index,
            dpf_n_chunk,
            has_bucket_merkle,
            // Patched from the trailing ext section below; defaults for a
            // legacy server that doesn't emit it.
            index_master_seed: 0,
            chunk_master_seed: 0,
            anchor_kind: 0,
            anchor_bytes: Vec::new(),
            schema: DbSchema::V2,
        });
    }

    // Trailing ext section (CATALOG_EXT_V1): per-entry master seeds + anchor.
    // Mirrors runtime::protocol::encode_db_catalog. Absent against a
    // pre-ext server — leave the defaults above.
    const CATALOG_EXT_V1: u8 = 0x01;
    if pos < data.len() && data[pos] == CATALOG_EXT_V1 {
        pos += 1;
        for db in databases.iter_mut() {
            if pos + 17 > data.len() {
                return Err(PirError::Decode("truncated catalog ext entry".into()));
            }
            db.index_master_seed = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            pos += 8;
            db.chunk_master_seed = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let kind = data[pos];
            pos += 1;
            let n = match kind {
                0 => 0usize,
                1 => 36usize,
                2 => 72usize,
                other => {
                    return Err(PirError::Decode(format!(
                        "unknown catalog anchor kind {}",
                        other
                    )))
                }
            };
            if pos + n > data.len() {
                return Err(PirError::Decode("truncated catalog anchor bytes".into()));
            }
            db.anchor_kind = kind;
            db.anchor_bytes = data[pos..pos + n].to_vec();
            pos += n;
        }
    }
    const CATALOG_EXT_V2: u8 = 0x02;
    if pos < data.len() && data[pos] == CATALOG_EXT_V2 {
        pos += 1;
        for db in databases.iter_mut() {
            if pos + 3 > data.len() {
                return Err(PirError::Decode(
                    "truncated catalog schema extension".into(),
                ));
            }
            db.schema = match (data[pos], data[pos + 1], data[pos + 2]) {
                (2, 20, 8) => DbSchema::V2,
                (3, 32, 8) => DbSchema::V3,
                tuple => {
                    return Err(PirError::Decode(format!(
                        "invalid catalog schema tuple {tuple:?}"
                    )));
                }
            };
            pos += 3;
        }
    }

    // Refuse a database whose delivered seeds don't match its embedded
    // chain anchor (no-op for legacy DBs without an anchor).
    for db in &databases {
        validate_db_geometry(db)?;
        db.verify_anchor_seeds().map_err(|e| {
            PirError::Protocol(format!(
                "DB {} ({}) chain-anchor seed verification failed: {}",
                db.db_id, db.name, e
            ))
        })?;
    }
    Ok(DatabaseCatalog { databases })
}

/// Reject server-supplied database geometry that would wedge or crash
/// the client.
///
/// `index_k` / `chunk_k` feed the PBC planners (`derive_groups_3` /
/// `derive_int_groups_3`), which rejection-sample until they collect
/// 3 *distinct* groups mod k — with k < 3 that loop never terminates,
/// so a malicious or corrupted catalog could pin the client at 100 %
/// CPU forever (same trust boundary as the C2/C3 malicious-server
/// findings; production values are 75/80). Zero bins would turn the
/// downstream cuckoo bin hashing (`h % bins`) into a divide-by-zero
/// panic.
pub(crate) fn validate_db_geometry(db: &DatabaseInfo) -> PirResult<()> {
    if db.index_k < 3 || db.chunk_k < 3 {
        return Err(PirError::Decode(format!(
            "DB {} ({}) k out of range: index_k={} chunk_k={} (PBC planning needs k >= 3)",
            db.db_id, db.name, db.index_k, db.chunk_k
        )));
    }
    if db.index_bins == 0 || db.chunk_bins == 0 {
        return Err(PirError::Decode(format!(
            "DB {} ({}) has zero bins: index_bins={} chunk_bins={}",
            db.db_id, db.name, db.index_bins, db.chunk_bins
        )));
    }
    Ok(())
}

/// A catalog answer of full snapshots `(db_id, height)` as a wire frame (with
/// its length prefix), for the tests of the two-server clients. Entries carry
/// no extension block: seeds and anchor decode to their defaults, the schema
/// to DB V2.
#[cfg(test)]
pub(crate) fn test_catalog_frame(databases: &[(u8, u32)]) -> Vec<u8> {
    let mut frame = vec![0, 0, 0, 0, RESP_DB_CATALOG_V2, databases.len() as u8];
    for &(db_id, height) in databases {
        frame.extend_from_slice(&[db_id, 0, 4]);
        frame.extend_from_slice(b"main");
        frame.extend_from_slice(&0u32.to_le_bytes()); // base_height
        frame.extend_from_slice(&height.to_le_bytes());
        frame.extend_from_slice(&32u32.to_le_bytes()); // index_bins
        frame.extend_from_slice(&32u32.to_le_bytes()); // chunk_bins
        frame.extend_from_slice(&[4, 4]); // index_k, chunk_k
        frame.extend_from_slice(&0x1234u64.to_le_bytes()); // tag_seed
        frame.extend_from_slice(&[10, 10, 1]); // dpf_n_index, dpf_n_chunk, has_bucket_merkle
    }
    let payload_len = (frame.len() - 4) as u32;
    frame[..4].copy_from_slice(&payload_len.to_le_bytes());
    frame
}

#[cfg(test)]
mod tests;
