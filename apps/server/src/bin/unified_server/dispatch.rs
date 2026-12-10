use crate::front::{spawn_heavy, Frame};
use crate::harmony_hints::*;
use crate::io::*;
use crate::onion::PirCommand;
use crate::state::{UnifiedServerData, V2HalfPending};
use crate::unsafe_debug_log;
use pir_runtime_core::channel::Session;
use runtime::hint_pool;
use runtime::onionpir::*;
use runtime::protocol::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;

/// Every request the shared front does not answer: the engines' requests,
/// and an error for a variant none of them serves.
pub(crate) async fn handle_variant<S>(server: Arc<UnifiedServerData>, frame: Frame<'_, S>)
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send,
{
    let Frame {
        payload,
        sink,
        channel_session,
        request_was_encrypted: _,
        role_name,
        client_id,
        peer,
        gas_balance: _,
        client_supports_chunks,
        free_pool,
    } = frame;
    let variant = payload[0];
    let body = &payload[1..];
    // Route by variant byte
    match variant {
        // ── DPF batch queries (both roles) ──────────────────
        REQ_INDEX_BATCH => {
            if let Ok(Request::IndexBatch(q)) = Request::decode(payload) {
                let s = Arc::clone(&server);
                // Not `spawn_heavy`: a DPF query can wait for another query's
                // scan, which a job on the free pool must not do. The scan
                // alone runs on that pool (`ScanBatcher::scan`).
                let resp = tokio::task::spawn_blocking(move || {
                    let db = match s.state.get_db(q.db_id) {
                        Some(db) => db,
                        None => return Response::Error(format!("unknown db_id {}", q.db_id)),
                    };
                    let t = Instant::now();
                    let n = q.keys.len();
                    let (batch, dpf_sum, fetch_sum) =
                        s.process_index_batch(&q, db, free_pool.as_deref());
                    let wall = t.elapsed();
                    unsafe_debug_log!(
                        "[index] db={} {} groups {:.2?} | dpf {:.2?} fetch+xor {:.2?}",
                        q.db_id,
                        n,
                        wall,
                        dpf_sum,
                        fetch_sum
                    );
                    Response::IndexBatch(batch)
                })
                .await
                .unwrap();
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        }
        REQ_CHUNK_BATCH => {
            if let Ok(Request::ChunkBatch(q)) = Request::decode(payload) {
                let s = Arc::clone(&server);
                let resp = tokio::task::spawn_blocking(move || {
                    let db = match s.state.get_db(q.db_id) {
                        Some(db) => db,
                        None => return Response::Error(format!("unknown db_id {}", q.db_id)),
                    };
                    let t = Instant::now();
                    let n = q.keys.len();
                    let round = q.round_id;
                    let (batch, dpf_sum, fetch_sum) =
                        s.process_chunk_batch(&q, db, free_pool.as_deref());
                    let wall = t.elapsed();
                    unsafe_debug_log!(
                        "[chunk] db={} r{} {} groups {:.2?} | dpf {:.2?} fetch+xor {:.2?}",
                        q.db_id,
                        round,
                        n,
                        wall,
                        dpf_sum,
                        fetch_sum
                    );
                    Response::ChunkBatch(batch)
                })
                .await
                .unwrap();
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        }

        // (0x31 REQ_MERKLE_SIBLING_BATCH / 0x32 REQ_MERKLE_TREE_TOP
        //  retired — legacy global N-ary tree Merkle. The per-bucket
        //  bin Merkle arms below are the active scheme.)

        // ── Per-bucket bin Merkle sibling batch queries ──────
        REQ_BUCKET_MERKLE_SIB_BATCH => {
            if let Ok(Request::BucketMerkleSibBatch(q)) = Request::decode(payload) {
                let s = Arc::clone(&server);
                let resp = tokio::task::spawn_blocking(move || {
                    let db = match s.state.get_db(q.db_id) {
                        Some(db) if db.has_bucket_merkle() => db,
                        _ => {
                            return Response::Error(format!("db {} has no bucket merkle", q.db_id))
                        }
                    };
                    let t = Instant::now();
                    let n = q.keys.len();
                    // round_id encodes: table_type * 100 + level
                    let table_type = q.round_id / 100;
                    let level = (q.round_id % 100) as usize;
                    let sib_tables = if table_type == 0 {
                        &db.bucket_merkle_index_siblings
                    } else {
                        &db.bucket_merkle_chunk_siblings
                    };
                    if level >= sib_tables.len() {
                        return Response::Error(format!("bucket merkle: invalid level {}", level));
                    }
                    let sib = &sib_tables[level];
                    let (batch, dpf_sum, fetch_sum) =
                        s.process_generic_batch(&q, sib, free_pool.as_deref());
                    let wall = t.elapsed();
                    unsafe_debug_log!(
                        "[bkt-merkle-sib] db={} T{} L{} {} groups {:.2?} | dpf {:.2?} fetch {:.2?}",
                        q.db_id,
                        table_type,
                        level,
                        n,
                        wall,
                        dpf_sum,
                        fetch_sum
                    );
                    Response::BucketMerkleSibBatch(batch)
                })
                .await
                .unwrap();
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        }

        // ── Per-bucket Merkle tree-tops fetch ────────────────
        REQ_BUCKET_MERKLE_TREE_TOPS => {
            // Optional db_id byte: payload[1] if present, else 0.
            let db_id = if payload.len() > 1 { payload[1] } else { 0 };
            let db = server.state.get_db(db_id);
            let tops = db.and_then(|d| d.bucket_merkle_tree_tops.as_ref());
            if let Some(tops) = tops {
                let payload_len = 1 + tops.len();
                let mut msg = Vec::with_capacity(4 + payload_len);
                msg.extend_from_slice(&(payload_len as u32).to_le_bytes());
                msg.push(RESP_BUCKET_MERKLE_TREE_TOPS);
                msg.extend_from_slice(tops);
                // Tree-top blobs for the live main database are
                // larger than a browser-safe WebSocket frame.
                // All current SDK transports reassemble the
                // shared CHUNK_MAGIC envelope, so use it here
                // unconditionally rather than allowing a large
                // single-frame write to stall until the
                // pre-authorization deadline.
                if let Err(error) =
                    send_resp_chunked(sink, channel_session.as_mut(), msg, true).await
                {
                    unsafe_debug_log!("[{}] bucket Merkle tree-tops send error: {}", peer, error);
                    return;
                }
                unsafe_debug_log!("[bkt-merkle-tops] db={} sent {} bytes", db_id, tops.len());
            } else {
                let err = Response::Error(format!("db {} has no bucket merkle tree-tops", db_id));
                let _ = send_resp(sink, channel_session.as_mut(), err.encode()).await;
            }
        }

        // ── HarmonyPIR ────────────────────────────────────────
        // Hint requests reach here only with `--serve-hints`,
        // query requests only with `--serve-queries` (the gate
        // in `serve.rs`); the role does not matter.
        REQ_HARMONY_GET_INFO => {
            let _ = send_resp(
                sink,
                channel_session.as_mut(),
                Response::HarmonyInfo(server.server_info()).encode(),
            )
            .await;
        }
        REQ_HARMONY_HINTS => {
            if let Ok(Request::HarmonyHints(hint_req)) = Request::decode(payload) {
                if hint_pool::prp_backend_is_256(hint_req.prp_backend) {
                    let resp = Response::Error(
                        "256-bit PRP backend requires REQ_HARMONY_HINTS_256 (0x49)".into(),
                    );
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                handle_harmony_hints_stream(
                    server,
                    free_pool,
                    sink,
                    channel_session,
                    peer,
                    hint_req.db_id,
                    hint_req.level,
                    hint_req.group_ids,
                    hint_req.prp_backend,
                    hint_req.prp_key.to_vec(),
                )
                .await;
            }
        }
        REQ_HARMONY_HINTS_256 => {
            if let Ok(Request::HarmonyHints256(hint_req)) = Request::decode(payload) {
                if !hint_pool::prp_backend_is_256(hint_req.prp_backend) {
                    let resp = Response::Error(
                        "REQ_HARMONY_HINTS_256 (0x49) requires a 256-bit PRP backend".into(),
                    );
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                handle_harmony_hints_stream(
                    server,
                    free_pool,
                    sink,
                    channel_session,
                    peer,
                    hint_req.db_id,
                    hint_req.level,
                    hint_req.group_ids,
                    hint_req.prp_backend,
                    hint_req.prp_key.to_vec(),
                )
                .await;
            } else {
                let resp = Response::Error("256-bit hint request decode error".into());
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        }
        REQ_HARMONY_HINTS_V2 => match Request::decode(payload) {
            Ok(Request::HarmonyHintsV2(h)) => {
                handle_harmony_hints_pool_full(
                    &server,
                    sink,
                    channel_session,
                    peer,
                    h.db_id,
                    false,
                )
                .await;
            }
            Ok(other) => {
                let resp =
                    Response::Error(format!("unexpected request type for V2 hints: {:?}", other));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
            Err(e) => {
                let resp = Response::Error(format!("V2 hint request decode error: {}", e));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        },
        REQ_HARMONY_HINTS_V3 => match Request::decode(payload) {
            Ok(Request::HarmonyHintsV3(h)) => {
                handle_harmony_hints_pool_full(&server, sink, channel_session, peer, h.db_id, true)
                    .await;
            }
            Ok(other) => {
                let resp =
                    Response::Error(format!("unexpected request type for V3 hints: {:?}", other));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
            Err(e) => {
                let resp = Response::Error(format!("V3 hint request decode error: {}", e));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        },
        REQ_HARMONY_HINTS_V2_HALF => match Request::decode(payload) {
            Ok(Request::HarmonyHintsV2Half(h)) => {
                handle_harmony_hints_pool_half(
                    &server,
                    sink,
                    channel_session,
                    peer,
                    h.db_id,
                    h.session_token,
                    h.side,
                    false,
                )
                .await;
            }
            Ok(other) => {
                let resp = Response::Error(format!(
                    "unexpected request type for V2 half hints: {:?}",
                    other
                ));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
            Err(e) => {
                let resp = Response::Error(format!("V2 half hint request decode error: {}", e));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        },
        REQ_HARMONY_HINTS_V3_HALF => match Request::decode(payload) {
            Ok(Request::HarmonyHintsV3Half(h)) => {
                handle_harmony_hints_pool_half(
                    &server,
                    sink,
                    channel_session,
                    peer,
                    h.db_id,
                    h.session_token,
                    h.side,
                    true,
                )
                .await;
            }
            Ok(other) => {
                let resp = Response::Error(format!(
                    "unexpected request type for V3 half hints: {:?}",
                    other
                ));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
            Err(e) => {
                let resp = Response::Error(format!("V3 half hint request decode error: {}", e));
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        },
        REQ_HARMONY_BATCH_QUERY => {
            if let Ok(Request::HarmonyBatchQuery(q)) = Request::decode(payload) {
                // Validate db_id before dispatching to a worker.
                if server.state.get_db(q.db_id).is_none() {
                    let resp = Response::Error(format!("unknown db_id {}", q.db_id));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                let t = Instant::now();
                let n = q.items.len();
                let level = q.level;
                let db_id = q.db_id;
                let s = Arc::clone(&server);
                let resp = spawn_heavy(&free_pool, move || s.handle_harmony_batch_query(&q))
                    .await
                    .unwrap();
                unsafe_debug_log!(
                    "[harmony-batch] db={} L{} {} groups in {:.2?}",
                    db_id,
                    level,
                    n,
                    t.elapsed()
                );
                // Harmony batch responses scale as K × (T−1) ×
                // entry_size (~4 MiB per level against the live
                // main database), far above both the 512 KiB
                // single-message cap and the 2 MiB write-buffer
                // cap.  A single large WebSocket message would
                // wedge the sink (WriteBufferFull) and the
                // previously swallowed error left the client
                // waiting forever.  Every current SDK transport
                // reassembles the shared CHUNK_MAGIC envelope,
                // so always chunk this response, exactly like the
                // bucket tree-tops preflight above.
                if let Err(error) =
                    send_resp_chunked(sink, channel_session.as_mut(), resp.encode(), true).await
                {
                    unsafe_debug_log!("[{}] harmony-batch response send error: {}", peer, error);
                }
            }
        }
        // ── OnionPIR (primary only, if available) ────────────
        REQ_REGISTER_KEYS if server.has_any_onionpir() => match RegisterKeysMsg::decode(body) {
            Ok(keys_msg) => {
                let db_id = keys_msg.db_id;
                let tx = match server.onionpir_tx_for(db_id) {
                    Some(t) => t.clone(),
                    None => {
                        let resp =
                            Response::Error(format!("OnionPIR not available for db_id={}", db_id));
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                        return;
                    }
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(PirCommand::RegisterKeys {
                        client_id,
                        galois_keys: keys_msg.galois_keys,
                        gsw_keys: keys_msg.gsw_keys,
                        reply: reply_tx,
                    })
                    .await;
                match reply_rx.await {
                    Ok(true) => {
                        let mut resp = Vec::with_capacity(5);
                        resp.extend_from_slice(&1u32.to_le_bytes());
                        resp.push(RESP_KEYS_ACK);
                        let _ = send_resp(sink, channel_session.as_mut(), resp).await;
                    }
                    Ok(false) => {
                        let resp = Response::Error(
                            "OnionPIR keys rejected: not the wire format of this server's parameters"
                                .to_string(),
                        );
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                    Err(_) => {
                        let resp = Response::Error("OnionPIR worker unavailable".to_string());
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                }
            }
            Err(error) => {
                let response =
                    Response::Error(format!("OnionPIR key registration decode error: {error}"));
                let _ = send_resp(sink, channel_session.as_mut(), response.encode()).await;
            }
        },
        REQ_ONIONPIR_INDEX_QUERY if server.has_any_onionpir() => {
            if let Ok(batch) = OnionPirBatchQuery::decode(body) {
                let tx = match server.onionpir_tx_for(batch.db_id) {
                    Some(t) => t.clone(),
                    None => {
                        let resp = Response::Error(format!(
                            "OnionPIR not available for db_id={}",
                            batch.db_id
                        ));
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                        return;
                    }
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(PirCommand::AnswerBatch {
                        client_id,
                        level: 0,
                        round_id: batch.round_id,
                        queries: batch.queries,
                        reply: reply_tx,
                    })
                    .await;
                match reply_rx.await {
                    Ok(Ok(results)) => {
                        let result_msg = OnionPirBatchResult {
                            round_id: batch.round_id,
                            results,
                        };
                        let _ = send_resp_chunked(
                            sink,
                            channel_session.as_mut(),
                            result_msg.encode(RESP_ONIONPIR_INDEX_RESULT),
                            client_supports_chunks,
                        )
                        .await;
                    }
                    Ok(Err(reason)) => {
                        let resp = Response::Error(format!("OnionPIR batch rejected: {reason}"));
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                    Err(_) => {
                        let resp = Response::Error("OnionPIR worker unavailable".to_string());
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                }
            }
        }
        REQ_ONIONPIR_CHUNK_QUERY if server.has_any_onionpir() => {
            if let Ok(batch) = OnionPirBatchQuery::decode(body) {
                let tx = match server.onionpir_tx_for(batch.db_id) {
                    Some(t) => t.clone(),
                    None => {
                        let resp = Response::Error(format!(
                            "OnionPIR not available for db_id={}",
                            batch.db_id
                        ));
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                        return;
                    }
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(PirCommand::AnswerBatch {
                        client_id,
                        level: 1,
                        round_id: batch.round_id,
                        queries: batch.queries,
                        reply: reply_tx,
                    })
                    .await;
                match reply_rx.await {
                    Ok(Ok(results)) => {
                        let result_msg = OnionPirBatchResult {
                            round_id: batch.round_id,
                            results,
                        };
                        let _ = send_resp_chunked(
                            sink,
                            channel_session.as_mut(),
                            result_msg.encode(RESP_ONIONPIR_CHUNK_RESULT),
                            client_supports_chunks,
                        )
                        .await;
                    }
                    Ok(Err(reason)) => {
                        let resp = Response::Error(format!("OnionPIR batch rejected: {reason}"));
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                    Err(_) => {
                        let resp = Response::Error("OnionPIR worker unavailable".to_string());
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                }
            }
        }
        REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP if server.has_any_onionpir_merkle() => {
            // Optional db_id byte: payload[1] if present, else 0.
            let db_id = if payload.len() > 1 { payload[1] } else { 0 };
            let om = match server.onionpir_merkle_for(db_id) {
                Some(om) => om,
                None => {
                    let resp = Response::Error(format!(
                        "OnionPIR Merkle not available for db_id={}",
                        db_id
                    ));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
            };
            // Per-group redesign: one consolidated 155-tree
            // tree-top blob, served whole on either request.
            let top = &om.tree_tops;
            let payload_len = 1 + top.len();
            let mut msg = Vec::with_capacity(4 + payload_len);
            msg.extend_from_slice(&(payload_len as u32).to_le_bytes());
            msg.push(RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP);
            msg.extend_from_slice(top);
            let _ = send_resp_chunked(sink, channel_session.as_mut(), msg, client_supports_chunks)
                .await;
            unsafe_debug_log!(
                "[onion-merkle-tree-tops] db={} (index req) sent {} bytes",
                db_id,
                top.len()
            );
        }
        REQ_ONIONPIR_MERKLE_DATA_TREE_TOP if server.has_any_onionpir_merkle() => {
            // Optional db_id byte: payload[1] if present, else 0.
            let db_id = if payload.len() > 1 { payload[1] } else { 0 };
            let om = match server.onionpir_merkle_for(db_id) {
                Some(om) => om,
                None => {
                    let resp = Response::Error(format!(
                        "OnionPIR Merkle not available for db_id={}",
                        db_id
                    ));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
            };
            // Per-group redesign: one consolidated 155-tree
            // tree-top blob, served whole on either request.
            let top = &om.tree_tops;
            let payload_len = 1 + top.len();
            let mut msg = Vec::with_capacity(4 + payload_len);
            msg.extend_from_slice(&(payload_len as u32).to_le_bytes());
            msg.push(RESP_ONIONPIR_MERKLE_DATA_TREE_TOP);
            msg.extend_from_slice(top);
            let _ = send_resp_chunked(sink, channel_session.as_mut(), msg, client_supports_chunks)
                .await;
            unsafe_debug_log!(
                "[onion-merkle-tree-tops] db={} (data req) sent {} bytes",
                db_id,
                top.len()
            );
        }
        REQ_ONIONPIR_MERKLE_INDEX_SIBLING if server.has_any_onionpir() => {
            // round_id encoding: sibling_level * 100 + pbc_round_index
            // Per-DB: the db_id trailer in the batch message selects the
            // OnionPIR worker and its per-bin Merkle sibling levels.
            if let Ok(batch) = OnionPirBatchQuery::decode(body) {
                if server.onionpir_merkle_for(batch.db_id).is_none() {
                    let resp = Response::Error(format!(
                        "OnionPIR Merkle not available for db_id={}",
                        batch.db_id
                    ));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                let tx = match server.onionpir_tx_for(batch.db_id) {
                    Some(t) => t.clone(),
                    None => return,
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(PirCommand::AnswerBatch {
                        client_id,
                        level: 10, // worker: INDEX per-group siblings
                        round_id: batch.round_id,
                        queries: batch.queries,
                        reply: reply_tx,
                    })
                    .await;
                match reply_rx.await {
                    Ok(Ok(results)) => {
                        let result_msg = OnionPirBatchResult {
                            round_id: batch.round_id,
                            results,
                        };
                        let _ = send_resp_chunked(
                            sink,
                            channel_session.as_mut(),
                            result_msg.encode(RESP_ONIONPIR_MERKLE_INDEX_SIBLING),
                            client_supports_chunks,
                        )
                        .await;
                    }
                    Ok(Err(reason)) => {
                        let resp = Response::Error(format!("OnionPIR batch rejected: {reason}"));
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                    Err(_) => {
                        let resp = Response::Error("OnionPIR worker unavailable".to_string());
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                }
            }
        }
        REQ_ONIONPIR_MERKLE_DATA_SIBLING
            if server.has_any_onionpir() && server.has_any_onionpir_merkle() =>
        {
            // round_id encoding: sibling_level * 100 + pbc_round_index
            // Data siblings start after index siblings in the worker's server array.
            if let Ok(batch) = OnionPirBatchQuery::decode(body) {
                if server.onionpir_merkle_for(batch.db_id).is_none() {
                    let resp = Response::Error(format!(
                        "OnionPIR Merkle not available for db_id={}",
                        batch.db_id
                    ));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                let tx = match server.onionpir_tx_for(batch.db_id) {
                    Some(t) => t.clone(),
                    None => return,
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(PirCommand::AnswerBatch {
                        client_id,
                        level: 11, // worker: DATA per-group siblings
                        round_id: batch.round_id,
                        queries: batch.queries,
                        reply: reply_tx,
                    })
                    .await;
                match reply_rx.await {
                    Ok(Ok(results)) => {
                        let result_msg = OnionPirBatchResult {
                            round_id: batch.round_id,
                            results,
                        };
                        let _ = send_resp_chunked(
                            sink,
                            channel_session.as_mut(),
                            result_msg.encode(RESP_ONIONPIR_MERKLE_DATA_SIBLING),
                            client_supports_chunks,
                        )
                        .await;
                    }
                    Ok(Err(reason)) => {
                        let resp = Response::Error(format!("OnionPIR batch rejected: {reason}"));
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                    Err(_) => {
                        let resp = Response::Error("OnionPIR worker unavailable".to_string());
                        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    }
                }
            }
        }

        // ── Unsupported ──────────────────────────────────────
        _ => {
            let resp = Response::Error(format!(
                "unsupported request 0x{:02x} for {} role",
                variant, role_name
            ));
            let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_harmony_hints_stream<S>(
    server: Arc<UnifiedServerData>,
    free_pool: Option<Arc<rayon::ThreadPool>>,
    sink: &mut S,
    channel_session: &mut Option<Session>,
    peer: SocketAddr,
    db_id: u8,
    level: u8,
    group_ids: Vec<u8>,
    prp_backend: u8,
    prp_key: Vec<u8>,
) where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send,
{
    let t_start = Instant::now();
    let num = group_ids.len();
    if let Err(msg) = hint_pool::validate_prp_backend(prp_backend) {
        let resp = Response::Error(msg);
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    }
    match server.state.get_db(db_id) {
        None => {
            let resp = Response::Error(format!("unknown db_id {}", db_id));
            let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            return;
        }
        Some(db) => {
            if let Err(msg) = validate_harmony_hints_request(db, level, &group_ids) {
                let resp = Response::Error(msg);
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                return;
            }
        }
    }
    let s = Arc::clone(&server);
    let slots = free_pool
        .as_ref()
        .map_or_else(rayon::current_num_threads, |pool| {
            pool.current_num_threads()
        });
    let (tx, mut rx) = tokio::sync::mpsc::channel::<HintRecord>(slots);
    tokio::task::spawn_blocking(move || {
        let db = s.state.get_db(db_id).expect("db_id checked before spawn");
        stream_hints(
            db,
            free_pool.as_deref(),
            &prp_key,
            prp_backend,
            level,
            &group_ids,
            &tx,
        );
    });

    let mut sent = 0;
    let mut batches = 0usize;
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut pending_bytes = 0usize;
    while let Some((group_id, n, t, m, flat_hints)) = rx.recv().await {
        let hint_len = 1 + 1 + 4 + 4 + 4 + flat_hints.len();
        let mut record = Vec::with_capacity(4 + hint_len);
        record.extend_from_slice(&(hint_len as u32).to_le_bytes());
        record.push(RESP_HARMONY_HINTS);
        record.push(group_id);
        record.extend_from_slice(&n.to_le_bytes());
        record.extend_from_slice(&t.to_le_bytes());
        record.extend_from_slice(&m.to_le_bytes());
        record.extend_from_slice(&flat_hints);
        pending_bytes += record.len();
        pending.push(record);
        if pending_bytes >= HINT_BATCH_BYTES {
            let batch = std::mem::take(&mut pending);
            pending_bytes = 0;
            if let Err(e) = send_resp_batch(sink, channel_session.as_mut(), batch).await {
                unsafe_debug_log!("[{}] Send error: {}", peer, e);
                break;
            }
            batches += 1;
        }
        sent += 1;
    }
    if !pending.is_empty() {
        if let Err(e) = send_resp_batch(sink, channel_session.as_mut(), pending).await {
            unsafe_debug_log!("[{}] Final-batch send error: {}", peer, e);
        } else {
            batches += 1;
        }
    }
    unsafe_debug_log!(
        "[harmony-hint] db={} L{} {}/{} groups in {:.2?} ({} WS batches)",
        db_id,
        level,
        sent,
        num,
        t_start.elapsed(),
        batches
    );
}

#[allow(clippy::too_many_arguments)]
async fn flush_pool_frames<S>(
    sink: &mut S,
    channel_session: &mut Option<Session>,
    peer: SocketAddr,
    key_preamble: &[u8],
    first: &[Vec<u8>],
    second: &[Vec<u8>],
    log_label: &str,
) -> Option<(usize, usize)>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send,
{
    if let Err(e) = send_resp(sink, channel_session.as_mut(), key_preamble.to_vec()).await {
        unsafe_debug_log!("[{}] {} preamble send error: {}", peer, log_label, e);
        return None;
    }
    let mut sent = 0usize;
    let mut batches = 0usize;
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut pending_bytes = 0usize;
    'outer: for part in 0..2 {
        let slice = if part == 0 { first } else { second };
        for frame in slice {
            pending_bytes += frame.len();
            pending.push(frame.clone());
            if pending_bytes >= HINT_BATCH_BYTES {
                let batch = std::mem::take(&mut pending);
                pending_bytes = 0;
                if let Err(e) = send_resp_batch(sink, channel_session.as_mut(), batch).await {
                    unsafe_debug_log!("[{}] {} frame batch send error: {}", peer, log_label, e);
                    break 'outer;
                }
                batches += 1;
            }
            sent += 1;
        }
    }
    if !pending.is_empty() {
        if let Err(e) = send_resp_batch(sink, channel_session.as_mut(), pending).await {
            unsafe_debug_log!("[{}] {} final-batch send error: {}", peer, log_label, e);
        } else {
            batches += 1;
        }
    }
    let terminal_len: u32 = 2;
    let mut terminal = Vec::with_capacity(4 + terminal_len as usize);
    terminal.extend_from_slice(&terminal_len.to_le_bytes());
    terminal.push(RESP_HARMONY_HINTS);
    terminal.push(0xFFu8);
    let _ = send_resp(sink, channel_session.as_mut(), terminal).await;
    Some((sent, batches))
}

async fn handle_harmony_hints_pool_full<S>(
    server: &UnifiedServerData,
    sink: &mut S,
    channel_session: &mut Option<Session>,
    peer: SocketAddr,
    db_id: u8,
    is_v3: bool,
) where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send,
{
    let label = if is_v3 { "V3" } else { "V2" };
    let t_start = Instant::now();
    if server.state.get_db(db_id).is_none() {
        let resp = Response::Error(format!("unknown db_id {}", db_id));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    }
    let Some(pool) = server.hint_pools.get(&db_id) else {
        let resp = Response::Error(format!("{label} hints not available for db_id {db_id}"));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    };
    if hint_pool::prp_backend_is_256(pool.prp_backend()) != is_v3 {
        let resp = Response::Error(format!("{label} hint pool temporarily empty/unavailable"));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    }
    let Some(entry) = pool.try_take() else {
        let resp = Response::Error(format!("{label} hint pool temporarily empty/unavailable"));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    };
    if entry.prp_key_256.is_some() != is_v3 {
        let resp = Response::Error(format!("{label} hint pool temporarily empty/unavailable"));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    }
    if let Some((sent, batches)) = flush_pool_frames(
        sink,
        channel_session,
        peer,
        &entry.key_preamble,
        &entry.index_frames,
        &entry.chunk_frames,
        label,
    )
    .await
    {
        unsafe_debug_log!(
            "[harmony-hint-{}] db={} {} groups served from pool ({} WS batches) in {:.2?}",
            label,
            db_id,
            sent,
            batches,
            t_start.elapsed(),
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_harmony_hints_pool_half<S>(
    server: &UnifiedServerData,
    sink: &mut S,
    channel_session: &mut Option<Session>,
    peer: SocketAddr,
    db_id: u8,
    token: [u8; 16],
    side: u8,
    is_v3: bool,
) where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send,
{
    let label = if is_v3 { "V3" } else { "V2" };
    let t_start = Instant::now();
    if server.state.get_db(db_id).is_none() {
        let resp = Response::Error(format!("unknown db_id {}", db_id));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    }
    let Some(pool) = server.hint_pools.get(&db_id) else {
        let resp = Response::Error(format!(
            "{label} half hints not available for db_id {db_id}"
        ));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    };
    if hint_pool::prp_backend_is_256(pool.prp_backend()) != is_v3 {
        let resp = Response::Error(format!("{label} hint pool temporarily empty/unavailable"));
        let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        return;
    }

    let side_bit: u8 = 1 << side;
    let entry_arc: Arc<hint_pool::PoolEntry> = {
        let mut map = server.v2_half_pending.lock().await;
        match map.get_mut(&token) {
            Some(pend) => {
                if pend.entry.prp_key_256.is_some() != is_v3 {
                    drop(map);
                    let resp = Response::Error(format!(
                        "{label} half: session token belongs to an incompatible pool version"
                    ));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                if let Err(message) = validate_harmony_v2_half_database(pend.db_id, db_id) {
                    drop(map);
                    let resp = Response::Error(message);
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                if pend.sides_served & side_bit != 0 {
                    drop(map);
                    let resp = Response::Error(format!(
                        "{label} half: side {} already served for this token",
                        side
                    ));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                let arc = Arc::clone(&pend.entry);
                pend.sides_served |= side_bit;
                if pend.sides_served == 0b11 {
                    map.remove(&token);
                }
                arc
            }
            None => {
                let Some(entry) = pool.try_take() else {
                    drop(map);
                    let resp =
                        Response::Error(format!("{label} hint pool temporarily empty/unavailable"));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                };
                if entry.prp_key_256.is_some() != is_v3 {
                    drop(map);
                    let resp =
                        Response::Error(format!("{label} hint pool temporarily empty/unavailable"));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                    return;
                }
                let arc = Arc::new(entry);
                map.insert(
                    token,
                    V2HalfPending {
                        db_id,
                        entry: Arc::clone(&arc),
                        sides_served: side_bit,
                        created_at: Instant::now(),
                    },
                );
                arc
            }
        }
    };

    let frames: &[Vec<u8>] = if side == 0 {
        &entry_arc.index_frames
    } else {
        &entry_arc.chunk_frames
    };
    if let Some((sent, batches)) = flush_pool_frames(
        sink,
        channel_session,
        peer,
        &entry_arc.key_preamble,
        frames,
        &[],
        label,
    )
    .await
    {
        let side_name = if side == 0 { "INDEX" } else { "CHUNK" };
        unsafe_debug_log!(
            "[harmony-hint-{}-half] db={} side={} {} groups served from pool ({} WS batches) in {:.2?}",
            label, db_id, side_name, sent, batches, t_start.elapsed(),
        );
    }
}
