use crate::front::Frame;
use crate::io::*;
use crate::onion::PirCommand;
use crate::state::UnifiedServerData;
use crate::unsafe_debug_log;
use runtime::onionpir::*;
use runtime::protocol::*;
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
            // One consolidated tree-top blob, served whole on either
            // request.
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
            // One consolidated tree-top blob, served whole on either
            // request.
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
