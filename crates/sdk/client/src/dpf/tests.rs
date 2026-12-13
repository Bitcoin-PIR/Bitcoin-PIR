use super::*;
use crate::transport::mock::MockTransport;
use pir_db_attest::BuildKind;
use pir_sdk::DatabaseKind;
use std::sync::Mutex;

#[derive(Default)]
struct RecordingSyncProgress {
    events: Mutex<Vec<String>>,
}

impl pir_sdk::SyncProgress for RecordingSyncProgress {
    fn on_step_start(&self, step_index: usize, total_steps: usize, _description: &str) {
        self.events
            .lock()
            .unwrap()
            .push(format!("start:{step_index}/{total_steps}"));
    }

    fn on_step_progress(&self, step_index: usize, progress: f32) {
        self.events
            .lock()
            .unwrap()
            .push(format!("progress:{step_index}:{progress}"));
    }

    fn on_step_complete(&self, step_index: usize) {
        self.events
            .lock()
            .unwrap()
            .push(format!("step-complete:{step_index}"));
    }

    fn on_complete(&self, synced_height: u32) {
        self.events
            .lock()
            .unwrap()
            .push(format!("complete:{synced_height}"));
    }

    fn on_error(&self, error: &PirError) {
        self.events.lock().unwrap().push(format!("error:{error}"));
    }
}

#[tokio::test]
async fn malicious_dpf_provider_cannot_omit_an_expected_chunk() {
    let db_info = tiny_db_info();
    let empty_bin = vec![0u8; CHUNK_SLOT_SIZE * CHUNK_SLOTS_PER_BIN];
    let frame = make_batch_response_frame(
        RESP_CHUNK_BATCH,
        0,
        db_info.chunk_k as usize,
        CHUNK_CUCKOO_NUM_HASHES,
        &empty_bin,
    );
    let mut mock0 = MockTransport::new("wss://mock-0");
    let mut mock1 = MockTransport::new("wss://mock-1");
    mock0.enqueue_response(frame.clone());
    mock1.enqueue_response(frame);
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.connect_with_transport(Box::new(mock0), Box::new(mock1));

    let error = client
        .query_chunk_level(&[5], &db_info)
        .await
        .expect_err("an intact frame that omits the requested CHUNK must fail closed");
    assert!(error.is_verification_failure(), "{error}");
}

#[test]
fn two_address_index_plan_fits_one_pbc_round() {
    let candidates = vec![[0, 1, 2], [1, 2, 3]];
    let (rounds, placements) = plan_index_pbc_rounds(&candidates, 4);
    assert_eq!(rounds.len(), 1);
    assert_eq!(placements.len(), 2);
    assert_ne!(placements[0].pbc_group, placements[1].pbc_group);
}

fn session_db_info() -> DatabaseInfo {
    DatabaseInfo {
        db_id: 7,
        kind: DatabaseKind::Full,
        name: "session-test".into(),
        height: 100,
        index_bins: 8,
        chunk_bins: 8,
        index_k: 1,
        chunk_k: 1,
        tag_seed: 0,
        dpf_n_index: 3,
        dpf_n_chunk: 3,
        has_bucket_merkle: true,
        index_master_seed: 1,
        chunk_master_seed: 2,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: pir_sdk::DbSchema::V2,
    }
}

fn session_roots(db: &DatabaseInfo) -> VerifiedDatabaseRoots {
    VerifiedDatabaseRoots {
        db_id: db.db_id,
        manifest_root: [0; 32],
        build_kind: BuildKind::Snapshot,
        from_height: db.base_height(),
        from_block_hash: [0; 32],
        height: db.height,
        block_hash: [1; 32],
        muhash: [2; 32],
        bucket_super_root: [3; 32],
        onion_super_root: [4; 32],
        onion_entry_size: 3328,
        params_hash: [5; 32],
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        builder_binary_sha256: [6; 32],
        builder_git_commit: "session-test".into(),
        onion_layout_v2: None,
    }
}

#[tokio::test]
async fn empty_sync_sends_no_query_frames() {
    let db = session_db_info();
    let mut client = DpfClient::new("mock://dpf-0", "mock://dpf-1");
    client.connect_with_transport(
        Box::new(MockTransport::new("mock://dpf-0")),
        Box::new(MockTransport::new("mock://dpf-1")),
    );
    // With the proof root and tree-tops in place no queued transport
    // responses are needed: an empty batch sends nothing while the sync
    // metadata is preserved.
    seed_verified_session(&mut client);
    let sync = client.sync(&[], None).await.unwrap();
    let recorder = RecordingSyncProgress::default();
    let progress = client
        .sync_with_progress(&[], None, &recorder)
        .await
        .unwrap();

    for result in [sync, progress] {
        assert!(result.results.is_empty());
        assert_eq!(result.synced_height, db.height);
        assert!(result.was_fresh_sync);
    }
    assert_eq!(
        recorder.events.lock().unwrap().as_slice(),
        [
            "start:0/1",
            "progress:0:1",
            "step-complete:0",
            "complete:100"
        ]
    );
    assert!(client.is_connected());
}

fn seed_verified_session(client: &mut DpfClient) -> u8 {
    let db = session_db_info();
    let db_id = db.db_id;
    client.catalog = Some(DatabaseCatalog {
        databases: vec![db.clone()],
    });
    client
        .install_verified_database_roots(session_roots(&db))
        .unwrap();
    client.verified_tree_tops.insert(
        db_id,
        vec![TreeTop {
            cache_from_level: 0,
            levels: vec![vec![[7; 32]]],
        }],
    );
    db_id
}

#[tokio::test]
async fn explicit_preflight_rejects_missing_root() {
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    let error = client.preflight_verified_database(0).await.unwrap_err();
    assert!(matches!(error, PirError::VerificationFailed(message) if
        message.contains("no installed database proof")));
}

/// Demonstrates the test-injection escape hatch: a client built with a
/// pair of [`MockTransport`]s reports `is_connected()` without ever
/// opening a real socket. This is the core value prop of the
/// `PirTransport` trait — without it, unit tests would need a live
/// WebSocket to even exercise client state.
#[test]
fn connect_with_transport_marks_connected() {
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    assert!(!client.is_connected());
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );
    assert!(client.is_connected());
}

#[test]
fn connect_with_transport_replacement_invalidates_verified_session() {
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://old-0")),
        Box::new(MockTransport::new("wss://old-1")),
    );
    let db_id = seed_verified_session(&mut client);
    assert!(client.verified_database_roots(db_id).is_some());
    assert!(client.verified_tree_tops.contains_key(&db_id));

    client.connect_with_transport(
        Box::new(MockTransport::new("wss://new-0")),
        Box::new(MockTransport::new("wss://new-1")),
    );

    assert!(client.is_connected());
    assert!(client.catalog.is_none());
    assert!(client.verified_database_roots(db_id).is_none());
    assert!(!client.verified_tree_tops.contains_key(&db_id));
}

#[tokio::test]
async fn duplicate_connect_is_idempotent_for_verified_session() {
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );
    let db_id = seed_verified_session(&mut client);

    client.connect().await.unwrap();

    assert!(client.catalog.is_some());
    assert!(client.verified_database_roots(db_id).is_some());
    assert!(client.verified_tree_tops.contains_key(&db_id));
}

/// Recorder impl of [`StateListener`] — records every transition in a
/// mutex-guarded vec so assertions can check ordering across the
/// async connect/disconnect transitions.
struct RecordingListener {
    events: Mutex<Vec<ConnectionState>>,
}

impl StateListener for RecordingListener {
    fn on_state_change(&self, state: ConnectionState) {
        self.events.lock().unwrap().push(state);
    }
}

/// `connect_with_transport` fires a `Connected` event on the
/// registered listener. This is the main state-listener contract
/// the WASM `onStateChange` surface relies on.
#[test]
fn state_listener_fires_on_connect_with_transport() {
    let listener = Arc::new(RecordingListener {
        events: Mutex::new(Vec::new()),
    });
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_state_listener(Some(listener.clone()));
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );
    let events = listener.events.lock().unwrap();
    assert_eq!(&*events, &[ConnectionState::Connected]);
}

/// `set_state_listener(None)` silences a previously registered
/// listener — subsequent transitions must not reach it.
#[test]
fn set_state_listener_none_silences_listener() {
    let listener = Arc::new(RecordingListener {
        events: Mutex::new(Vec::new()),
    });
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_state_listener(Some(listener.clone()));
    client.set_state_listener(None);
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );
    assert!(listener.events.lock().unwrap().is_empty());
}

/// Replacing the listener must swap the sink cleanly — only the
/// new listener sees subsequent events.
#[test]
fn set_state_listener_replaces_previous() {
    let old = Arc::new(RecordingListener {
        events: Mutex::new(Vec::new()),
    });
    let new = Arc::new(RecordingListener {
        events: Mutex::new(Vec::new()),
    });
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_state_listener(Some(old.clone()));
    client.set_state_listener(Some(new.clone()));
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );
    assert!(old.events.lock().unwrap().is_empty());
    assert_eq!(&*new.events.lock().unwrap(), &[ConnectionState::Connected]);
}

/// Smoke test: `server_urls()` echoes the constructor arguments in
/// `(server0, server1)` order.
#[test]
fn server_urls_returns_configured_urls() {
    let client = DpfClient::new("wss://a.example", "wss://b.example");
    let (a, b) = client.server_urls();
    assert_eq!(a, "wss://a.example");
    assert_eq!(b, "wss://b.example");
}

/// [`ConnectionState::as_str`] contract: the JS-side `onStateChange`
/// callback switches on these exact strings. Any rename here must
/// be reflected in web/src/ TS consumers.
#[test]
fn connection_state_as_str_contract() {
    assert_eq!(ConnectionState::Connecting.as_str(), "connecting");
    assert_eq!(ConnectionState::Connected.as_str(), "connected");
    assert_eq!(ConnectionState::Disconnected.as_str(), "disconnected");
}

// ─── Tracing smoke test ──────────────────────────────────────────────
//
// Captures the formatted span output emitted by
// `#[tracing::instrument]` on inherent methods, so that a future
// accidental `#[tracing::instrument]` removal or field-name rename is
// caught at test time. We install a scoped subscriber backed by a
// shared `Vec<u8>` buffer, run the instrumented method, then parse
// the captured bytes and assert on the contained span name + fields.
//
// The subscriber is scoped via `with_default`, not
// `set_global_default` — global subscribers can only be set once per
// process, and this test has to coexist with the other crate tests.
// Scoped subscribers are per-async-task / per-thread and cleaned up
// when the guard drops.

/// `MakeWriter` adapter over an `Arc<Mutex<Vec<u8>>>` so
/// `tracing_subscriber::fmt` can append formatted events to a shared
/// in-memory buffer that the test assertion can read back.
#[derive(Clone)]
struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
    type Writer = BufferWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn tracing_instrument_emits_backend_field_for_dpf() {
    use tracing_subscriber::fmt;

    let buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let subscriber = fmt::Subscriber::builder()
        // `span::close` events are what `instrument` emits at method
        // exit; we enable them so the formatter records the span's
        // recorded fields after the method returns.
        .with_span_events(fmt::format::FmtSpan::CLOSE)
        .with_writer(BufferWriter(buf.clone()))
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
        client.connect_with_transport(
            Box::new(MockTransport::new("wss://mock-0")),
            Box::new(MockTransport::new("wss://mock-1")),
        );
    });

    let captured = String::from_utf8(buf.lock().unwrap().clone())
        .expect("tracing writer produced valid UTF-8");
    // The `connect_with_transport` span must:
    //  (a) fire on the close event (= method returned), and
    //  (b) carry `backend="dpf"` as a recorded field.
    assert!(
        captured.contains("connect_with_transport"),
        "expected span name in captured output, got: {}",
        captured
    );
    assert!(
        captured.contains("backend=\"dpf\""),
        "expected backend=\"dpf\" field in captured output, got: {}",
        captured
    );
}

// ─── Metrics recorder tests ─────────────────────────────────────────────

/// Installing a recorder *before* `connect_with_transport` must
/// fire an `on_connect` callback per transport (the DPF client
/// holds two, one per server URL) plus propagate the recorder
/// down to both transports so subsequent per-frame byte callbacks
/// flow through. Using `connect_with_transport` so no network.
#[test]
fn metrics_recorder_fires_on_connect_via_inject() {
    use pir_sdk::AtomicMetrics;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_metrics_recorder(Some(recorder.clone()));

    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );

    let snap = recorder.snapshot();
    assert_eq!(
        snap.connects, 2,
        "expected one on_connect per transport (2 total)"
    );
    assert_eq!(snap.disconnects, 0);
}

/// `disconnect` fires a single `on_disconnect` — we don't fire it
/// per-transport because the semantic signal is "client left the
/// connected state", which happens once regardless of how many
/// transports it owns.
#[tokio::test]
async fn metrics_recorder_fires_on_disconnect() {
    use pir_sdk::AtomicMetrics;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_metrics_recorder(Some(recorder.clone()));

    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );
    client.disconnect().await.unwrap();

    let snap = recorder.snapshot();
    assert_eq!(snap.connects, 2);
    assert_eq!(snap.disconnects, 1);
}

/// Installing the recorder *after* `connect_with_transport` still
/// propagates the handle to both transports. Exercised via an
/// in-memory mock `send` — each send must fire
/// `on_bytes_sent("dpf", N)` on the recorder even though it was
/// installed post-connect.
#[tokio::test]
async fn metrics_recorder_propagates_to_transports_after_connect() {
    use crate::transport::PirTransport;
    use pir_sdk::AtomicMetrics;

    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );

    // Install the recorder post-connect.
    let recorder = Arc::new(AtomicMetrics::new());
    client.set_metrics_recorder(Some(recorder.clone()));

    // Drive one send through each transport directly — this is
    // the fastest way to prove the recorder is wired without
    // standing up a full PIR query round.
    client
        .conn0
        .as_mut()
        .unwrap()
        .send(vec![1, 2, 3])
        .await
        .unwrap();
    client
        .conn1
        .as_mut()
        .unwrap()
        .send(vec![4, 5])
        .await
        .unwrap();

    let snap = recorder.snapshot();
    assert_eq!(snap.bytes_sent, 5);
    assert_eq!(snap.frames_sent, 2);
}

/// `set_metrics_recorder(None)` silences both the client-level
/// and transport-level callbacks.
#[tokio::test]
async fn metrics_recorder_uninstall_silences_everything() {
    use crate::transport::PirTransport;
    use pir_sdk::AtomicMetrics;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_metrics_recorder(Some(recorder.clone()));
    client.connect_with_transport(
        Box::new(MockTransport::new("wss://mock-0")),
        Box::new(MockTransport::new("wss://mock-1")),
    );

    // Uninstall mid-session.
    client.set_metrics_recorder(None);
    // Neither the client-level disconnect callback nor the
    // transport-level send callback should fire now.
    client
        .conn0
        .as_mut()
        .unwrap()
        .send(vec![9; 42])
        .await
        .unwrap();
    client.disconnect().await.unwrap();

    let snap = recorder.snapshot();
    // Only the pre-uninstall connect ticks survive.
    assert_eq!(snap.connects, 2);
    assert_eq!(snap.disconnects, 0);
    assert_eq!(snap.bytes_sent, 0);
    assert_eq!(snap.frames_sent, 0);
}

/// `fire_query_start` returns `Some(Instant)` when a recorder is
/// installed and `None` when not. The `None` case keeps the
/// no-recorder path at zero overhead — no `Instant::now()` call,
/// no allocation, just a null-check on the `Option<Arc>`.
#[test]
fn fire_query_start_returns_instant_only_when_recorder_installed() {
    use pir_sdk::AtomicMetrics;

    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");

    // No recorder installed → no Instant captured.
    assert!(client.fire_query_start(0, 10).is_none());

    // Install recorder → Instant captured.
    let recorder = Arc::new(AtomicMetrics::new());
    client.set_metrics_recorder(Some(recorder));
    assert!(client.fire_query_start(0, 10).is_some());
}

/// Threading the captured `Instant` through `fire_query_end`
/// yields a non-zero duration on the installed recorder. We sleep
/// a few milliseconds between start and end so the measured
/// duration is comfortably distinguishable from clock jitter.
#[test]
fn fire_query_end_records_non_zero_duration_with_recorder() {
    use pir_sdk::AtomicMetrics;
    use std::thread::sleep;
    use std::time::Duration as StdDuration;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_metrics_recorder(Some(recorder.clone()));

    let started = client.fire_query_start(0, 10);
    assert!(started.is_some());
    sleep(StdDuration::from_millis(5));
    client.fire_query_end(0, 10, true, started);

    let snap = recorder.snapshot();
    assert_eq!(snap.queries_started, 1);
    assert_eq!(snap.queries_completed, 1);
    assert_eq!(snap.query_errors, 0);
    // 5ms = 5_000us; allow generous slack for slow CI runners but
    // require strictly positive (the "no recorder" path produces
    // zero, so any positive value proves the timing path fired).
    assert!(
        snap.min_query_latency_micros >= 1_000,
        "expected min_query_latency_micros >= 1000, got {}",
        snap.min_query_latency_micros
    );
    assert_eq!(
        snap.max_query_latency_micros, snap.min_query_latency_micros,
        "single-completion: min and max must coincide",
    );
}

/// `fire_query_end` with `started_at = None` (no recorder at start
/// time) records `Duration::ZERO` — distinct from the no-recorder
/// path (which fires nothing at all). This is the documented
/// "best-effort observation" semantics from
/// [`PirMetrics::on_query_end`].
#[test]
fn fire_query_end_with_none_start_records_zero_duration() {
    use pir_sdk::AtomicMetrics;

    // Install the recorder *between* start and end, simulating a
    // late-install race. `fire_query_start` returned `None`
    // (recorder absent), so `fire_query_end` sees no Instant and
    // forwards Duration::ZERO.
    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");

    let started = client.fire_query_start(0, 10); // None
    client.set_metrics_recorder(Some(recorder.clone()));
    client.fire_query_end(0, 10, true, started);

    let snap = recorder.snapshot();
    // The end-callback fired (count incremented), but with zero
    // duration — the recorder treats that as a best-effort point.
    assert_eq!(snap.queries_completed, 1);
    assert_eq!(snap.min_query_latency_micros, 0);
    assert_eq!(snap.max_query_latency_micros, 0);
    assert_eq!(snap.total_query_latency_micros, 0);
}

// ─── Merkle INDEX item-count symmetry invariant ─────────────────
//
// CLAUDE.md "Merkle INDEX Item-Count Symmetry" requires every INDEX
// query to contribute exactly `INDEX_CUCKOO_NUM_HASHES` Merkle items,
// regardless of found@h=0 / found@h=1 / not-found / whale. The
// server observes per-level sibling pass count directly on the wire,
// so any per-query item-count asymmetry leaks found-vs-not-found
// and h-position. These tests pin that contract for
// `items_from_trace`. A regression that re-introduced an early
// `break` in `query_index_level` or a "skip empty bin" optimization
// in the builder would fail at `cargo test`.

fn idx_bin(bin_index: u32) -> IndexBinTrace {
    IndexBinTrace {
        pbc_group: 7,
        bin_index,
        bin_content: vec![0u8; 16],
    }
}

fn chk_bin(bin_index: u32) -> ChunkBinTrace {
    ChunkBinTrace {
        pbc_group: 11,
        bin_index,
        bin_content: vec![0u8; 32],
    }
}

/// chunk_bins attach to `bi == 0` unconditionally —
/// `matched_index_idx` does not gate the attachment. Each query
/// emits its *real* chunk count of chunk Merkle items (post-M=16
/// removal, retired PLAN_MERKLE_CODING.md Phase 4 / WS-A), all aggregated
/// on the first INDEX item for bookkeeping symmetry. The matched
/// position is still recorded in `matched_index_idx` for downstream
/// callers that need it (e.g. inspector path), but the Merkle layer
/// only reads chunk fields off `bi == 0`.
#[test]
fn items_from_trace_found_at_h0_emits_two() {
    let trace = QueryTraces {
        index_bins: vec![idx_bin(100), idx_bin(200)],
        matched_index_idx: Some(0),
        chunk_bins: vec![chk_bin(50)],
    };
    let items = items_from_trace(&trace);
    assert_eq!(items.len(), INDEX_CUCKOO_NUM_HASHES);
    assert_eq!(items[0].chunk_bin_indices.len(), 1);
    assert_eq!(items[1].chunk_bin_indices.len(), 0);
}

#[test]
fn items_from_trace_found_at_h1_emits_two() {
    let trace = QueryTraces {
        index_bins: vec![idx_bin(100), idx_bin(200)],
        matched_index_idx: Some(1),
        chunk_bins: vec![chk_bin(50)],
    };
    let items = items_from_trace(&trace);
    assert_eq!(items.len(), INDEX_CUCKOO_NUM_HASHES);
    // Post-closure: chunks always live on items[0], regardless of which
    // INDEX position matched. matched_index_idx == Some(1) is preserved
    // on the trace for the inspector path but doesn't move the chunks.
    assert_eq!(items[0].chunk_bin_indices.len(), 1);
    assert_eq!(items[1].chunk_bin_indices.len(), 0);
}

#[test]
fn items_from_trace_not_found_emits_two() {
    let trace = QueryTraces {
        index_bins: vec![idx_bin(100), idx_bin(200)],
        matched_index_idx: None,
        chunk_bins: vec![],
    };
    let items = items_from_trace(&trace);
    assert_eq!(items.len(), INDEX_CUCKOO_NUM_HASHES);
    assert_eq!(items[0].chunk_bin_indices.len(), 0);
    assert_eq!(items[1].chunk_bin_indices.len(), 0);
}

#[test]
fn items_from_trace_whale_emits_two_no_chunks() {
    // Whale: matched at h=0 but `num_chunks == 0`, so `chunk_bins`
    // is empty. Both INDEX bins still emitted for symmetry.
    let trace = QueryTraces {
        index_bins: vec![idx_bin(100), idx_bin(200)],
        matched_index_idx: Some(0),
        chunk_bins: vec![],
    };
    let items = items_from_trace(&trace);
    assert_eq!(items.len(), INDEX_CUCKOO_NUM_HASHES);
    assert_eq!(items[0].chunk_bin_indices.len(), 0);
    assert_eq!(items[1].chunk_bin_indices.len(), 0);
}

// ─── Leakage recorder wiring ────────────────────────────────────────────

/// `record_round` emits to an installed buffering recorder. Direct
/// helper-method coverage so the recorder integration is testable
/// independent of a full PIR query flow.
#[test]
fn leakage_recorder_records_via_helper() {
    use pir_sdk::BufferingLeakageRecorder;

    let rec = Arc::new(BufferingLeakageRecorder::new());
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_leakage_recorder(Some(rec.clone()));

    client.record_round(RoundProfile {
        kind: RoundKind::Index,
        server_id: 0,
        db_id: Some(7),
        request_bytes: 100,
        response_bytes: 200,
        items: vec![2; 75],
    });

    let snap = rec.snapshot();
    assert_eq!(snap.len(), 1);
    assert!(matches!(snap[0].kind, RoundKind::Index));
    assert_eq!(snap[0].server_id, 0);
    assert_eq!(snap[0].db_id, Some(7));
    assert_eq!(snap[0].items.len(), 75);
}

/// `set_leakage_recorder(None)` silences subsequent emissions.
#[test]
fn leakage_recorder_uninstall_silences() {
    use pir_sdk::BufferingLeakageRecorder;

    let rec = Arc::new(BufferingLeakageRecorder::new());
    let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
    client.set_leakage_recorder(Some(rec.clone()));
    client.set_leakage_recorder(None);

    client.record_round(RoundProfile {
        kind: RoundKind::Info,
        server_id: 0,
        db_id: None,
        request_bytes: 5,
        response_bytes: 19,
        items: Vec::new(),
    });

    assert!(rec.is_empty());
}

// ─── Malicious-server robustness (C2/C3, docs/history/CODE_REVIEW_2026-06.md) ──

/// Malformed varints in server chunk data must surface as
/// `PirError::Decode`, never a panic — the bytes are decoded before
/// Merkle verification, so the server can make them anything.
#[test]
fn decode_utxo_entries_malformed_varint_is_decode_error() {
    // Count varint runs past 64 bits (previously panicked).
    let err = decode_utxo_entries(&[0xFF; 16]).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    // Count varint never terminates before the data ends.
    let err = decode_utxo_entries(&[0x80]).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    // Valid count + txid, then a vout varint cut mid-stream.
    let mut data = Vec::new();
    pir_core::codec::write_varint(1, &mut data);
    data.extend_from_slice(&[0xAB; 32]);
    data.push(0x80); // dangling continuation bit
    let err = decode_utxo_entries(&data).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");
}

/// Honest chunk data (including the build pipeline's zero padding
/// after the last entry) still decodes exactly as before.
#[test]
fn decode_utxo_entries_decodes_honest_data_with_padding() {
    let mut data = Vec::new();
    pir_core::codec::write_varint(2, &mut data);
    data.extend_from_slice(&[0x11; 32]);
    pir_core::codec::write_varint(0, &mut data); // vout
    pir_core::codec::write_varint(50_000, &mut data); // amount
    data.extend_from_slice(&[0x22; 32]);
    pir_core::codec::write_varint(3, &mut data);
    pir_core::codec::write_varint(123_456_789, &mut data);
    data.extend_from_slice(&[0u8; 7]); // chunk padding, ignored

    let entries = decode_utxo_entries(&data).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].txid, [0x11; 32]);
    assert_eq!(entries[0].vout, 0);
    assert_eq!(entries[0].amount_sats, 50_000);
    assert_eq!(entries[1].txid, [0x22; 32]);
    assert_eq!(entries[1].vout, 3);
    assert_eq!(entries[1].amount_sats, 123_456_789);

    assert!(decode_utxo_entries(&[]).unwrap().is_empty());
}

/// Encode a complete server batch-response frame of an arbitrary
/// (possibly malicious) shape, matching `decode_batch_response`'s wire
/// format.
fn make_batch_response_frame(
    variant: u8,
    round_id: u16,
    num_groups: usize,
    results_per_group: usize,
    result: &[u8],
) -> Vec<u8> {
    let mut body = vec![variant];
    body.extend_from_slice(&round_id.to_le_bytes());
    body.push(num_groups as u8);
    body.push(results_per_group as u8);
    for _ in 0..num_groups {
        for _ in 0..results_per_group {
            body.extend_from_slice(&(result.len() as u16).to_le_bytes());
            body.extend_from_slice(result);
        }
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn decode_index_batch(frame: &[u8], round_id: u16) -> PirResult<Vec<Vec<Vec<u8>>>> {
    decode_batch_response(
        frame,
        RESP_INDEX_BATCH,
        "RESP_INDEX_BATCH (0x11)",
        round_id,
        "test INDEX",
    )
}

/// A server declaring fewer groups (or fewer per-group results) than
/// the K-padded request demanded must fail the shape check — the old
/// `results[group][h]` double-index panicked on it.
#[test]
fn check_batch_response_shape_rejects_undersized_response() {
    // num_groups = 1 against a K=75 request.
    let one_group = decode_index_batch(
        &make_batch_response_frame(RESP_INDEX_BATCH, 0, 1, INDEX_CUCKOO_NUM_HASHES, &[0; 4]),
        0,
    )
    .unwrap();
    let err =
        check_batch_response_shape(&one_group, 75, INDEX_CUCKOO_NUM_HASHES, "test").unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    // Full group count, but results_per_group = 1 instead of 2.
    let short_groups = decode_index_batch(
        &make_batch_response_frame(RESP_INDEX_BATCH, 0, 75, 1, &[0; 4]),
        0,
    )
    .unwrap();
    let err =
        check_batch_response_shape(&short_groups, 75, INDEX_CUCKOO_NUM_HASHES, "test").unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    // Empty response (num_groups = 0).
    let empty = decode_index_batch(
        &make_batch_response_frame(RESP_INDEX_BATCH, 0, 0, 0, &[]),
        0,
    )
    .unwrap();
    assert!(check_batch_response_shape(&empty, 75, INDEX_CUCKOO_NUM_HASHES, "test").is_err());
}

/// The exact shape an honest server sends passes; over-delivery is a
/// protocol violation rather than unbound data the caller silently ignores.
#[test]
fn check_batch_response_shape_accepts_honest_and_rejects_oversized() {
    let full = decode_index_batch(
        &make_batch_response_frame(RESP_INDEX_BATCH, 0, 75, INDEX_CUCKOO_NUM_HASHES, &[0; 4]),
        0,
    )
    .unwrap();
    assert!(check_batch_response_shape(&full, 75, INDEX_CUCKOO_NUM_HASHES, "test").is_ok());

    let oversized = decode_index_batch(
        &make_batch_response_frame(RESP_INDEX_BATCH, 0, 80, 3, &[0; 4]),
        0,
    )
    .unwrap();
    assert!(check_batch_response_shape(&oversized, 75, INDEX_CUCKOO_NUM_HASHES, "test").is_err());
}

#[test]
fn decode_batch_response_rejects_server_error_unknown_opcode_and_wrong_round() {
    let message = b"service authorization missing";
    let mut error_body = vec![RESP_ERROR];
    error_body.extend_from_slice(&(message.len() as u32).to_le_bytes());
    error_body.extend_from_slice(message);
    let mut error_frame = Vec::with_capacity(4 + error_body.len());
    error_frame.extend_from_slice(&(error_body.len() as u32).to_le_bytes());
    error_frame.extend_from_slice(&error_body);
    let err = decode_index_batch(&error_frame, 0).unwrap_err();
    assert!(
        matches!(err, PirError::ServerError(ref message) if message.contains("service authorization missing")),
        "got {err:?}"
    );

    let unknown = make_batch_response_frame(0x91, 0, 1, 1, &[0; 4]);
    let err = decode_index_batch(&unknown, 0).unwrap_err();
    assert!(
        matches!(err, PirError::UnexpectedResponse { ref actual, .. } if actual == "0x91"),
        "got {err:?}"
    );

    let wrong_round = make_batch_response_frame(RESP_INDEX_BATCH, 8, 1, 1, &[0; 4]);
    let err = decode_index_batch(&wrong_round, 7).unwrap_err();
    assert!(
        matches!(err, PirError::Protocol(ref message) if message.contains("expected 7, got 8")),
        "got {err:?}"
    );
}

#[test]
fn decode_batch_response_rejects_truncated_and_trailing_frames() {
    let err = decode_index_batch(&[1, 2, 3], 0).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    let mut truncated_result = make_batch_response_frame(RESP_INDEX_BATCH, 0, 1, 1, &[0; 4]);
    // First result length starts after 4B frame prefix + 5B batch header.
    truncated_result[9..11].copy_from_slice(&5u16.to_le_bytes());
    let err = decode_index_batch(&truncated_result, 0).unwrap_err();
    assert!(
        matches!(err, PirError::Decode(ref message) if message.contains("truncated result data")),
        "got {err:?}"
    );

    let mut outer_trailing = make_batch_response_frame(RESP_INDEX_BATCH, 0, 1, 1, &[0; 4]);
    outer_trailing.push(0xaa);
    let err = decode_index_batch(&outer_trailing, 0).unwrap_err();
    assert!(
        matches!(err, PirError::Decode(ref message) if message.contains("length mismatch")),
        "got {err:?}"
    );

    let mut body_trailing = make_batch_response_frame(RESP_INDEX_BATCH, 0, 1, 1, &[0; 4]);
    body_trailing.push(0xbb);
    let body_len = (body_trailing.len() - 4) as u32;
    body_trailing[..4].copy_from_slice(&body_len.to_le_bytes());
    let err = decode_index_batch(&body_trailing, 0).unwrap_err();
    assert!(
        matches!(err, PirError::Decode(ref message) if message.contains("trailing bytes")),
        "got {err:?}"
    );
}

#[test]
fn index_slot_layout_is_one_width() {
    let wide = [0xabu8; 16];
    let tag = &wide[..8];
    let mut bin = vec![0u8; 2 * 13];
    bin[..8].copy_from_slice(tag);
    bin[8..12].copy_from_slice(&42u32.to_le_bytes());
    bin[12] = 7;
    assert_eq!(
        find_entry_in_index_result_with_layout(&bin, tag, 13).unwrap(),
        Some((42, 7))
    );
    // The first matching slot is returned; `tag_matches` flags a second one.
    bin[13..21].copy_from_slice(tag);
    assert_eq!(
        find_entry_in_index_result_with_layout(&bin, tag, 13).unwrap(),
        Some((42, 7))
    );
    bin[13..21].fill(0);
    // A tag or a slot of another width is an error, not a miss.
    for (tag, slot_size) in [(&wide[..], 13), (tag, 21), (&wide[..], 21), (tag, 15)] {
        assert!(matches!(
            find_entry_in_index_result_with_layout(&bin, tag, slot_size),
            Err(PirError::InvalidState(_))
        ));
    }
}

fn tiny_db_info() -> DatabaseInfo {
    DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Full,
        name: "test".into(),
        height: 1,
        index_bins: 32,
        chunk_bins: 32,
        // Small K keeps the DPF keygen cheap; the K-padding invariant
        // is a function of `index_k`/`chunk_k`, so the shape check is
        // exercised identically to the production K=75/80. Must be
        // >= 3: the PBC planners (`derive_groups_3`) rejection-sample
        // 3 *distinct* groups mod K — K = 2 spins forever (this
        // exact fixture hung the suite for 20+ minutes in CI).
        index_k: 4,
        chunk_k: 4,
        tag_seed: 0x1234,
        dpf_n_index: 10,
        dpf_n_chunk: 10,
        has_bucket_merkle: false,
        index_master_seed: 1,
        chunk_master_seed: 2,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: pir_sdk::DbSchema::V2,
    }
}

/// The client's catalog is what the two servers share, whichever of them
/// lists more.
#[tokio::test]
async fn fetch_catalog_keeps_the_databases_both_servers_list() {
    use crate::protocol::test_catalog_frame;
    for (first, second, shared) in [
        (vec![(0, 100), (1, 100)], vec![(0, 100)], vec![0]),
        (vec![(0, 100)], vec![(0, 100), (1, 100)], vec![0]),
        (
            vec![(0, 100), (1, 100)],
            vec![(0, 100), (1, 100)],
            vec![0, 1],
        ),
        // One `db_id`, two different databases.
        (vec![(0, 100)], vec![(0, 101)], vec![]),
    ] {
        let mut mock0 = MockTransport::new("wss://mock-0");
        let mut mock1 = MockTransport::new("wss://mock-1");
        mock0.enqueue_response(test_catalog_frame(&first));
        mock1.enqueue_response(test_catalog_frame(&second));
        let mut client = DpfClient::new("wss://mock-0", "wss://mock-1");
        client.connect_with_transport(Box::new(mock0), Box::new(mock1));
        let catalog = client.fetch_catalog().await.unwrap();
        let ids: Vec<u8> = catalog.databases.iter().map(|db| db.db_id).collect();
        assert_eq!(ids, shared, "{first:?} and {second:?}");
        assert_eq!(
            client
                .cached_catalog()
                .map(|catalog| catalog.databases.len()),
            Some(shared.len())
        );
    }
}
