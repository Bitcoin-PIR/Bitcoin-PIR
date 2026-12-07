use super::*;
use pir_sdk::{Duration, PirMetrics};

#[test]
fn new_starts_at_zero() {
    let m = WasmAtomicMetrics::new();
    let s = m.snapshot_raw();
    assert_eq!(s.queries_started, 0);
    assert_eq!(s.bytes_sent, 0);
    assert_eq!(s.connects, 0);
    // Latency: untouched recorder reports the min sentinel so JS
    // callers can detect "no completions yet" rather than confusing
    // it with a real zero.
    assert_eq!(s.min_query_latency_micros, u64::MAX);
    assert_eq!(s.max_query_latency_micros, 0);
    assert_eq!(s.total_query_latency_micros, 0);
    // Roundtrip latency mirrors the per-query family.
    assert_eq!(s.roundtrips_observed, 0);
    assert_eq!(s.total_roundtrip_latency_micros, 0);
    assert_eq!(s.min_roundtrip_latency_micros, u64::MAX);
    assert_eq!(s.max_roundtrip_latency_micros, 0);
}

#[test]
fn recorder_handle_is_shared_arc() {
    let m = WasmAtomicMetrics::new();
    let handle: Arc<dyn PirMetrics> = m.recorder_handle();
    // Fire a couple of callbacks through the dyn trait object and
    // observe them on the JS-side handle — proves the `Arc` clone
    // is aliased, not independently zeroed.
    handle.on_query_start("dpf", 0, 10);
    handle.on_bytes_sent("dpf", 1024);
    handle.on_connect("dpf", "wss://example");

    let s = m.snapshot_raw();
    assert_eq!(s.queries_started, 1);
    assert_eq!(s.bytes_sent, 1024);
    assert_eq!(s.frames_sent, 1);
    assert_eq!(s.connects, 1);
}

#[test]
fn recorder_handle_installs_on_dpf_client() {
    use pir_sdk_client::DpfClient;

    let m = WasmAtomicMetrics::new();
    let mut client = DpfClient::new("wss://a", "wss://b");
    client.set_metrics_recorder(Some(m.recorder_handle()));
    // No connect here — we can't connect without a live WS. The
    // test simply proves installation compiles + doesn't panic;
    // the `MockTransport` integration tests in `pir-sdk-client`
    // cover end-to-end recorder behaviour for the native client.
    let _ = client;
}

#[test]
fn recorder_handle_installs_on_harmony_client() {
    use pir_sdk_client::HarmonyClient;

    let m = WasmAtomicMetrics::new();
    let mut client = HarmonyClient::new("wss://h", "wss://q");
    client.set_metrics_recorder(Some(m.recorder_handle()));
    let _ = client;
}

#[test]
fn multiple_clients_share_one_recorder() {
    use pir_sdk_client::{DpfClient, HarmonyClient};

    let m = WasmAtomicMetrics::new();
    let mut d = DpfClient::new("wss://a", "wss://b");
    let mut h = HarmonyClient::new("wss://h", "wss://q");
    d.set_metrics_recorder(Some(m.recorder_handle()));
    h.set_metrics_recorder(Some(m.recorder_handle()));

    // Fire directly on the `Arc<dyn PirMetrics>` that the JS
    // handle exposes — equivalent to both clients hitting the
    // same counter. Verifies the shared-state contract.
    let handle = m.recorder_handle();
    handle.on_bytes_sent("dpf", 100);
    handle.on_bytes_sent("harmony", 200);

    let s = m.snapshot_raw();
    assert_eq!(s.bytes_sent, 300);
    assert_eq!(s.frames_sent, 2);
}

/// Uninstalling the recorder via `set_metrics_recorder(None)` on
/// the native client should not invalidate the JS handle — the
/// JS side can keep reading the last-observed counters.
#[test]
fn uninstall_preserves_js_handle() {
    use pir_sdk_client::DpfClient;

    let m = WasmAtomicMetrics::new();
    let mut client = DpfClient::new("wss://a", "wss://b");
    client.set_metrics_recorder(Some(m.recorder_handle()));

    // Fire a few events directly on the shared handle.
    let handle = m.recorder_handle();
    handle.on_connect("dpf", "wss://a");

    // Uninstall from the client. The JS-side handle still works.
    client.set_metrics_recorder(None);

    let s = m.snapshot_raw();
    assert_eq!(s.connects, 1);
}

/// Latency observations made through the `Arc<dyn PirMetrics>`
/// trait object end up in the WASM-side snapshot. This is the
/// shape any client wrapper actually exercises (the wrappers don't
/// have direct access to the inner `AtomicMetrics`, only the
/// `recorder_handle()` Arc clone).
#[test]
fn latency_through_recorder_handle_lands_in_snapshot() {
    let m = WasmAtomicMetrics::new();
    let handle: Arc<dyn PirMetrics> = m.recorder_handle();

    handle.on_query_end("dpf", 0, 10, true, Duration::from_millis(50));
    handle.on_query_end("dpf", 0, 10, true, Duration::from_millis(20));
    handle.on_query_end("dpf", 0, 10, false, Duration::from_millis(80));

    let s = m.snapshot_raw();
    assert_eq!(s.queries_completed, 2);
    assert_eq!(s.query_errors, 1);
    assert_eq!(s.total_query_latency_micros, 150_000);
    assert_eq!(s.min_query_latency_micros, 20_000);
    assert_eq!(s.max_query_latency_micros, 80_000);
}

/// Multiple clients sharing one recorder aggregate latency too —
/// not just byte counters. This is the shape a real dashboard
/// hits when DPF and Harmony both queue work on the same recorder.
#[test]
fn multiple_clients_aggregate_latency() {
    use pir_sdk_client::{DpfClient, HarmonyClient};

    let m = WasmAtomicMetrics::new();
    let mut d = DpfClient::new("wss://a", "wss://b");
    let mut h = HarmonyClient::new("wss://h", "wss://q");
    d.set_metrics_recorder(Some(m.recorder_handle()));
    h.set_metrics_recorder(Some(m.recorder_handle()));

    // Fire directly on the shared handle as both backends.
    let handle = m.recorder_handle();
    handle.on_query_end("dpf", 0, 10, true, Duration::from_millis(30));
    handle.on_query_end("harmony", 1, 5, true, Duration::from_millis(70));

    let s = m.snapshot_raw();
    assert_eq!(s.queries_completed, 2);
    assert_eq!(s.total_query_latency_micros, 100_000);
    assert_eq!(s.min_query_latency_micros, 30_000);
    assert_eq!(s.max_query_latency_micros, 70_000);
}
