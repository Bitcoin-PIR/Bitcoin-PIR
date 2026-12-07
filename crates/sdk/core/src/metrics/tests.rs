use super::*;

#[test]
fn noop_metrics_is_silent() {
    let m = NoopMetrics;
    m.on_query_start("dpf", 0, 10);
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(5));
    m.on_bytes_sent("dpf", 1024);
    m.on_bytes_received("dpf", 2048);
    m.on_roundtrip_end("dpf", 1024, 2048, Duration::from_millis(15));
    m.on_connect("dpf", "wss://example");
    m.on_disconnect("dpf");
    // Nothing to assert — the point of NoopMetrics is that it
    // compiles and doesn't panic.
}

#[test]
fn atomic_metrics_starts_at_zero() {
    let m = AtomicMetrics::new();
    let s = m.snapshot();
    assert_eq!(s, AtomicMetricsSnapshot::default());
    // The min sentinel is what makes "no completions yet" detectable.
    assert_eq!(s.min_query_latency_micros, u64::MAX);
    assert_eq!(s.max_query_latency_micros, 0);
    assert_eq!(s.total_query_latency_micros, 0);
    assert_eq!(s.mean_query_latency_micros(), None);
    assert_eq!(s.min_query_latency_micros_or_zero(), 0);
    // Same shape for the per-frame roundtrip counters.
    assert_eq!(s.roundtrips_observed, 0);
    assert_eq!(s.total_roundtrip_latency_micros, 0);
    assert_eq!(s.min_roundtrip_latency_micros, u64::MAX);
    assert_eq!(s.max_roundtrip_latency_micros, 0);
    assert_eq!(s.mean_roundtrip_latency_micros(), None);
    assert_eq!(s.min_roundtrip_latency_micros_or_zero(), 0);
}

#[test]
fn atomic_metrics_counts_query_lifecycle() {
    let m = AtomicMetrics::new();
    m.on_query_start("dpf", 0, 10);
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(50));
    m.on_query_start("dpf", 1, 5);
    m.on_query_end("dpf", 1, 5, false, Duration::from_millis(20));

    let s = m.snapshot();
    assert_eq!(s.queries_started, 2);
    assert_eq!(s.queries_completed, 1);
    assert_eq!(s.query_errors, 1);
    assert_eq!(s.total_query_completions(), 2);
}

#[test]
fn atomic_metrics_counts_bytes_and_frames() {
    let m = AtomicMetrics::new();
    m.on_bytes_sent("dpf", 100);
    m.on_bytes_sent("dpf", 200);
    m.on_bytes_received("dpf", 500);

    let s = m.snapshot();
    assert_eq!(s.bytes_sent, 300);
    assert_eq!(s.bytes_received, 500);
    assert_eq!(s.frames_sent, 2);
    assert_eq!(s.frames_received, 1);
}

#[test]
fn atomic_metrics_counts_connect_disconnect() {
    let m = AtomicMetrics::new();
    m.on_connect("dpf", "wss://a");
    m.on_connect("dpf", "wss://b");
    m.on_disconnect("dpf");

    let s = m.snapshot();
    assert_eq!(s.connects, 2);
    assert_eq!(s.disconnects, 1);
}

/// A recorder installed behind `Arc<dyn PirMetrics>` still
/// observes atomically — this is the actual usage shape (clients
/// hold `Option<Arc<dyn PirMetrics>>`).
#[test]
fn atomic_metrics_through_dyn_trait_object() {
    use std::sync::Arc;
    let m = Arc::new(AtomicMetrics::new());
    let dyn_recorder: Arc<dyn PirMetrics> = m.clone();

    dyn_recorder.on_query_start("harmony", 3, 7);
    dyn_recorder.on_bytes_sent("harmony", 512);

    let s = m.snapshot();
    assert_eq!(s.queries_started, 1);
    assert_eq!(s.bytes_sent, 512);
}

/// Snapshot is `Copy` — users can freely diff `Instant t1 - t0`
/// style without worrying about ownership.
#[test]
fn snapshot_is_copy() {
    let m = AtomicMetrics::new();
    m.on_connect("dpf", "wss://a");
    let a = m.snapshot();
    let b = a; // copy
    assert_eq!(a, b);
    assert_eq!(a.connects, 1);
}

/// Recording from multiple threads converges to the expected
/// total — the whole point of using atomic counters.
#[test]
fn atomic_metrics_is_thread_safe() {
    use std::sync::Arc;
    use std::thread;

    let m = Arc::new(AtomicMetrics::new());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let m = m.clone();
            thread::spawn(move || {
                for _ in 0..1000 {
                    m.on_bytes_sent("dpf", 1);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(m.snapshot().bytes_sent, 8 * 1000);
    assert_eq!(m.snapshot().frames_sent, 8 * 1000);
}

// ─── Latency-tracking tests ─────────────────────────────────────────────

/// Single completion sets all three latency counters to the
/// observed value — `total`, `min`, and `max` all match.
#[test]
fn atomic_metrics_records_first_latency() {
    let m = AtomicMetrics::new();
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(42));

    let s = m.snapshot();
    assert_eq!(s.total_query_latency_micros, 42_000);
    assert_eq!(s.min_query_latency_micros, 42_000);
    assert_eq!(s.max_query_latency_micros, 42_000);
    assert_eq!(s.mean_query_latency_micros(), Some(42_000));
}

/// Several completions: `total` sums, `min` tracks smallest,
/// `max` tracks largest, mean works.
#[test]
fn atomic_metrics_tracks_min_max_total() {
    let m = AtomicMetrics::new();
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(50));
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(20));
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(80));
    m.on_query_end("dpf", 0, 10, false, Duration::from_millis(10));

    let s = m.snapshot();
    assert_eq!(s.queries_completed, 3);
    assert_eq!(s.query_errors, 1);
    assert_eq!(s.total_query_latency_micros, 160_000);
    assert_eq!(s.min_query_latency_micros, 10_000);
    assert_eq!(s.max_query_latency_micros, 80_000);
    assert_eq!(s.mean_query_latency_micros(), Some(40_000));
}

/// `Duration::ZERO` is a valid (and meaningful) observation — it
/// signals the client didn't have a recorder installed at
/// `on_query_start` time. Recording it should still increment
/// completions but leaves min at zero.
#[test]
fn atomic_metrics_handles_zero_duration() {
    let m = AtomicMetrics::new();
    m.on_query_end("dpf", 0, 10, true, Duration::ZERO);

    let s = m.snapshot();
    assert_eq!(s.queries_completed, 1);
    assert_eq!(s.total_query_latency_micros, 0);
    assert_eq!(s.min_query_latency_micros, 0);
    assert_eq!(s.max_query_latency_micros, 0);
    // Mean exists (1 completion, 0 micros) — distinct from "no
    // completions" which would be `None`.
    assert_eq!(s.mean_query_latency_micros(), Some(0));
}

/// `min_query_latency_micros` stays at the sentinel until the
/// first completion fires.
#[test]
fn atomic_metrics_min_sentinel_until_first_completion() {
    let m = AtomicMetrics::new();
    // Pre-completion: only `on_query_start` and bytes — no
    // `on_query_end`.
    m.on_query_start("dpf", 0, 10);
    m.on_bytes_sent("dpf", 1024);

    let s = m.snapshot();
    assert_eq!(s.queries_started, 1);
    assert_eq!(s.bytes_sent, 1024);
    assert_eq!(s.min_query_latency_micros, u64::MAX);
    assert_eq!(s.max_query_latency_micros, 0);

    // First completion replaces the sentinel.
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(7));
    let s = m.snapshot();
    assert_eq!(s.min_query_latency_micros, 7_000);
    assert_eq!(s.max_query_latency_micros, 7_000);
}

/// `min_query_latency_micros_or_zero` normalizes the sentinel
/// for callers that prefer 0-when-empty. Once a real value is
/// recorded the helper returns it unchanged.
#[test]
fn min_or_zero_helper_normalizes_sentinel() {
    let m = AtomicMetrics::new();
    assert_eq!(m.snapshot().min_query_latency_micros_or_zero(), 0);

    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(3));
    assert_eq!(m.snapshot().min_query_latency_micros_or_zero(), 3_000);
}

/// Latency counters are atomic across threads — concurrent
/// `on_query_end` from many threads converges to a deterministic
/// total.
#[test]
fn atomic_metrics_latency_thread_safe() {
    use std::sync::Arc;
    use std::thread;

    let m = Arc::new(AtomicMetrics::new());
    let threads: Vec<_> = (0..8)
        .map(|tid| {
            let m = m.clone();
            thread::spawn(move || {
                for i in 0..100 {
                    // Mix in tid so durations vary across threads
                    // and the min/max race is meaningful.
                    let micros = (tid as u64 * 1000) + i as u64 + 1;
                    m.on_query_end("dpf", 0, 10, true, Duration::from_micros(micros));
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let s = m.snapshot();
    // 8 threads × 100 completions = 800 successes
    assert_eq!(s.queries_completed, 800);
    assert_eq!(s.query_errors, 0);
    // Smallest possible: tid=0, i=0 → 0*1000 + 0 + 1 = 1
    assert_eq!(s.min_query_latency_micros, 1);
    // Largest possible: tid=7, i=99 → 7*1000 + 99 + 1 = 7100
    assert_eq!(s.max_query_latency_micros, 7100);
    // Sum of 1..=100 plus tid offsets:
    // = sum_{tid=0..8} sum_{i=0..100} (tid*1000 + i + 1)
    // = sum_{tid=0..8} (100*tid*1000 + sum_{i=1..=100} i)
    // = sum_{tid=0..8} (100_000*tid + 5050)
    // = 100_000 * (0+1+2+3+4+5+6+7) + 8*5050
    // = 100_000 * 28 + 40_400
    // = 2_840_400
    assert_eq!(s.total_query_latency_micros, 2_840_400);
}

/// Saturation: a `Duration` larger than `u64::MAX` microseconds
/// (i.e. >584,000 years) saturates instead of wrapping. Real PIR
/// queries never approach this, but the saturation is cheap
/// defensive coding against a runaway clock.
#[test]
fn atomic_metrics_saturates_on_huge_duration() {
    let m = AtomicMetrics::new();
    // u128::MAX micros >> u64::MAX; the conversion saturates.
    m.on_query_end("dpf", 0, 10, true, Duration::new(u64::MAX, 999_999_999));
    let s = m.snapshot();
    assert_eq!(s.max_query_latency_micros, u64::MAX);
}

// ─── Roundtrip-latency tests ────────────────────────────────────────────

/// Single roundtrip sets all four roundtrip counters: observation
/// count = 1, total / min / max all equal to the observed value.
#[test]
fn atomic_metrics_records_first_roundtrip_latency() {
    let m = AtomicMetrics::new();
    m.on_roundtrip_end("dpf", 1024, 2048, Duration::from_millis(15));

    let s = m.snapshot();
    assert_eq!(s.roundtrips_observed, 1);
    assert_eq!(s.total_roundtrip_latency_micros, 15_000);
    assert_eq!(s.min_roundtrip_latency_micros, 15_000);
    assert_eq!(s.max_roundtrip_latency_micros, 15_000);
    assert_eq!(s.mean_roundtrip_latency_micros(), Some(15_000));

    // bytes_out / bytes_in are NOT independently counted by
    // on_roundtrip_end — the per-frame byte callbacks
    // (on_bytes_sent / on_bytes_received) own that. So a recorder
    // that only sees on_roundtrip_end leaves bytes_sent at 0.
    assert_eq!(s.bytes_sent, 0);
    assert_eq!(s.bytes_received, 0);
    assert_eq!(s.frames_sent, 0);
    assert_eq!(s.frames_received, 0);
}

/// Multiple roundtrips: total sums, min tracks smallest, max
/// tracks largest, mean works.
#[test]
fn atomic_metrics_tracks_roundtrip_min_max_total() {
    let m = AtomicMetrics::new();
    m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(50));
    m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(20));
    m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(80));
    m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(10));

    let s = m.snapshot();
    assert_eq!(s.roundtrips_observed, 4);
    assert_eq!(s.total_roundtrip_latency_micros, 160_000);
    assert_eq!(s.min_roundtrip_latency_micros, 10_000);
    assert_eq!(s.max_roundtrip_latency_micros, 80_000);
    assert_eq!(s.mean_roundtrip_latency_micros(), Some(40_000));
}

/// `Duration::ZERO` is a valid observation — a recorder installed
/// mid-roundtrip surfaces it. Recording it still increments
/// `roundtrips_observed` but leaves min at zero.
#[test]
fn atomic_metrics_handles_zero_duration_roundtrip() {
    let m = AtomicMetrics::new();
    m.on_roundtrip_end("dpf", 100, 200, Duration::ZERO);

    let s = m.snapshot();
    assert_eq!(s.roundtrips_observed, 1);
    assert_eq!(s.total_roundtrip_latency_micros, 0);
    assert_eq!(s.min_roundtrip_latency_micros, 0);
    assert_eq!(s.max_roundtrip_latency_micros, 0);
    // Mean exists (1 observation, 0 micros) — distinct from "no
    // observations" which would be `None`.
    assert_eq!(s.mean_roundtrip_latency_micros(), Some(0));
}

/// `min_roundtrip_latency_micros` stays at the sentinel until the
/// first roundtrip fires. Per-query and per-frame sentinels are
/// independent — a recorder that observes queries but no
/// roundtrips (or vice versa) keeps the unused sentinel.
#[test]
fn atomic_metrics_min_sentinel_until_first_roundtrip() {
    let m = AtomicMetrics::new();
    // Pre-roundtrip: only a query completion fires.
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(7));

    let s = m.snapshot();
    assert_eq!(s.queries_completed, 1);
    assert_eq!(s.min_query_latency_micros, 7_000);
    // Roundtrip min is still at the sentinel — no transport-level
    // event has fired.
    assert_eq!(s.roundtrips_observed, 0);
    assert_eq!(s.min_roundtrip_latency_micros, u64::MAX);

    // First roundtrip replaces the roundtrip-min sentinel.
    m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(3));
    let s = m.snapshot();
    assert_eq!(s.min_roundtrip_latency_micros, 3_000);
    assert_eq!(s.max_roundtrip_latency_micros, 3_000);
    // Per-query latency is unchanged.
    assert_eq!(s.min_query_latency_micros, 7_000);
}

/// `min_roundtrip_latency_micros_or_zero` normalizes the sentinel
/// for callers that prefer 0-when-empty. Once a real value is
/// recorded the helper returns it unchanged.
#[test]
fn min_roundtrip_or_zero_helper_normalizes_sentinel() {
    let m = AtomicMetrics::new();
    assert_eq!(m.snapshot().min_roundtrip_latency_micros_or_zero(), 0);

    m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(3));
    assert_eq!(m.snapshot().min_roundtrip_latency_micros_or_zero(), 3_000);
}

/// Roundtrip-latency counters are atomic across threads —
/// concurrent `on_roundtrip_end` from many threads converges to a
/// deterministic total.
#[test]
fn atomic_metrics_roundtrip_latency_thread_safe() {
    use std::sync::Arc;
    use std::thread;

    let m = Arc::new(AtomicMetrics::new());
    let threads: Vec<_> = (0..8)
        .map(|tid| {
            let m = m.clone();
            thread::spawn(move || {
                for i in 0..100 {
                    // Mix in tid so durations vary across threads
                    // and the min/max race is meaningful.
                    let micros = (tid as u64 * 1000) + i as u64 + 1;
                    m.on_roundtrip_end("dpf", 100, 200, Duration::from_micros(micros));
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let s = m.snapshot();
    // 8 threads × 100 roundtrips
    assert_eq!(s.roundtrips_observed, 800);
    // Smallest possible: tid=0, i=0 → 0*1000 + 0 + 1 = 1
    assert_eq!(s.min_roundtrip_latency_micros, 1);
    // Largest possible: tid=7, i=99 → 7*1000 + 99 + 1 = 7100
    assert_eq!(s.max_roundtrip_latency_micros, 7100);
    // Identical sum to the per-query thread-safe test:
    // 100_000 * (0+1+...+7) + 8*5050 = 2_840_400
    assert_eq!(s.total_roundtrip_latency_micros, 2_840_400);
}

/// Saturation matches `on_query_end`: a `Duration` larger than
/// `u64::MAX` microseconds saturates instead of wrapping. Defensive
/// coding only — real roundtrips are sub-second.
#[test]
fn atomic_metrics_saturates_on_huge_roundtrip_duration() {
    let m = AtomicMetrics::new();
    m.on_roundtrip_end("dpf", 100, 200, Duration::new(u64::MAX, 999_999_999));
    let s = m.snapshot();
    assert_eq!(s.max_roundtrip_latency_micros, u64::MAX);
}

/// Per-query and per-frame latency stats live in separate counters
/// — a recorder that sees both kinds of events can report each
/// independently, and the two means are distinct ratios.
#[test]
fn atomic_metrics_query_and_roundtrip_latency_independent() {
    let m = AtomicMetrics::new();
    // 1 query batch, 50ms total
    m.on_query_end("dpf", 0, 10, true, Duration::from_millis(50));
    // 5 roundtrips inside that batch — INDEX + CHUNK + 3 Merkle
    // rounds, say. Sum well under the per-batch latency to
    // simulate how a real recorder would observe both.
    for ms in [5, 8, 10, 6, 9] {
        m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(ms));
    }

    let s = m.snapshot();
    assert_eq!(s.queries_completed, 1);
    assert_eq!(s.total_query_latency_micros, 50_000);
    assert_eq!(s.mean_query_latency_micros(), Some(50_000));

    assert_eq!(s.roundtrips_observed, 5);
    assert_eq!(s.total_roundtrip_latency_micros, 38_000);
    assert_eq!(s.mean_roundtrip_latency_micros(), Some(38_000 / 5));
    assert_eq!(s.min_roundtrip_latency_micros, 5_000);
    assert_eq!(s.max_roundtrip_latency_micros, 10_000);
}

/// The `frames_sent - roundtrips_observed` invariant documented on
/// `roundtrips_observed`: every successful send increments
/// `frames_sent`, but only the matching successful response
/// increments `roundtrips_observed`. A simulated partial-success
/// roundtrip (send OK, recv failed) shows the difference.
#[test]
fn atomic_metrics_frames_minus_roundtrips_signals_partial_failures() {
    let m = AtomicMetrics::new();
    // Two complete roundtrips: bytes_sent + bytes_received +
    // roundtrips_observed all bumped.
    for _ in 0..2 {
        m.on_bytes_sent("dpf", 100);
        m.on_bytes_received("dpf", 200);
        m.on_roundtrip_end("dpf", 100, 200, Duration::from_millis(10));
    }
    // One half-failed roundtrip: send OK (bytes_sent bumped) but
    // recv failed (no on_bytes_received, no on_roundtrip_end).
    m.on_bytes_sent("dpf", 100);

    let s = m.snapshot();
    assert_eq!(s.frames_sent, 3);
    assert_eq!(s.frames_received, 2);
    assert_eq!(s.roundtrips_observed, 2);
    // The diff is the documented "partial-failure" signal.
    assert_eq!(s.frames_sent - s.roundtrips_observed, 1);
}
