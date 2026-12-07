//! Observability: per-client metrics trait + built-in recorders.
//!
//! The [`PirMetrics`] trait is an **observer** — it receives callbacks
//! at well-defined boundaries in each PIR client and transport, and
//! implementations aggregate those events into whatever backend the
//! caller prefers (in-memory atomic counters, Prometheus, StatsD,
//! OpenTelemetry, custom log format, etc.).
//!
//! The trait is additive and opt-in: every callback has a no-op
//! default body, so installing no recorder (or installing
//! [`NoopMetrics`]) is the same as not having metrics at all. This
//! lets us ship metrics hooks without forcing a dependency on any
//! particular observability stack.
//!
//! # Backend-field convention
//!
//! Every callback takes a `backend: &'static str` argument set to one
//! of `"dpf"`, `"harmony"`, or `"onion"`. This mirrors the `backend
//! = …` field on the tracing spans added in Phase 1 of the
//! observability milestone — a downstream implementation can filter or
//! aggregate by backend without caring about the specific client
//! type. The `&'static str` type is chosen so the cost of a callback
//! is a pointer compare / copy, not a `String` clone.
//!
//! # Latency tracking
//!
//! Two latency callbacks are layered on top of the lifecycle counters:
//!
//! - [`on_query_end`](PirMetrics::on_query_end) — wall-clock time for a
//!   complete PIR query batch (INDEX + CHUNK + Merkle rounds for a
//!   single `query_batch` call). Fired from each backend client.
//! - [`on_roundtrip_end`](PirMetrics::on_roundtrip_end) — wall-clock
//!   time for a single transport-level send-then-receive pair (one
//!   request frame out, one response frame in). Fired from each
//!   transport. Captures sub-query timing (each PIR query batch makes
//!   multiple roundtrips), so `roundtrips_observed` divided into
//!   `total_roundtrip_latency_micros` gives the per-frame mean
//!   regardless of how queries are batched above the transport.
//!
//! Both clocks share the same source: [`Instant`] from the
//! [`web-time`](https://crates.io/crates/web-time) crate — a drop-in
//! `std::time::Instant` substitute that uses `performance.now()` on
//! `wasm32-unknown-unknown` (where `std::time::Instant` is not
//! available). Both [`Instant`] and [`Duration`] are re-exported at
//! the crate root so callers don't need their own `web-time` dep.
//!
//! Clients and transports only capture an [`Instant`] when a recorder
//! is installed — when no recorder is present the timing path is fully
//! optimized out, preserving the "no recorder = zero overhead"
//! property and avoiding `performance.now()` JS↔WASM boundary calls
//! on the wasm32 target.
//!
//! # Thread safety
//!
//! Trait objects are `Send + Sync` because PIR clients are
//! `Send + Sync` and the recorder is shared across `.await`
//! boundaries. Implementations that hold interior mutability must
//! therefore use atomics or a synchronization primitive — see
//! [`AtomicMetrics`] below for a lock-free example.
//!
//! # Example
//!
//! ```
//! use std::sync::Arc;
//! use pir_sdk::{AtomicMetrics, Duration, PirMetrics};
//!
//! let recorder = Arc::new(AtomicMetrics::new());
//!
//! // Imagine a `DpfClient` has fired a few callbacks here.
//! recorder.on_connect("dpf", "wss://server0");
//! recorder.on_bytes_sent("dpf", 1024);
//! recorder.on_bytes_received("dpf", 2048);
//! recorder.on_roundtrip_end("dpf", 1024, 2048, Duration::from_millis(15));
//! recorder.on_query_end("dpf", 0, 10, true, Duration::from_millis(42));
//!
//! let snap = recorder.snapshot();
//! assert_eq!(snap.connects, 1);
//! assert_eq!(snap.bytes_sent, 1024);
//! assert_eq!(snap.bytes_received, 2048);
//! assert_eq!(snap.queries_completed, 1);
//! assert_eq!(snap.query_errors, 0);
//! assert_eq!(snap.total_query_latency_micros, 42_000);
//! assert_eq!(snap.min_query_latency_micros, 42_000);
//! assert_eq!(snap.max_query_latency_micros, 42_000);
//! assert_eq!(snap.roundtrips_observed, 1);
//! assert_eq!(snap.total_roundtrip_latency_micros, 15_000);
//! assert_eq!(snap.min_roundtrip_latency_micros, 15_000);
//! assert_eq!(snap.max_roundtrip_latency_micros, 15_000);
//! ```

use std::sync::atomic::{AtomicU64, Ordering};

pub use web_time::{Duration, Instant};

// ─── Trait ──────────────────────────────────────────────────────────────────

/// Observer trait for PIR client + transport metrics.
///
/// All callbacks are no-op by default; implementations override only
/// the events they care about. The trait is designed so that the
/// compiler can inline every call site to a no-op when the default
/// impl is used, making the "no recorder installed" path essentially
/// free.
///
/// The trait is `Send + Sync` because PIR clients are `Send + Sync`
/// and recorders are shared across `.await` points (they're held
/// behind `Arc<dyn PirMetrics>`). Implementations with interior
/// mutability must use atomics or locks.
pub trait PirMetrics: Send + Sync {
    /// Fired when a PIR query batch starts — before any wire I/O.
    /// `num_queries` is the number of script hashes in the batch.
    fn on_query_start(&self, _backend: &'static str, _db_id: u8, _num_queries: usize) {}

    /// Fired when a PIR query batch completes.
    ///
    /// `success = true` means the client produced a well-formed
    /// `Vec<Option<QueryResult>>`; `false` means the batch errored
    /// (connection lost, server error, Merkle verification failure,
    /// etc.).
    ///
    /// `duration` is the wall-clock time between matching
    /// [`on_query_start`](Self::on_query_start) and `on_query_end`
    /// calls. Clients capture an [`Instant`] only when a recorder is
    /// installed (so the timing path is free for the
    /// no-recorder case). If a recorder is installed mid-query — i.e.
    /// after `on_query_start` would have fired but before
    /// `on_query_end` — the duration may be `Duration::ZERO`,
    /// signalling that the start instant was not captured. Recorders
    /// that aggregate latency should treat zero-duration entries as
    /// best-effort rather than precise measurements.
    fn on_query_end(
        &self,
        _backend: &'static str,
        _db_id: u8,
        _num_queries: usize,
        _success: bool,
        _duration: Duration,
    ) {
    }

    /// Fired for every binary frame the transport sends. `bytes` is
    /// the payload length (excluding the 4-byte length prefix that
    /// the framing layer adds). Transports that don't care about
    /// per-frame counting can leave this as the default no-op — the
    /// client still receives aggregated query-level callbacks.
    fn on_bytes_sent(&self, _backend: &'static str, _bytes: usize) {}

    /// Fired for every binary frame the transport receives.
    /// Symmetric to [`on_bytes_sent`](Self::on_bytes_sent).
    fn on_bytes_received(&self, _backend: &'static str, _bytes: usize) {}

    /// Fired when a transport-level send-then-receive pair completes
    /// successfully — one outgoing request frame, one matched response
    /// frame.
    ///
    /// `bytes_out` is the request payload length, `bytes_in` is the
    /// response payload length (matching the value passed to
    /// [`on_bytes_sent`](Self::on_bytes_sent) and
    /// [`on_bytes_received`](Self::on_bytes_received) for the same
    /// frame pair). `duration` is the wall-clock time between the
    /// `send` future being driven and the matching `recv` future
    /// resolving.
    ///
    /// Only fired on full success — a timeout, send error, or
    /// malformed-response error during the roundtrip suppresses this
    /// callback. Per-frame byte callbacks
    /// ([`on_bytes_sent`](Self::on_bytes_sent) /
    /// [`on_bytes_received`](Self::on_bytes_received)) may still fire
    /// for the successful half of a partially-failed roundtrip; the
    /// difference `frames_sent - roundtrips_observed` therefore tells a
    /// caller how many sends succeeded but the matching response
    /// failed.
    ///
    /// Transports capture an [`Instant`] only when a recorder is
    /// installed (so the timing path is free for the no-recorder
    /// case). This is the per-frame counterpart to
    /// [`on_query_end`](Self::on_query_end)'s per-batch latency — a
    /// single PIR query batch makes multiple roundtrips (INDEX +
    /// CHUNK + Merkle), so `total_roundtrip_latency_micros /
    /// roundtrips_observed` gives the per-frame mean regardless of
    /// batching above the transport.
    ///
    /// No `db_id` is recorded because the transport layer is
    /// payload-agnostic — it sees opaque byte frames, not which
    /// database a query targets.
    fn on_roundtrip_end(
        &self,
        _backend: &'static str,
        _bytes_out: usize,
        _bytes_in: usize,
        _duration: Duration,
    ) {
    }

    /// Fired on successful TLS/WebSocket handshake. `url` is the
    /// endpoint that was connected to (for display/logging only —
    /// recorders should avoid using it as a metric dimension since
    /// that would create unbounded cardinality).
    fn on_connect(&self, _backend: &'static str, _url: &str) {}

    /// Fired when the transport is intentionally closed. Not fired
    /// on unexpected disconnects (those surface as `on_query_end`
    /// with `success = false` plus whatever the error taxonomy
    /// raises).
    fn on_disconnect(&self, _backend: &'static str) {}
}

// ─── NoopMetrics ────────────────────────────────────────────────────────────

/// No-op metrics recorder. Use this as a placeholder when you need
/// an `Arc<dyn PirMetrics>` but don't actually want to record
/// anything — e.g. in unit tests where the metrics surface isn't
/// what's being exercised.
///
/// Functionally equivalent to simply not installing a recorder at
/// all; the only reason to use this is API symmetry.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMetrics;

impl PirMetrics for NoopMetrics {}

// ─── AtomicMetrics ──────────────────────────────────────────────────────────

/// Sentinel value stored in [`AtomicMetrics::min_query_latency_micros`]
/// when no completion has been recorded yet. Choosing `u64::MAX`
/// makes the lock-free `fetch_min` update branch-free: the first
/// real measurement always wins regardless of magnitude.
const MIN_LATENCY_SENTINEL: u64 = u64::MAX;

/// In-memory, lock-free metrics recorder backed by atomic counters.
///
/// This is the recommended default for callers that want "give me
/// numbers, I'll look at them later" without plugging in a full
/// observability stack. All counters are `u64` and monotonically
/// non-decreasing (with the exception of `min_query_latency_micros`
/// and `min_roundtrip_latency_micros`, which are monotonically
/// non-increasing once any measurement is recorded — see
/// [`Self::snapshot`] for sentinel semantics); callers snapshot via
/// [`snapshot`](Self::snapshot) and diff two snapshots to get a rate.
///
/// Latency tracking lives alongside the counters at two granularities:
/// - Per-batch: every successful or failed call to
///   [`on_query_end`](PirMetrics::on_query_end) updates
///   `total_query_latency_micros` (sum), `min_query_latency_micros`
///   (lock-free `fetch_min`), and `max_query_latency_micros`
///   (lock-free `fetch_max`). Mean = total /
///   (queries_completed + query_errors).
/// - Per-frame: every successful call to
///   [`on_roundtrip_end`](PirMetrics::on_roundtrip_end) updates the
///   four `*_roundtrip_*` counters analogously, plus
///   `roundtrips_observed`. Mean = total / roundtrips_observed.
///
/// For percentile estimation, install a custom `PirMetrics` impl that
/// maintains a histogram (e.g. via the
/// [`hdrhistogram`](https://crates.io/crates/hdrhistogram) crate).
#[derive(Debug)]
pub struct AtomicMetrics {
    queries_started: AtomicU64,
    queries_completed: AtomicU64,
    query_errors: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    frames_sent: AtomicU64,
    frames_received: AtomicU64,
    connects: AtomicU64,
    disconnects: AtomicU64,
    /// Sum of all observed query durations, in microseconds. Combined
    /// with `queries_completed + query_errors` gives a running mean.
    total_query_latency_micros: AtomicU64,
    /// Smallest observed query duration. Initialized to
    /// [`MIN_LATENCY_SENTINEL`] (`u64::MAX`) so the first real
    /// measurement always wins via `fetch_min`. A snapshot reading
    /// this value as `u64::MAX` indicates no completions have been
    /// recorded yet.
    min_query_latency_micros: AtomicU64,
    /// Largest observed query duration, in microseconds.
    max_query_latency_micros: AtomicU64,
    /// Number of successful transport-level roundtrips (matching
    /// pairs of send + receive that both completed without error).
    /// Use as the denominator for `total_roundtrip_latency_micros`.
    roundtrips_observed: AtomicU64,
    /// Sum of all observed roundtrip durations, in microseconds.
    total_roundtrip_latency_micros: AtomicU64,
    /// Smallest observed roundtrip duration. Initialized to
    /// [`MIN_LATENCY_SENTINEL`] (`u64::MAX`) so the first real
    /// measurement always wins via `fetch_min`. A snapshot reading
    /// this value as `u64::MAX` indicates no roundtrips have been
    /// observed yet.
    min_roundtrip_latency_micros: AtomicU64,
    /// Largest observed roundtrip duration, in microseconds.
    max_roundtrip_latency_micros: AtomicU64,
}

impl Default for AtomicMetrics {
    fn default() -> Self {
        // Hand-written `Default` because `AtomicU64::default()` is 0
        // but `min_query_latency_micros` and
        // `min_roundtrip_latency_micros` need to start at `u64::MAX`
        // for the lock-free `fetch_min` first-write logic to work.
        Self {
            queries_started: AtomicU64::new(0),
            queries_completed: AtomicU64::new(0),
            query_errors: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            frames_sent: AtomicU64::new(0),
            frames_received: AtomicU64::new(0),
            connects: AtomicU64::new(0),
            disconnects: AtomicU64::new(0),
            total_query_latency_micros: AtomicU64::new(0),
            min_query_latency_micros: AtomicU64::new(MIN_LATENCY_SENTINEL),
            max_query_latency_micros: AtomicU64::new(0),
            roundtrips_observed: AtomicU64::new(0),
            total_roundtrip_latency_micros: AtomicU64::new(0),
            min_roundtrip_latency_micros: AtomicU64::new(MIN_LATENCY_SENTINEL),
            max_roundtrip_latency_micros: AtomicU64::new(0),
        }
    }
}

impl AtomicMetrics {
    /// Create a new recorder with all counters zeroed (and
    /// `min_query_latency_micros` initialized to its sentinel).
    pub fn new() -> Self {
        Self::default()
    }

    /// Take a snapshot of every counter. Individual counters are
    /// atomic, but the snapshot as a whole is NOT atomic — two
    /// counters may be observed at slightly different instants. For
    /// most diagnostic purposes this is fine; if you need a
    /// consistent cross-counter view, lock the recorder before
    /// reading (wrap it in a `Mutex` in your own code).
    ///
    /// Latency-snapshot semantics:
    /// - `total_query_latency_micros` and `max_query_latency_micros`
    ///   are 0 when no completions have been recorded.
    /// - `min_query_latency_micros` is `u64::MAX` (the sentinel) when
    ///   no completions have been recorded; otherwise it is the
    ///   smallest observed duration in microseconds. Use the helper
    ///   [`AtomicMetricsSnapshot::min_query_latency_micros_or_zero`]
    ///   if a normalized 0-when-empty value is preferable.
    /// - The four `*_roundtrip_*` counters follow the same pattern:
    ///   `total_roundtrip_latency_micros` and
    ///   `max_roundtrip_latency_micros` are 0 when no roundtrips have
    ///   been observed; `min_roundtrip_latency_micros` is `u64::MAX`
    ///   (the sentinel) — use
    ///   [`AtomicMetricsSnapshot::min_roundtrip_latency_micros_or_zero`]
    ///   for the normalized helper.
    pub fn snapshot(&self) -> AtomicMetricsSnapshot {
        AtomicMetricsSnapshot {
            queries_started: self.queries_started.load(Ordering::Relaxed),
            queries_completed: self.queries_completed.load(Ordering::Relaxed),
            query_errors: self.query_errors.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            frames_sent: self.frames_sent.load(Ordering::Relaxed),
            frames_received: self.frames_received.load(Ordering::Relaxed),
            connects: self.connects.load(Ordering::Relaxed),
            disconnects: self.disconnects.load(Ordering::Relaxed),
            total_query_latency_micros: self.total_query_latency_micros.load(Ordering::Relaxed),
            min_query_latency_micros: self.min_query_latency_micros.load(Ordering::Relaxed),
            max_query_latency_micros: self.max_query_latency_micros.load(Ordering::Relaxed),
            roundtrips_observed: self.roundtrips_observed.load(Ordering::Relaxed),
            total_roundtrip_latency_micros: self
                .total_roundtrip_latency_micros
                .load(Ordering::Relaxed),
            min_roundtrip_latency_micros: self.min_roundtrip_latency_micros.load(Ordering::Relaxed),
            max_roundtrip_latency_micros: self.max_roundtrip_latency_micros.load(Ordering::Relaxed),
        }
    }
}

impl PirMetrics for AtomicMetrics {
    fn on_query_start(&self, _backend: &'static str, _db_id: u8, _num_queries: usize) {
        self.queries_started.fetch_add(1, Ordering::Relaxed);
    }

    fn on_query_end(
        &self,
        _backend: &'static str,
        _db_id: u8,
        _num_queries: usize,
        success: bool,
        duration: Duration,
    ) {
        if success {
            self.queries_completed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.query_errors.fetch_add(1, Ordering::Relaxed);
        }

        // `as_micros() -> u128`; saturate to `u64` so multi-decade
        // measurements (>584,000 years) don't wrap. Real PIR queries
        // are milliseconds-to-seconds so this is purely defensive.
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);

        self.total_query_latency_micros
            .fetch_add(micros, Ordering::Relaxed);
        // `fetch_min` and `fetch_max` are stable on `AtomicU64` since
        // Rust 1.45; the lock-free CAS loop is internal to libstd.
        // Initial sentinel (`u64::MAX`) means the first measurement
        // always wins on `fetch_min`.
        self.min_query_latency_micros
            .fetch_min(micros, Ordering::Relaxed);
        self.max_query_latency_micros
            .fetch_max(micros, Ordering::Relaxed);
    }

    fn on_bytes_sent(&self, _backend: &'static str, bytes: usize) {
        self.bytes_sent.fetch_add(bytes as u64, Ordering::Relaxed);
        self.frames_sent.fetch_add(1, Ordering::Relaxed);
    }

    fn on_bytes_received(&self, _backend: &'static str, bytes: usize) {
        self.bytes_received
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.frames_received.fetch_add(1, Ordering::Relaxed);
    }

    fn on_roundtrip_end(
        &self,
        _backend: &'static str,
        _bytes_out: usize,
        _bytes_in: usize,
        duration: Duration,
    ) {
        self.roundtrips_observed.fetch_add(1, Ordering::Relaxed);

        // Same saturation pattern as `on_query_end`: clamp to `u64`
        // microseconds rather than wrapping a `u128` from `as_micros`.
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);

        self.total_roundtrip_latency_micros
            .fetch_add(micros, Ordering::Relaxed);
        self.min_roundtrip_latency_micros
            .fetch_min(micros, Ordering::Relaxed);
        self.max_roundtrip_latency_micros
            .fetch_max(micros, Ordering::Relaxed);
    }

    fn on_connect(&self, _backend: &'static str, _url: &str) {
        self.connects.fetch_add(1, Ordering::Relaxed);
    }

    fn on_disconnect(&self, _backend: &'static str) {
        self.disconnects.fetch_add(1, Ordering::Relaxed);
    }
}

/// Snapshot of an [`AtomicMetrics`] recorder's counters at a single
/// instant. See [`AtomicMetrics::snapshot`] for the consistency
/// caveat (counter-level atomic but not cross-counter atomic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicMetricsSnapshot {
    pub queries_started: u64,
    pub queries_completed: u64,
    pub query_errors: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub frames_sent: u64,
    pub frames_received: u64,
    pub connects: u64,
    pub disconnects: u64,
    /// Sum of every observed query duration in microseconds. Divide
    /// by `queries_completed + query_errors` for the running mean.
    pub total_query_latency_micros: u64,
    /// Smallest observed query duration in microseconds. `u64::MAX`
    /// when no completions have been recorded — see
    /// [`Self::min_query_latency_micros_or_zero`] for a normalized
    /// helper.
    pub min_query_latency_micros: u64,
    /// Largest observed query duration in microseconds. 0 when no
    /// completions have been recorded.
    pub max_query_latency_micros: u64,
    /// Number of successful transport-level roundtrips observed
    /// (matching pairs of send + receive). Use as the denominator for
    /// `total_roundtrip_latency_micros`. Distinct from `frames_sent`
    /// (which counts every successful send, even those whose response
    /// failed); `frames_sent - roundtrips_observed` is the number of
    /// sends that succeeded but the matching response failed.
    pub roundtrips_observed: u64,
    /// Sum of every observed roundtrip duration in microseconds.
    /// Divide by `roundtrips_observed` for the running mean.
    pub total_roundtrip_latency_micros: u64,
    /// Smallest observed roundtrip duration in microseconds.
    /// `u64::MAX` when no roundtrips have been observed — see
    /// [`Self::min_roundtrip_latency_micros_or_zero`] for a normalized
    /// helper.
    pub min_roundtrip_latency_micros: u64,
    /// Largest observed roundtrip duration in microseconds. 0 when no
    /// roundtrips have been observed.
    pub max_roundtrip_latency_micros: u64,
}

impl Default for AtomicMetricsSnapshot {
    fn default() -> Self {
        // Mirrors `AtomicMetrics::default()` —
        // `min_{query,roundtrip}_latency_micros` start at the sentinel
        // so two snapshots from a fresh recorder compare equal.
        Self {
            queries_started: 0,
            queries_completed: 0,
            query_errors: 0,
            bytes_sent: 0,
            bytes_received: 0,
            frames_sent: 0,
            frames_received: 0,
            connects: 0,
            disconnects: 0,
            total_query_latency_micros: 0,
            min_query_latency_micros: MIN_LATENCY_SENTINEL,
            max_query_latency_micros: 0,
            roundtrips_observed: 0,
            total_roundtrip_latency_micros: 0,
            min_roundtrip_latency_micros: MIN_LATENCY_SENTINEL,
            max_roundtrip_latency_micros: 0,
        }
    }
}

impl AtomicMetricsSnapshot {
    /// Total observed query completions: `queries_completed +
    /// query_errors`. Useful as the denominator for mean-latency
    /// calculations.
    pub fn total_query_completions(&self) -> u64 {
        self.queries_completed + self.query_errors
    }

    /// Mean query latency in microseconds, or `None` if no
    /// completions have been recorded.
    pub fn mean_query_latency_micros(&self) -> Option<u64> {
        let n = self.total_query_completions();
        if n == 0 {
            None
        } else {
            Some(self.total_query_latency_micros / n)
        }
    }

    /// Returns the minimum observed query latency in microseconds,
    /// or 0 if no completions have been recorded. Convenience helper
    /// for callers that prefer a normalized 0-when-empty value over
    /// the raw sentinel.
    pub fn min_query_latency_micros_or_zero(&self) -> u64 {
        if self.min_query_latency_micros == MIN_LATENCY_SENTINEL {
            0
        } else {
            self.min_query_latency_micros
        }
    }

    /// Mean roundtrip latency in microseconds, or `None` if no
    /// roundtrips have been observed. Per-frame counterpart to
    /// [`Self::mean_query_latency_micros`].
    pub fn mean_roundtrip_latency_micros(&self) -> Option<u64> {
        if self.roundtrips_observed == 0 {
            None
        } else {
            Some(self.total_roundtrip_latency_micros / self.roundtrips_observed)
        }
    }

    /// Returns the minimum observed roundtrip latency in microseconds,
    /// or 0 if no roundtrips have been observed. Convenience helper
    /// for callers that prefer a normalized 0-when-empty value over
    /// the raw sentinel — per-frame counterpart to
    /// [`Self::min_query_latency_micros_or_zero`].
    pub fn min_roundtrip_latency_micros_or_zero(&self) -> u64 {
        if self.min_roundtrip_latency_micros == MIN_LATENCY_SENTINEL {
            0
        } else {
            self.min_roundtrip_latency_micros
        }
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
