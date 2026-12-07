use super::*;

#[test]
fn retry_policy_default_matches_constants() {
    let policy = RetryPolicy::default();
    assert_eq!(policy.max_attempts, DEFAULT_MAX_CONNECT_ATTEMPTS);
    assert_eq!(policy.initial_delay, DEFAULT_INITIAL_BACKOFF_DELAY);
    assert_eq!(policy.max_delay, DEFAULT_MAX_BACKOFF_DELAY);
    assert_eq!(policy.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
}

#[test]
fn retry_policy_single_attempt() {
    let policy = RetryPolicy::single_attempt();
    assert_eq!(policy.max_attempts, 1);
    // Other knobs should still match default so if the caller opts
    // back into retries via `with_max_attempts` they get sane values.
    assert_eq!(policy.initial_delay, DEFAULT_INITIAL_BACKOFF_DELAY);
}

#[test]
fn backoff_delay_doubles_then_caps() {
    let policy = RetryPolicy {
        max_attempts: 10,
        initial_delay: Duration::from_millis(100),
        max_delay: Duration::from_millis(800),
        connect_timeout: Duration::from_secs(5),
    };
    assert_eq!(policy.backoff_delay(0), Duration::from_millis(100));
    assert_eq!(policy.backoff_delay(1), Duration::from_millis(200));
    assert_eq!(policy.backoff_delay(2), Duration::from_millis(400));
    assert_eq!(policy.backoff_delay(3), Duration::from_millis(800));
    // Cap kicks in here — raw would be 1600ms but max_delay caps it.
    assert_eq!(policy.backoff_delay(4), Duration::from_millis(800));
    assert_eq!(policy.backoff_delay(5), Duration::from_millis(800));
}

#[test]
fn backoff_delay_handles_large_attempts_without_overflow() {
    // A huge attempt count should saturate to max_delay, not panic
    // on `Duration::checked_mul(u32::MAX)`.
    let policy = RetryPolicy {
        max_attempts: 100,
        initial_delay: Duration::from_millis(1),
        max_delay: Duration::from_secs(10),
        connect_timeout: Duration::from_secs(5),
    };
    assert_eq!(policy.backoff_delay(64), policy.max_delay);
    assert_eq!(policy.backoff_delay(1_000), policy.max_delay);
}

/// Build a `[4B len LE][body]` record from `body`.
fn make_record(body: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(4 + body.len());
    r.extend_from_slice(&(body.len() as u32).to_le_bytes());
    r.extend_from_slice(body);
    r
}

#[test]
fn take_record_from_buf_empty_buf_returns_none() {
    let mut buf: Vec<u8> = Vec::new();
    let out = WsConnection::take_record_from_buf(&mut buf).expect("ok");
    assert!(out.is_none());
    assert!(buf.is_empty());
}

#[test]
fn take_record_from_buf_single_record_drains_to_empty() {
    let mut buf = make_record(&[0x41, 0xaa, 0xbb]);
    let out = WsConnection::take_record_from_buf(&mut buf)
        .expect("ok")
        .expect("some");
    assert_eq!(out, make_record(&[0x41, 0xaa, 0xbb]));
    assert!(buf.is_empty());
    // Next call sees an empty buffer.
    assert!(WsConnection::take_record_from_buf(&mut buf)
        .expect("ok")
        .is_none());
}

#[test]
fn take_record_from_buf_demuxes_two_records() {
    let r1 = make_record(b"first");
    let r2 = make_record(b"second-payload");
    let mut buf = Vec::new();
    buf.extend_from_slice(&r1);
    buf.extend_from_slice(&r2);

    let out1 = WsConnection::take_record_from_buf(&mut buf)
        .expect("ok")
        .expect("some");
    assert_eq!(out1, r1, "first record byte-identical");
    let out2 = WsConnection::take_record_from_buf(&mut buf)
        .expect("ok")
        .expect("some");
    assert_eq!(out2, r2, "second record byte-identical");
    assert!(buf.is_empty());
    assert!(WsConnection::take_record_from_buf(&mut buf)
        .expect("ok")
        .is_none());
}

#[test]
fn take_record_from_buf_truncated_length_errors() {
    // Length prefix claims 100 bytes but only 5 trailing bytes
    // present — must error so the caller doesn't hang waiting for
    // more buffer.
    let mut buf = Vec::new();
    buf.extend_from_slice(&(100u32).to_le_bytes());
    buf.extend_from_slice(b"short");
    let err = WsConnection::take_record_from_buf(&mut buf).expect_err("err");
    match err {
        PirError::Protocol(msg) => {
            assert!(msg.contains("truncated"), "msg = {}", msg);
        }
        other => panic!("expected Protocol, got {:?}", other),
    }
    assert!(buf.is_empty(), "buf cleared after error");
}

#[test]
fn take_record_from_buf_partial_prefix_errors() {
    // Fewer than 4 bytes of length prefix can only happen if a
    // previous record ate the first 3 bytes — that's a protocol
    // violation, so we error rather than silently dropping it.
    let mut buf: Vec<u8> = vec![1, 2, 3];
    let err = WsConnection::take_record_from_buf(&mut buf).expect_err("err");
    match err {
        PirError::Protocol(msg) => {
            assert!(msg.contains("ended mid-record"), "msg = {}", msg);
        }
        other => panic!("expected Protocol, got {:?}", other),
    }
}

/// Server-side coalescing-then-client-side demux round-trip check.
///
/// Mirrors what `send_resp_batch` produces in
/// `crates/server/common/src/io.rs` for the no-channel case: a
/// `Vec` of `[4B len][body]` records concatenated back-to-back into
/// one buffer. Demuxing must return the exact same records in
/// order — this is the strongest argument the coalescing doesn't
/// change protocol semantics.
#[test]
fn batch_round_trip_demuxes_to_original_records() {
    let originals: Vec<Vec<u8>> = (0u8..7)
        .map(|i| make_record(&[i, 0x41, 0xaa, 0xbb, 0xcc, i.wrapping_add(0x10)]))
        .collect();
    // Concat: simulates one WS Binary message carrying all 7 records.
    let mut batch = Vec::new();
    for r in &originals {
        batch.extend_from_slice(r);
    }
    // Drain: simulates the client's recv-loop pulling one record
    // per recv() call.
    let mut drained = Vec::new();
    while let Some(r) = WsConnection::take_record_from_buf(&mut batch).expect("ok") {
        drained.push(r);
    }
    assert_eq!(drained, originals, "round-tripped records match");
    assert!(batch.is_empty());
}

/// Small helper: run `fut` and panic if it returns `Ok` — `WsConnection`
/// itself doesn't implement `Debug` (the underlying `SplitSink`/`SplitStream`
/// don't either), so `.unwrap_err()` doesn't typecheck. Match is fine.
async fn expect_err<T>(fut: impl std::future::Future<Output = PirResult<T>>) -> PirError {
    match fut.await {
        Ok(_) => panic!("expected error, got Ok"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn connect_once_fails_on_unresolvable_host() {
    // `ws://invalid.pir-sdk-test.local:9/` should never resolve —
    // reserved TLD, reserved port. The error must be a connection
    // error (not a panic, not a hang).
    let err = expect_err(WsConnection::connect_once(
        "ws://invalid.pir-sdk-test.local:9/",
    ))
    .await;
    assert!(
        err.is_connection_error(),
        "expected connection error, got {:?}",
        err,
    );
}

#[tokio::test]
async fn connect_respects_connect_timeout() {
    // 10.255.255.1 is RFC1918 unlikely-routable. Give it a
    // ridiculously short deadline; we should get a `Timeout` well
    // before any real TCP SYN retry would fire.
    //
    // On CI runners this may instead return ConnectionFailed if the
    // route is immediately unreachable (ICMP host-unreachable) —
    // both outcomes are fine, the point is it *doesn't hang*.
    let policy = RetryPolicy {
        max_attempts: 1,
        initial_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(1),
        connect_timeout: Duration::from_millis(50),
    };
    let err = expect_err(WsConnection::connect_with_backoff(
        "ws://10.255.255.1:9/",
        policy,
    ))
    .await;
    assert!(
        err.is_connection_error(),
        "expected connection error, got {:?}",
        err,
    );
}

#[tokio::test]
async fn connect_with_backoff_retries_then_gives_up() {
    // Unresolvable host — every attempt will fail with a connection
    // error. The loop should make exactly `max_attempts` attempts
    // and then surface the last error. We can't easily assert the
    // attempt count from outside, but we CAN assert the total
    // elapsed time exceeds the sum of backoff delays. With
    // `initial_delay = 20ms` and 3 attempts, the floor is 20 + 40
    // = 60ms of sleep (plus up to 3 × connect_timeout of connect
    // work, which is irrelevant since DNS fails immediately).
    let policy = RetryPolicy {
        max_attempts: 3,
        initial_delay: Duration::from_millis(20),
        max_delay: Duration::from_millis(200),
        connect_timeout: Duration::from_millis(200),
    };
    let start = std::time::Instant::now();
    let err = expect_err(WsConnection::connect_with_backoff(
        "ws://invalid.pir-sdk-test.local:9/",
        policy,
    ))
    .await;
    let elapsed = start.elapsed();
    assert!(err.is_connection_error());
    // Floor: 20ms + 40ms = 60ms of backoff sleeps between 3 attempts.
    assert!(
        elapsed >= Duration::from_millis(60),
        "expected ≥60ms elapsed (3 attempts × backoff), got {:?}",
        elapsed,
    );
}
