use super::*;
use std::sync::Arc;

fn round_index(server_id: u8, db_id: u8, k: usize, items_per_group: u32) -> RoundProfile {
    RoundProfile {
        kind: RoundKind::Index,
        server_id,
        db_id: Some(db_id),
        request_bytes: 0,
        response_bytes: 0,
        items: vec![items_per_group; k],
    }
}

fn round_index_merkle(level: u8, batch: usize, per_query: u32) -> RoundProfile {
    RoundProfile {
        kind: RoundKind::IndexMerkleSiblings { level },
        server_id: 0,
        db_id: Some(0),
        request_bytes: 0,
        response_bytes: 0,
        items: vec![per_query; batch],
    }
}

#[test]
fn noop_recorder_is_silent() {
    let r = NoopLeakageRecorder;
    r.record_round("dpf", round_index(0, 0, 75, 2));
    // Nothing to assert — the point of NoopLeakageRecorder is that
    // it compiles, doesn't panic, and discards the round.
}

#[test]
fn buffering_recorder_starts_empty() {
    let r = BufferingLeakageRecorder::new();
    assert!(r.is_empty());
    assert_eq!(r.len(), 0);
    assert_eq!(r.snapshot(), Vec::<RoundProfile>::new());
}

#[test]
fn buffering_recorder_appends_in_emission_order() {
    let r = BufferingLeakageRecorder::new();
    r.record_round("dpf", round_index(0, 0, 75, 2));
    r.record_round("dpf", round_index(1, 0, 75, 2));
    r.record_round("dpf", round_index_merkle(0, 1, 2));

    assert_eq!(r.len(), 3);
    let snap = r.snapshot();
    assert_eq!(snap[0].server_id, 0);
    assert_eq!(snap[1].server_id, 1);
    assert!(matches!(
        snap[2].kind,
        RoundKind::IndexMerkleSiblings { level: 0 }
    ));
}

#[test]
fn take_profile_drains_buffer() {
    let r = BufferingLeakageRecorder::new();
    r.record_round("dpf", round_index(0, 0, 75, 2));
    r.record_round("dpf", round_index(1, 0, 75, 2));

    let p = r.take_profile("dpf");
    assert_eq!(p.backend, "dpf");
    assert_eq!(p.rounds.len(), 2);
    // Buffer is now empty — the recorder is reusable for the next query.
    assert!(r.is_empty());
}

#[test]
fn buffering_recorder_clear() {
    let r = BufferingLeakageRecorder::new();
    r.record_round("dpf", round_index(0, 0, 75, 2));
    assert_eq!(r.len(), 1);
    r.clear();
    assert!(r.is_empty());
}

/// The simulator-property test pattern: two queries with the same
/// admitted leakage produce equal `LeakageProfile`s.
#[test]
fn structural_equality_of_two_identical_profiles() {
    let r1 = BufferingLeakageRecorder::new();
    let r2 = BufferingLeakageRecorder::new();
    // Imagine these are two different not-found queries — same
    // admitted leakage (no CHUNK round), identical INDEX +
    // INDEX-Merkle shape.
    for r in [&r1, &r2] {
        r.record_round("dpf", round_index(0, 0, 75, 2));
        r.record_round("dpf", round_index(1, 0, 75, 2));
        r.record_round("dpf", round_index_merkle(0, 1, 2));
    }
    assert_eq!(r1.take_profile("dpf"), r2.take_profile("dpf"));
}

/// Differing item counts at the per-message level produce unequal
/// profiles — what would happen if one client's INDEX-Merkle
/// emitted only 1 item per query (the leak the 2026 invariant
/// closed).
#[test]
fn structural_inequality_when_index_merkle_count_drifts() {
    let good = BufferingLeakageRecorder::new();
    let bad = BufferingLeakageRecorder::new();
    good.record_round("dpf", round_index_merkle(0, 1, 2));
    bad.record_round("dpf", round_index_merkle(0, 1, 1));
    assert_ne!(good.take_profile("dpf"), bad.take_profile("dpf"));
}

/// Recorder works through `Arc<dyn LeakageRecorder>` — the actual
/// usage shape, since clients hold trait objects.
#[test]
fn recorder_through_dyn_trait_object() {
    let r = Arc::new(BufferingLeakageRecorder::new());
    let dyn_r: Arc<dyn LeakageRecorder> = r.clone();
    dyn_r.record_round("harmony", round_index(0, 1, 75, 2));
    assert_eq!(r.len(), 1);
}

/// Multiple threads recording concurrently — the `Mutex<Vec>` is
/// trivially correct but we verify the count.
#[test]
fn buffering_recorder_is_thread_safe() {
    use std::thread;
    let r = Arc::new(BufferingLeakageRecorder::new());
    let threads: Vec<_> = (0..8)
        .map(|tid| {
            let r = r.clone();
            thread::spawn(move || {
                for _ in 0..100 {
                    r.record_round("dpf", round_index(tid as u8 % 2, 0, 75, 2));
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(r.len(), 800);
}

#[test]
fn items_uniform_checks_length_and_value() {
    let r = round_index(0, 0, 75, 2);
    assert!(r.items_uniform(75, 2));
    // Wrong length.
    assert!(!r.items_uniform(74, 2));
    // Wrong value.
    assert!(!r.items_uniform(75, 3));
    // Empty profile vacuously satisfies length=0 / any value, but the
    // helper still requires the length match.
    let empty = RoundProfile {
        kind: RoundKind::Info,
        server_id: 0,
        db_id: None,
        request_bytes: 0,
        response_bytes: 0,
        items: Vec::new(),
    };
    assert!(empty.items_uniform(0, 99));
    assert!(!empty.items_uniform(1, 0));
}

#[test]
fn items_uniform_rejects_one_outlier() {
    let mut r = round_index(0, 0, 75, 2);
    r.items[40] = 1;
    assert!(!r.items_uniform(75, 2));
}

#[test]
fn kind_matches_ignores_inner_level() {
    let r = round_index_merkle(7, 1, 2);
    // Same variant, different level — should still match.
    assert!(r.kind_matches(&RoundKind::IndexMerkleSiblings { level: 0 }));
    // Different variant — should not match.
    assert!(!r.kind_matches(&RoundKind::ChunkMerkleSiblings { level: 7 }));
    assert!(!r.kind_matches(&RoundKind::Index));
}

#[test]
fn rounds_of_kind_filters_across_levels() {
    let mut p = LeakageProfile::new("dpf");
    p.rounds.push(round_index(0, 0, 75, 2));
    p.rounds.push(round_index_merkle(0, 1, 2));
    p.rounds.push(round_index_merkle(1, 1, 2));
    p.rounds.push(round_index_merkle(2, 1, 2));

    let merkle_rounds: Vec<_> = p
        .rounds_of_kind(&RoundKind::IndexMerkleSiblings { level: 0 })
        .collect();
    // All three IndexMerkleSiblings rounds match, regardless of level.
    assert_eq!(merkle_rounds.len(), 3);
    assert_eq!(
        p.count_of_kind(&RoundKind::IndexMerkleSiblings { level: 0 }),
        3
    );
    // Index variant is distinct.
    assert_eq!(p.count_of_kind(&RoundKind::Index), 1);
    // Variants not present in the profile return 0.
    assert_eq!(p.count_of_kind(&RoundKind::Chunk), 0);
    assert_eq!(p.count_of_kind(&RoundKind::OnionKeyRegister), 0);
}

#[cfg(feature = "serde")]
#[test]
fn round_profile_json_roundtrips() {
    let r = round_index_merkle(0, 3, 2);
    let s = serde_json::to_string(&r).unwrap();
    let r2: RoundProfile = serde_json::from_str(&s).unwrap();
    assert_eq!(r, r2);
}

#[cfg(feature = "serde")]
#[test]
fn leakage_profile_json_roundtrips() {
    let mut p = LeakageProfile::new("onion");
    p.rounds.push(round_index(0, 0, 75, 2));
    p.rounds.push(round_index_merkle(0, 1, 2));

    let s = serde_json::to_string(&p).unwrap();
    let p2: LeakageProfile = serde_json::from_str(&s).unwrap();
    assert_eq!(p, p2);
}

/// Pin the exact JSON shape so the TypeScript port (Phase 2.3) can
/// match it. If this test fails, update `web/src/leakage.ts` and
/// the cross-language diff fixture together.
#[cfg(feature = "serde")]
#[test]
fn leakage_profile_json_shape_is_pinned() {
    let r1 = RoundProfile {
        kind: RoundKind::Index,
        server_id: 0,
        db_id: Some(3),
        request_bytes: 1024,
        response_bytes: 4096,
        items: vec![2, 2],
    };
    let r2 = RoundProfile {
        kind: RoundKind::IndexMerkleSiblings { level: 7 },
        server_id: 0,
        db_id: Some(3),
        request_bytes: 100,
        response_bytes: 200,
        items: vec![1, 1],
    };
    let r3 = RoundProfile {
        kind: RoundKind::Info,
        server_id: 0,
        db_id: None,
        request_bytes: 5,
        response_bytes: 23,
        items: vec![],
    };

    let s1 = serde_json::to_string(&r1).unwrap();
    let s2 = serde_json::to_string(&r2).unwrap();
    let s3 = serde_json::to_string(&r3).unwrap();

    // Goal of the pin: TypeScript can produce these exact strings.
    // `#[serde(flatten)]` on the `kind` field merges the enum's
    // tag into the struct keys; parametric variants like
    // `IndexMerkleSiblings { level }` add a sibling `level` key.
    assert_eq!(
        s1,
        r#"{"kind":"index","server_id":0,"db_id":3,"request_bytes":1024,"response_bytes":4096,"items":[2,2]}"#,
    );
    assert_eq!(
        s2,
        r#"{"kind":"index_merkle_siblings","level":7,"server_id":0,"db_id":3,"request_bytes":100,"response_bytes":200,"items":[1,1]}"#,
    );
    assert_eq!(
        s3,
        r#"{"kind":"info","server_id":0,"db_id":null,"request_bytes":5,"response_bytes":23,"items":[]}"#,
    );
}
