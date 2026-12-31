//! Phase 2.2 leakage-profile integration tests.
//!
//! These tests run real PIR queries through real servers and assert
//! per-message invariants + the simulator property on the captured
//! [`LeakageProfile`]. They are `#[ignore]` for the same reason
//! `integration_test.rs` is — they require either network access to
//! the public deployment (the default) or local servers via the
//! `PIR_*_URL` env vars.
//!
//! Run with:
//!   cargo test -p pir-sdk-client --test leakage_integration_test -- --ignored
//!   cargo test -p pir-sdk-client --features onion --test leakage_integration_test -- --ignored
//!
//! See `docs/VERIFICATION_OVERVIEW.md` for the framework: a leakage
//! function `L(q)` defines what each query is allowed to leak; the
//! simulator property says two queries with the same `L(q)` produce
//! structurally equivalent transcripts. The asserts below are the
//! operational form of that property.
//!
//! What's covered today (Phase 2.2):
//!
//!   * **(a) Per-message invariant** assertions — `Index` rounds always
//!     carry K groups with the per-backend per-group constant (Onion: 2).
//! * **(b) Simulator property** — two not-found queries with different
//!   scripthashes must produce structurally equal profiles (same
//!   number of rounds, same kinds, same items shapes). Bytes are
//!   compared too: FHE ciphertexts are fixed-length per param set, so
//!   two not-found queries should produce byte-identical transcripts.
//! * **(c) CHUNK Round-Presence Symmetry P1** — the wire transcript's
//!   round count depends only on batch size, never on per-query
//!   found/not-found classification. Encoded by:
//!     - `*_per_message_invariants_not_found` asserting ≥1 K_CHUNK-padded
//!       CHUNK round even for not-found;
//!     - `*_found_vs_not_found_have_same_round_count` asserting the
//!       found and not-found profiles emit equal CHUNK and total
//!       round counts;
//!     - `*_round_count_is_function_of_batch_size_only` as the
//!       integration-level binding of the helper-level Kani harness on
//!       `items_from_trace`.

#[cfg(feature = "onion")]
use std::sync::Arc;

use pir_core::hash::derive_groups_3_v3;
use pir_sdk::ScriptHash;
#[cfg(feature = "onion")]
use pir_sdk::{BufferingLeakageRecorder, LeakageProfile, PirClient, PirError, RoundKind};

// Live-server session helpers (attest, secure channel, database proof).
// See `tests/common/mod.rs`.
#[cfg(feature = "onion")]
mod common;

#[cfg(feature = "onion")]
use pir_sdk_client::OnionClient;

// ─── Server URL helpers (mirror integration_test.rs) ────────────────────────

#[cfg(feature = "onion")]
const DEFAULT_ONION_URL: &str = "wss://weikeng1.bitcoinpir.org";

#[cfg(feature = "onion")]
fn onion_url() -> String {
    std::env::var("PIR_ONION_URL").unwrap_or_else(|_| DEFAULT_ONION_URL.into())
}

// ─── Test corpus ────────────────────────────────────────────────────────────

/// Two distinct scripthashes — both extremely unlikely to exist
/// on-chain, so both queries follow the not-found path. The
/// simulator-property test compares their profiles for structural
/// equality.
#[cfg(feature = "onion")]
fn not_found_pair() -> (ScriptHash, ScriptHash) {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    // Diverge in every byte so the cuckoo positions hit unrelated bins
    // — this is the worst case for "do these queries leak the same thing".
    for i in 0..32 {
        a[i] = (i as u8).wrapping_mul(17);
        b[i] = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    (a, b)
}

/// Two known-found script keys. These are the SHA-256 values of demo
/// scriptPubKeys from `web/src/example_spks.json` (see hardening notes in
/// `docs/VERIFICATION_OVERVIEW.md`). They have valid on-chain UTXO sets
/// at the public Hetzner deployment's indexed height, so a `query_batch`
/// against them will follow the FOUND path: INDEX rounds + CHUNK rounds
/// + Merkle verification across both INDEX and CHUNK trees.
///
/// If a future server rebuild drops these from the index, the FOUND
/// tests below will degrade to NOT-FOUND (CHUNK rounds disappear); the
/// `found_query_includes_chunk_rounds` assertion fires loudly so the
/// drift is caught rather than silently weakening the corpus.
#[cfg(feature = "onion")]
fn found_pair() -> (ScriptHash, ScriptHash) {
    // SHA-256(76a91484407a2fe50de7b97ef1a80613b41d06af8fa38788ac) — P2PKH
    let a = hex_to_array("67bf476f5298e049e161c21fcf1e1e466c80a249696608ed6e26d2d45c154375");
    // SHA-256(0014528aa6fb623acd8f574abc89508e0a42cde57b8b) — P2WPKH
    let b = hex_to_array("e7717af70929fddcba1bfaf8680a217199826a42f711d8f148f12def37fec164");
    (a, b)
}

fn hex_to_array(hex: &str) -> ScriptHash {
    let bytes = hex::decode(hex).expect("valid hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

// ─── Generic invariant checks ───────────────────────────────────────────────

/// Assert PIR-level K-padding only (Index + Chunk). Merkle rounds use
/// a separate K (the one for DPF, but a *different* one
/// for OnionPIR — `level_info.k` from the per-DB Merkle metadata
/// rather than the main PIR `index_k`/`chunk_k`).
#[cfg(feature = "onion")]
fn assert_pir_k_padding(profile: &LeakageProfile, k_index: usize, k_chunk: usize) {
    for (i, r) in profile.rounds.iter().enumerate() {
        match r.kind {
            RoundKind::Index => assert_eq!(
                r.items.len(),
                k_index,
                "round[{}] Index: items.len()={}, expected K={}",
                i,
                r.items.len(),
                k_index,
            ),
            RoundKind::Chunk => assert_eq!(
                r.items.len(),
                k_chunk,
                "round[{}] Chunk: items.len()={}, expected K_CHUNK={}",
                i,
                r.items.len(),
                k_chunk,
            ),
            // Merkle-level rounds covered by `assert_merkle_per_level_uniform`.
            _ => {}
        }
    }
}

/// Assert that every Merkle sibling round at the same level emits the
/// same number of items. This captures the K-padding invariant at the
/// Merkle level without requiring the test to know what K_merkle is —
/// a server-driven parameter (`level_info.k`) that is constant per
/// (level, tree) for a given DB but may differ from K_pir.
#[cfg(feature = "onion")]
fn assert_merkle_per_level_uniform(profile: &LeakageProfile) {
    use std::collections::HashMap;
    // Key: (variant_kind, level). Value: first observed items.len() for
    // any round matching that key. Re-observation must match.
    let mut seen: HashMap<(&'static str, u8), usize> = HashMap::new();
    for (i, r) in profile.rounds.iter().enumerate() {
        let key: Option<(&'static str, u8)> = match r.kind {
            RoundKind::IndexMerkleSiblings { level } => Some(("index_merkle", level)),
            RoundKind::ChunkMerkleSiblings { level } => Some(("chunk_merkle", level)),
            _ => None,
        };
        if let Some(k) = key {
            let n = r.items.len();
            match seen.entry(k) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(n);
                }
                std::collections::hash_map::Entry::Occupied(e) => {
                    assert_eq!(
                        *e.get(),
                        n,
                        "round[{}] {:?}: items.len()={}, expected {} \
                         (mismatched K-padding within Merkle level)",
                        i,
                        r.kind,
                        n,
                        *e.get(),
                    );
                }
            }
        }
    }
}

/// Assert per-group item-count uniformity within each round of the
/// given kind. The expected value is whatever `items[0]` is — we
/// don't hardcode INDEX_CUCKOO_NUM_HASHES (DPF/Onion)
/// here because some are computed per-DB. Catches any drift between
/// groups within a single round.
#[cfg(feature = "onion")]
fn assert_per_round_uniform(profile: &LeakageProfile, kind_match: &RoundKind) {
    for (i, r) in profile.rounds_of_kind(kind_match).enumerate() {
        if r.items.is_empty() {
            continue;
        }
        let first = r.items[0];
        for (g, &v) in r.items.iter().enumerate() {
            assert_eq!(
                v, first,
                "round[{} of {:?}] group[{}]={}, expected uniform (first={})",
                i, r.kind, g, v, first,
            );
        }
    }
}

/// Assert the simulator property at structural level: two profiles
/// agree on every wire-observable shape (round kinds, server ids,
/// db_ids, item shapes, byte counts).
///
/// For DPF / OnionPIR the byte counts are fixed-length per parameter
/// set so two not-found queries must produce *byte-identical*
/// transcripts. If this assertion fires it means somewhere a query
/// hash leaks into the encoding length, which would be a real
/// finding.
#[cfg(feature = "onion")]
fn assert_profiles_equivalent(a: &LeakageProfile, b: &LeakageProfile) {
    assert_eq!(
        a.rounds.len(),
        b.rounds.len(),
        "round count mismatch: {} vs {}",
        a.rounds.len(),
        b.rounds.len(),
    );
    for (i, (ra, rb)) in a.rounds.iter().zip(b.rounds.iter()).enumerate() {
        assert_eq!(ra.kind, rb.kind, "round[{}] kind mismatch", i);
        assert_eq!(
            ra.server_id, rb.server_id,
            "round[{}] server_id mismatch",
            i
        );
        assert_eq!(ra.db_id, rb.db_id, "round[{}] db_id mismatch", i);
        assert_eq!(
            ra.request_bytes, rb.request_bytes,
            "round[{}] request_bytes mismatch ({:?})",
            i, ra.kind,
        );
        assert_eq!(
            ra.response_bytes, rb.response_bytes,
            "round[{}] response_bytes mismatch ({:?})",
            i, ra.kind,
        );
        assert_eq!(ra.items, rb.items, "round[{}] items mismatch", i);
    }
}

// ─── Transient-transport retry (privacy-safe flake suppression) ─────────────
//
// These tests drive long, sequential PIR query sequences against the
// live production deployment through a cloudflared tunnel. Over a
// multi-minute run a single TCP/WebSocket connection occasionally gets
// reset ("Connection reset without closing handshake", os error 104),
// surfacing as a `PirError` whose `ErrorKind` is `TransientNetwork`.
// That is a network event — not a protocol or leakage event — and it
// aborts the query *before* any profile is captured, so without retry it
// produces a false-red even though the server (and the privacy profile)
// are perfectly fine.
//
// `with_transport_retry` re-runs the whole connect → catalog → query →
// take_profile sequence — with a FRESH recorder and FRESH connection on
// every attempt — but ONLY when the failure classifies as
// `TransientNetwork`.
//
// PRIVACY SAFETY — why this can never mask a real leakage finding:
//   1. The retry gate is `PirError::is_transient_network()`
//      (`ErrorKind::TransientNetwork`) ONLY. Every other category —
//      `MerkleVerificationFailed`, `ProtocolSkew`, `ServerError`,
//      `DataError`, `ClientError`, `SessionEvicted`, `Other` — is NOT
//      retried and panics immediately, exactly as the prior
//      `.expect(...)` did. A server serving bad data / bad proofs, a
//      protocol-version skew, or a lost session still fails loudly.
//   2. Each attempt rebuilds a fresh `BufferingLeakageRecorder`, so no
//      partial transcript is ever observed, merged, or asserted on — the
//      profile handed back is always from a single fully-successful query.
//   3. The leakage assertions (`assert_profiles_equivalent`,
//      `assert_pir_k_padding`, `assert_merkle_per_level_uniform`, …) run
//      on the returned profile and are NOT inside the retry closure. A
//      genuine profile difference is an assertion failure (a panic), which
//      is not a `PirError` at all and therefore is never retried.
//
// Net: retry only ever converts a transport flake into another attempt at
// observing the *true* profile; it can never turn a failing assertion
// green.
#[cfg(feature = "onion")]
const TRANSPORT_RETRY_ATTEMPTS: usize = 4;

#[cfg(feature = "onion")]
async fn with_transport_retry<F, Fut, T>(what: &str, mut attempt: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, PirError>>,
{
    for n in 1..=TRANSPORT_RETRY_ATTEMPTS {
        match attempt().await {
            Ok(v) => return v,
            // Transient transport blip with attempts left: reconnect & retry.
            Err(e) if e.is_transient_network() && n < TRANSPORT_RETRY_ATTEMPTS => {
                eprintln!(
                    "[leakage-retry] {what}: transient transport error \
                     (attempt {n}/{TRANSPORT_RETRY_ATTEMPTS}): {e} — reconnecting & retrying",
                );
                tokio::time::sleep(std::time::Duration::from_millis(750 * n as u64)).await;
            }
            // Non-transient error, or transient with no attempts left:
            // fail loudly (identical visibility to the prior `.expect`).
            // Real findings are NEVER retried.
            Err(e) => panic!("{what}: {e}"),
        }
    }
    unreachable!("with_transport_retry always returns Ok(_) or panics");
}

/// A captured leakage profile plus the catalog-derived K values the
/// per-message tests assert against. Produced by the per-backend
/// `*_query_profile` helpers under `with_transport_retry`, so every
/// caller gets transparent transport-flake retry.
#[cfg(feature = "onion")]
struct QueryProfile {
    profile: LeakageProfile,
    k_index: usize,
    k_chunk: usize,
}

#[cfg(feature = "onion")]
async fn onion_query_profile(shs: &[ScriptHash]) -> QueryProfile {
    with_transport_retry("onion query_batch", move || async move {
        let recorder = Arc::new(BufferingLeakageRecorder::new());
        let mut client = OnionClient::new(&onion_url());
        client.set_leakage_recorder(Some(recorder.clone()));
        client.connect().await?;
        let catalog = client.fetch_catalog().await?;
        let main = common::main_db(&catalog)?;
        let (k_index, k_chunk, db_id) = (main.index_k as usize, main.chunk_k as usize, main.db_id);
        client.query_batch(shs, db_id).await?;
        client.disconnect().await.ok();
        Ok(QueryProfile {
            profile: recorder.take_profile("onion"),
            k_index,
            k_chunk,
        })
    })
    .await
}

#[cfg(feature = "onion")]
async fn onion_catalog_k() -> (usize, usize) {
    with_transport_retry("onion fetch_catalog", || async {
        let mut client = OnionClient::new(&onion_url());
        client.connect().await?;
        let catalog = client.fetch_catalog().await?;
        let main = common::main_db(&catalog)?;
        let ks = (main.index_k as usize, main.chunk_k as usize);
        client.disconnect().await.ok();
        Ok(ks)
    })
    .await
}

// ─── Multi-query simulator-property test (curated colliding pairs) ─────────

/// Six script keys curated for `onion_simulator_property_multi_query_collision`
/// (seed = 0xCAFE_BABE_DEAD_BEEF, N = 1000, K = 75). The first four share
/// `derive_groups_3_v3(_, K)[0] = 0`, so `batch_A = (a1, a2)` and
/// `batch_B = (b1, b2)` both place all four INDEX items in PBC group 0.
/// The last two have distinct assigned groups (1 and 2).
const SH_A1_HEX: &str = "c4a24d324045160ce492158a094d3ecc13a5b1fe50456d93282c2899b2a5a607";
const SH_A2_HEX: &str = "141a815f1dfd281864314f7c7e594b7e1ddd8f5afd46f9634f253111bb4b6265";
const SH_B1_HEX: &str = "c5388d7624230232b645bcaf08f4ccbf163f0d59e92afdc68724317a015f8965";
const SH_B2_HEX: &str = "a2093029ea57b023c3fb3005dd43f63f06143015a7d5607442818ac15ba6e5d6";
const SH_C1_HEX: &str = "0a4cfc03a62623a1230bf36a5070c3ab585cd9d642cb72cc3d460fb4374d8448";
const SH_C2_HEX: &str = "66409bdde6c8558159b6bd6ef65877a8b167c1aa0e7c5811c36676e64379f029";

/// Decode the six hex constants into `ScriptHash`es and verify the
/// collision pattern that the test relies on. Runs locally — no
/// network — so any drift fires before we hit the server.
fn curated_batches() -> ([ScriptHash; 2], [ScriptHash; 2], [ScriptHash; 2]) {
    let a1 = hex_to_array(SH_A1_HEX);
    let a2 = hex_to_array(SH_A2_HEX);
    let b1 = hex_to_array(SH_B1_HEX);
    let b2 = hex_to_array(SH_B2_HEX);
    let c1 = hex_to_array(SH_C1_HEX);
    let c2 = hex_to_array(SH_C2_HEX);
    assert_curated_collision_pattern(&[a1, a2, b1, b2, c1, c2]);
    ([a1, a2], [b1, b2], [c1, c2])
}

/// Re-derive `assigned_group = derive_groups_3_v3(sh, K)[0]` for each pinned
/// scripthash and assert the (4-collision, 2-distinct) pattern.
fn assert_curated_collision_pattern(shs: &[ScriptHash; 6]) {
    let k = pir_core::params::K;
    let groups: Vec<usize> = shs.iter().map(|sh| derive_groups_3_v3(sh, k)[0]).collect();
    assert_eq!(groups[0], groups[1]);
    assert_eq!(groups[0], groups[2]);
    assert_eq!(groups[0], groups[3]);
    assert_ne!(groups[4], groups[5]);
    assert_ne!(groups[4], groups[0]);
    assert_ne!(groups[5], groups[0]);
}

/// Cheap, no-network sanity check that the pinned hex constants still
/// witness the (4-collision, 2-distinct) pattern.
#[test]
fn curated_scripthashes_match_collision_pattern() {
    let _ = curated_batches();
}

// ─── OnionPIR tests (feature-gated) ─────────────────────────────────────────

#[cfg(feature = "onion")]
#[tokio::test]
#[ignore = "requires running PIR servers"]
async fn onion_per_message_invariants_not_found() {
    let (sh, _) = not_found_pair();
    let QueryProfile {
        profile,
        k_index,
        k_chunk,
    } = onion_query_profile(&[sh]).await;
    println!(
        "onion not-found profile: {} rounds — {:?}",
        profile.rounds.len(),
        profile.rounds.iter().map(|r| r.kind).collect::<Vec<_>>()
    );

    // OnionPIR is single-server, so one Index round per query (vs DPF's
    // two). Expect at least one Index round + the OnionKeyRegister.
    assert!(
        profile.count_of_kind(&RoundKind::Index) >= 1,
        "expected ≥1 Index round, got {}",
        profile.count_of_kind(&RoundKind::Index),
    );
    // CHUNK Round-Presence Symmetry: not-found also emits a
    // K_CHUNK-padded CHUNK round (single-server, so just one). Pre-fix
    // OnionPIR not-found queries skipped CHUNK rounds entirely, which
    // distinguished found vs not-found on the wire.
    let chunk_rounds = profile.count_of_kind(&RoundKind::Chunk);
    assert!(
        chunk_rounds >= 1,
        "expected ≥1 Chunk round for not-found post-fix, got {} \
         — CHUNK Round-Presence Symmetry violated (pre-fix behavior?)",
        chunk_rounds,
    );
    for r in profile.rounds_of_kind(&RoundKind::Chunk) {
        assert_eq!(
            r.items.len(),
            k_chunk,
            "OnionPIR not-found Chunk round items.len()={}, expected K_CHUNK={}",
            r.items.len(),
            k_chunk,
        );
    }

    assert_pir_k_padding(&profile, k_index, k_chunk);
    assert_merkle_per_level_uniform(&profile);

    // OnionPIR INDEX shape: items[g] = INDEX_CUCKOO_NUM_HASHES = 2
    // (matches DPF — see CLAUDE.md "Merkle INDEX Item-Count Symmetry").
    for r in profile.rounds_of_kind(&RoundKind::Index) {
        assert!(
            r.items_uniform(k_index, 2),
            "OnionPIR Index round violates items_uniform(K={}, 2): {:?}",
            k_index,
            r.items,
        );
    }
    assert_no_onion_sibling_rounds(&profile);
}

/// An OnionPIR bin carries the Merkle path of its content, so the
/// query that fetches a bin is also its proof: the client sends no Merkle
/// round that could depend on what was found.
#[cfg(feature = "onion")]
fn assert_no_onion_sibling_rounds(profile: &LeakageProfile) {
    for kind in [
        RoundKind::IndexMerkleSiblings { level: 0 },
        RoundKind::ChunkMerkleSiblings { level: 0 },
    ] {
        assert_eq!(
            profile.count_of_kind(&kind),
            0,
            "OnionPIR sent a Merkle sibling round ({kind:?})",
        );
    }
}

#[cfg(feature = "onion")]
#[tokio::test]
#[ignore = "requires running PIR servers"]
async fn onion_simulator_property_two_not_found() {
    let (sh_a, sh_b) = not_found_pair();
    let profile_a = run_onion_single_query(sh_a).await;
    let profile_b = run_onion_single_query(sh_b).await;
    assert_profiles_equivalent(&profile_a, &profile_b);
}

#[cfg(feature = "onion")]
async fn run_onion_single_query(sh: ScriptHash) -> LeakageProfile {
    onion_query_profile(&[sh]).await.profile
}

#[cfg(feature = "onion")]
async fn run_onion_batch_query(scripthashes: &[ScriptHash]) -> LeakageProfile {
    onion_query_profile(scripthashes).await.profile
}

/// Multi-query simulator-property witness for OnionPIR. Reuses the
/// curated scripthash pairs from `curated_batches()` (the same six
/// pinned values the DPF analog uses).
///
/// **Why this asserts equivalence across ALL three batches**, including
/// the non-colliding `batch_C`, where DPF asserts
/// *non*-equivalence: the `index_max_items_per_group_per_level` axis counts
/// Merkle sibling passes, and OnionPIR has none. A bin carries the
/// Merkle path of its content, so the INDEX and CHUNK rounds are the whole
/// transcript whichever PBC groups the two script keys share.
#[cfg(feature = "onion")]
#[tokio::test]
#[ignore = "requires running PIR servers"]
async fn onion_simulator_property_multi_query_collision() {
    let (batch_a, batch_b, batch_c) = curated_batches();

    let profile_a = run_onion_batch_query(&batch_a).await;
    let profile_b = run_onion_batch_query(&batch_b).await;
    let profile_c = run_onion_batch_query(&batch_c).await;

    println!(
        "onion multi-query collision: total rounds A={} B={} C={}",
        profile_a.rounds.len(),
        profile_b.rounds.len(),
        profile_c.rounds.len(),
    );

    // Cross-batch L-equivalence: the load-bearing assertion.
    assert_profiles_equivalent(&profile_a, &profile_b);
    assert_profiles_equivalent(&profile_a, &profile_c);
    for profile in [&profile_a, &profile_b, &profile_c] {
        assert_no_onion_sibling_rounds(profile);
    }

    // Per-message K-padding still holds for the multi-query path. K
    // values come from the catalog, not constants, so a server K-rebuild
    // doesn't silently break this assertion.
    {
        let (k_index, k_chunk) = onion_catalog_k().await;
        assert_pir_k_padding(&profile_a, k_index, k_chunk);
        assert_merkle_per_level_uniform(&profile_a);
    }
}

// ─── Phase 2.2 hardening (Onion) ────────────────────────────────────────────

/// OnionPIR analog of `dpf_found_vs_not_found_have_byte_identical_profiles`.
/// M=16 padding REMOVED (see docs/VERIFICATION_OVERVIEW.md). A FOUND
/// query with a SMALL chunk count (1 chunk — the common case) and a
/// NOT-FOUND query still produce **byte-identical** leakage profiles,
/// because:
///   * round-presence — a not-found query still does one K_CHUNK CHUNK
///     round, and the Merkle paths arrive inside the bins, so no
///     later round depends on what was found;
///   * each round is K-padded, so its recorded `items` /
///     `request_bytes` / `response_bytes` are fixed regardless of how
///     many slots are real.
/// A found address with MANY chunks diverges (more CHUNK rounds) — the
/// now-admitted per-query UTXO-count leak. The public `found_pair()`
/// examples are small (1 chunk).
///
/// Primary guard: the not-found profile must contain >=1 Chunk round — if
/// 0, the CHUNK Round-Presence guard regressed.
#[cfg(feature = "onion")]
#[tokio::test]
#[ignore = "requires running PIR servers"]
async fn onion_found_vs_not_found_have_byte_identical_profiles() {
    let (sh_found, _) = found_pair();
    let (sh_nf, _) = not_found_pair();
    let p_found = run_onion_single_query(sh_found).await;
    let p_nf = run_onion_single_query(sh_nf).await;

    let nf_chunk = p_nf.count_of_kind(&RoundKind::Chunk);
    println!(
        "onion found-vs-not-found byte-identity: total={} vs {}, Chunk={} vs {}",
        p_found.rounds.len(),
        p_nf.rounds.len(),
        p_found.count_of_kind(&RoundKind::Chunk),
        nf_chunk,
    );

    // CHUNK Round-Presence guard: the not-found path must still emit a
    // K_CHUNK-padded CHUNK round.
    assert!(
        nf_chunk >= 1,
        "not-found emitted 0 Chunk rounds — CHUNK Round-Presence guard regressed",
    );
    assert_no_onion_sibling_rounds(&p_found);
    assert_no_onion_sibling_rounds(&p_nf);

    // For a small (1-chunk) found example the full profiles are
    // byte-identical. A large found example would diverge — the
    // admitted UTXO-count leak (see the doc comment).
    assert_profiles_equivalent(&p_found, &p_nf);
}
