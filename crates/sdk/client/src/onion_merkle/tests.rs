use super::*;
use crate::transport::mock::MockTransport;
use pir_core::merkle::compute_parent_n;
use pir_core::onion_merkle_v3::{
    entry_leaf_hash, index_leaf_hash, super_root, Tree, IN_BIN_LEVELS, PATH_BYTES,
};

/// Build an arity-`arity` Merkle tree over `leaves`, returning
/// `(all levels bottom-up, root)`. Incomplete groups pad with `ZERO_HASH`.
/// The blob parser reads any arity; these trees exercise it.
fn build_tree(arity: usize, leaves: &[Hash256]) -> (Vec<Vec<Hash256>>, Hash256) {
    let mut levels: Vec<Vec<Hash256>> = vec![leaves.to_vec()];
    loop {
        let prev = levels.last().unwrap();
        if prev.len() <= 1 {
            break;
        }
        let next_len = prev.len().div_ceil(arity);
        let mut next = Vec::with_capacity(next_len);
        for i in 0..next_len {
            let start = i * arity;
            let end = (start + arity).min(prev.len());
            let mut children: Vec<Hash256> = prev[start..end].to_vec();
            children.resize(arity, ZERO_HASH);
            next.push(compute_parent_n(&children));
        }
        levels.push(next);
    }
    let root = *levels.last().unwrap().first().unwrap();
    (levels, root)
}

/// Encode one tree-top (cached levels = `levels[cache_from..]`) into the
/// per-tree wire layout, appending to `blob`.
fn encode_one_tree_top(
    blob: &mut Vec<u8>,
    arity: usize,
    cache_from: usize,
    levels: &[Vec<Hash256>],
) {
    let cached = &levels[cache_from..];
    let total: u32 = cached.iter().map(|l| l.len() as u32).sum();
    blob.push(cache_from as u8);
    blob.extend_from_slice(&total.to_le_bytes());
    blob.extend_from_slice(&(arity as u16).to_le_bytes());
    blob.push(cached.len() as u8);
    for lvl in cached {
        blob.extend_from_slice(&(lvl.len() as u32).to_le_bytes());
        for h in lvl {
            blob.extend_from_slice(h);
        }
    }
}

fn h(seed: u8) -> Hash256 {
    let mut x = ZERO_HASH;
    x[0] = seed;
    x[31] = seed.wrapping_mul(7);
    x
}

/// Build a blob of `num_trees` identical small trees.
fn build_blob(arity: usize, leaves: &[Hash256], num_trees: usize) -> Vec<u8> {
    let (levels, _root) = build_tree(arity, leaves);
    let mut blob = Vec::new();
    blob.extend_from_slice(&(num_trees as u32).to_le_bytes());
    for _ in 0..num_trees {
        encode_one_tree_top(&mut blob, arity, 1, &levels);
    }
    blob
}

#[test]
fn test_parse_onion_tree_top_cache_multi_tree() {
    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    let blob = build_blob(8, &leaves, 5);
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    assert_eq!(tops.len(), 5);
    for t in &tops {
        assert_eq!(t.arity, 8);
        assert_eq!(t.cache_from_level, 1);
        // 40 leaves, arity 8 → levels [40, 5, 1]; cached from 1 → [5, 1].
        assert_eq!(t.levels.len(), 2);
        assert_eq!(t.levels[0].len(), 5);
        assert_eq!(t.levels.last().unwrap().len(), 1);
    }
}

#[test]
fn test_parse_onion_tree_top_cache_too_short() {
    assert!(parse_onion_tree_top_cache(&[]).is_err());
    assert!(parse_onion_tree_top_cache(&[0u8, 0, 0]).is_err());
}

#[test]
fn test_parse_onion_tree_top_cache_arity_zero() {
    // One tree, arity=0 — must be rejected (else walks divide by zero).
    let mut blob = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes()); // num_trees = 1
    blob.push(1); // cache_from_level
    blob.extend_from_slice(&0u32.to_le_bytes()); // total_nodes
    blob.extend_from_slice(&0u16.to_le_bytes()); // arity = 0
    blob.push(0); // num_cached_levels
    assert!(parse_onion_tree_top_cache(&blob).is_err());
}

#[test]
fn test_parse_onion_tree_top_cache_truncated_tree() {
    // Claims 2 trees but only encodes 1.
    let leaves: Vec<Hash256> = (0..16u8).map(h).collect();
    let (levels, _) = build_tree(8, &leaves);
    let mut blob = Vec::new();
    blob.extend_from_slice(&2u32.to_le_bytes());
    encode_one_tree_top(&mut blob, 8, 1, &levels);
    assert!(parse_onion_tree_top_cache(&blob).is_err());
}

#[test]
fn test_parse_onion_tree_top_cache_rejects_trailing_bytes() {
    let leaves: Vec<Hash256> = (0..16u8).map(h).collect();
    let mut blob = build_blob(8, &leaves, 1);
    blob.push(0xaa);
    assert!(matches!(
        parse_onion_tree_top_cache(&blob),
        Err(PirError::Decode(ref text)) if text.contains("trailing bytes")
    ));
}

fn leaf(tree: OnionTreeKind, pbc_group: usize, bin: u32, hash: Hash256) -> OnionMerkleLeaf {
    OnionMerkleLeaf {
        tree,
        pbc_group,
        bin,
        hash,
        path: Vec::new(),
        result_idx: 0,
    }
}

#[test]
fn test_duplicate_coordinate_with_same_hash_is_accepted() {
    let first = leaf(OnionTreeKind::Index, 1, 17, h(3));
    let mut duplicate = first.clone();
    duplicate.result_idx = 9;

    assert!(validate_duplicate_leaf_hashes(&[first, duplicate]).is_ok());
}

#[test]
fn test_same_coordinate_in_different_trees_is_not_a_conflict() {
    let leaves = [
        leaf(OnionTreeKind::Index, 1, 17, h(3)),
        leaf(OnionTreeKind::Data, 1, 17, h(4)),
    ];

    assert!(validate_duplicate_leaf_hashes(&leaves).is_ok());
}

#[tokio::test]
async fn test_conflicting_duplicate_rejects_whole_batch_before_io_in_any_order() {
    let first = leaf(OnionTreeKind::Data, 0, 17, h(3));
    let conflicting = leaf(OnionTreeKind::Data, 0, 17, h(4));
    let info = info_for(&[], ZERO_HASH);

    for leaves in [
        vec![first.clone(), conflicting.clone()],
        vec![conflicting.clone(), first.clone()],
    ] {
        let mut conn = MockTransport::new("mock://duplicate-leaf");
        let err = verify_onion_merkle_batch(
            &mut conn,
            &info,
            &leaves,
            0,
            None,
            &mut ConnectionTreeTops::default(),
        )
        .await
        .expect_err("conflicting duplicate hash must reject the batch");

        assert!(
            matches!(err, PirError::Protocol(ref message) if message.contains("conflicting duplicate leaf hashes")),
            "unexpected error: {err}",
        );
        assert!(
            conn.sent.is_empty(),
            "conflict must be rejected before the tree-top request",
        );
    }
}

/// The server's tree-top response frame: `[4B len][variant][blob]`.
fn tree_top_frame(blob: &[u8]) -> Vec<u8> {
    let mut frame = ((blob.len() + 1) as u32).to_le_bytes().to_vec();
    frame.push(RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP);
    frame.extend_from_slice(blob);
    frame
}

#[tokio::test]
async fn test_tree_tops_are_fetched_once_per_connection_database_and_anchor() {
    let db = db();
    let info = db.info.clone();
    let mut conn = MockTransport::new("mock://tree-tops");
    let mut cache = ConnectionTreeTops::default();

    conn.enqueue_response(tree_top_frame(&db.blob));
    preflight_onion_tree_tops(&mut conn, &info, 0, &mut cache)
        .await
        .unwrap();
    // The preflight and every later batch share one fetch.
    preflight_onion_tree_tops(&mut conn, &info, 0, &mut cache)
        .await
        .unwrap();
    for _ in 0..2 {
        let tops = bound_tree_tops(&mut conn, &info, 0, None, &mut cache)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tops.len(), INDEX_K + 1);
    }
    assert_eq!(conn.sent.len(), 1);

    // Another anchor for the same database is fetched and checked afresh;
    // its rejection leaves the accepted entry in place.
    let mut other_anchor = info.clone();
    other_anchor.super_root[0] ^= 0x01;
    conn.enqueue_response(tree_top_frame(&db.blob));
    let rejected = bound_tree_tops(&mut conn, &other_anchor, 0, None, &mut cache)
        .await
        .unwrap();
    assert!(rejected.is_none());
    assert_eq!(conn.sent.len(), 2);
    assert!(cache.get(0, &info).is_some());
    assert!(cache.get(0, &other_anchor).is_none());

    // Another database is not served from db 0's entry.
    conn.enqueue_response(tree_top_frame(&db.blob));
    preflight_onion_tree_tops(&mut conn, &info, 1, &mut cache)
        .await
        .unwrap();
    assert_eq!(conn.sent.len(), 3);
    assert_eq!(
        conn.sent[2],
        encode_tree_top_request(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, 1)
    );

    // A new connection starts empty.
    cache.clear();
    assert!(cache.get(0, &info).is_none());
}

/// A preflight against tree-tops that do not hash to the installed anchor
/// fails.
#[tokio::test]
async fn test_preflight_rejects_tree_tops_of_another_anchor() {
    let db = db();
    let mut other_anchor = db.info.clone();
    other_anchor.super_root[0] ^= 0x01;
    let mut conn = MockTransport::new("mock://tree-tops");
    conn.enqueue_response(tree_top_frame(&db.blob));
    let err = preflight_onion_tree_tops(
        &mut conn,
        &other_anchor,
        0,
        &mut ConnectionTreeTops::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PirError::VerificationFailed(_)), "{err}");
}

#[test]
fn test_check_tree_top_anchor_accepts_matching_super_root() {
    let db = db();
    let tops = parse_onion_tree_top_cache(&db.blob).unwrap();
    assert!(check_tree_top_anchor(&db.info, &db.blob, &tops));
}

#[test]
fn test_check_tree_top_anchor_rejects_wrong_super_root() {
    // ANCHOR CONSISTENCY: a blob whose roots don't hash to the selected
    // super-root must be rejected even though the blob is internally
    // self-consistent.
    let db = db();
    let tops = parse_onion_tree_top_cache(&db.blob).unwrap();
    let mut info = db.info.clone();
    info.super_root[0] ^= 0x01;
    assert!(!check_tree_top_anchor(&info, &db.blob, &tops));
}

#[test]
fn test_check_tree_top_anchor_rejects_tampered_blob() {
    // Flipping a byte inside the blob breaks tree_tops_hash.
    let db = db();
    let mut blob = db.blob.clone();
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    assert!(!check_tree_top_anchor(&db.info, &blob, &tops));

    // The declared size is checked as well.
    let tops = parse_onion_tree_top_cache(&db.blob).unwrap();
    let mut info = db.info.clone();
    info.tree_tops_size += 1;
    assert!(!check_tree_top_anchor(&info, &db.blob, &tops));
}

#[test]
fn test_check_tree_top_anchor_rejects_wrong_tree_count() {
    // The blob has INDEX_K + 1 trees; the info expects one more INDEX tree.
    let db = db();
    let tops = parse_onion_tree_top_cache(&db.blob).unwrap();
    let mut info = db.info.clone();
    info.index_trees += 1;
    assert!(!check_tree_top_anchor(&info, &db.blob, &tops));
}

#[test]
fn test_wire_code_pairing() {
    // Request/response are the same variant byte (server convention).
    assert_eq!(
        REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
        RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP
    );
    assert_eq!(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, 0x54);
}

#[test]
fn test_encode_tree_top_request_no_db_id() {
    let buf = encode_tree_top_request(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, 0);
    assert_eq!(buf, vec![1, 0, 0, 0, 0x54]);
}

#[test]
fn test_encode_tree_top_request_with_db_id() {
    let buf = encode_tree_top_request(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, 7);
    assert_eq!(buf, vec![2, 0, 0, 0, 0x54, 7]);
}

#[test]
fn response_payload_rejects_wrong_opcode_and_canonical_error() {
    assert!(matches!(
        response_payload(&[0x91], RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP, "test"),
        Err(PirError::UnexpectedResponse { .. })
    ));

    let message = b"authorization required";
    let mut error = vec![crate::protocol::RESP_ERROR];
    error.extend_from_slice(&(message.len() as u32).to_le_bytes());
    error.extend_from_slice(message);
    assert!(matches!(
        response_payload(&error, RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP, "test"),
        Err(PirError::ServerError(ref text)) if text.contains("authorization required")
    ));
}

// ─── Trees with the sibling levels in the bins ──────────────────────────────

const PAYLOAD: usize = 64;
const INDEX_K: usize = 3;
const BINS: usize = 300;
const ENTRIES: usize = 700;

fn index_payload(group: usize, bin: usize) -> [u8; PAYLOAD] {
    [(group * 7 + bin) as u8; PAYLOAD]
}

fn entry_payload(entry: usize) -> [u8; PAYLOAD] {
    [(entry * 13 + 5) as u8; PAYLOAD]
}

/// 3 INDEX trees of 300 bins and one CHUNK tree of 700 entries: both
/// kinds have several level-8 nodes.
struct Db {
    index: Vec<Tree>,
    chunk: Tree,
    blob: Vec<u8>,
    info: OnionMerkleInfo,
}

fn tree_top(blob: &mut Vec<u8>, cache_from: u8, arity: u16, levels: &[&[Hash256]]) {
    blob.push(cache_from);
    let total: usize = levels.iter().map(|l| l.len()).sum();
    blob.extend_from_slice(&(total as u32).to_le_bytes());
    blob.extend_from_slice(&arity.to_le_bytes());
    blob.push(levels.len() as u8);
    for level in levels {
        blob.extend_from_slice(&(level.len() as u32).to_le_bytes());
        for h in *level {
            blob.extend_from_slice(h);
        }
    }
}

fn info_for(blob: &[u8], anchor: Hash256) -> OnionMerkleInfo {
    OnionMerkleInfo {
        super_root: anchor,
        tree_tops_hash: sha256(blob),
        tree_tops_size: blob.len(),
        index_trees: INDEX_K,
    }
}

fn db() -> Db {
    let index: Vec<Tree> = (0..INDEX_K)
        .map(|g| {
            Tree::build(
                (0..BINS)
                    .map(|b| index_leaf_hash(g as u16, b as u32, &index_payload(g, b)))
                    .collect(),
            )
            .unwrap()
        })
        .collect();
    let chunk = Tree::build(
        (0..ENTRIES)
            .map(|e| entry_leaf_hash(e as u32, &entry_payload(e)))
            .collect(),
    )
    .unwrap();
    let mut blob = ((INDEX_K + 1) as u32).to_le_bytes().to_vec();
    for tree in index.iter().chain([&chunk]) {
        tree_top(&mut blob, IN_BIN_LEVELS as u8, 2, &[tree.top()]);
    }
    let roots: Vec<Hash256> = index.iter().map(Tree::root).collect();
    let info = info_for(&blob, super_root(&roots, &chunk.root()));
    Db {
        index,
        chunk,
        blob,
        info,
    }
}

fn index_leaf(db: &Db, group: usize, bin: usize) -> OnionMerkleLeaf {
    let mut path = vec![0u8; PATH_BYTES];
    db.index[group].write_path(bin, &mut path);
    OnionMerkleLeaf {
        tree: OnionTreeKind::Index,
        pbc_group: group,
        bin: bin as u32,
        hash: index_leaf_hash(group as u16, bin as u32, &index_payload(group, bin)),
        path,
        result_idx: 0,
    }
}

fn data_leaf(db: &Db, entry: usize) -> OnionMerkleLeaf {
    let mut path = vec![0u8; PATH_BYTES];
    db.chunk.write_path(entry, &mut path);
    OnionMerkleLeaf {
        tree: OnionTreeKind::Data,
        pbc_group: 0,
        bin: entry as u32,
        hash: entry_leaf_hash(entry as u32, &entry_payload(entry)),
        path,
        result_idx: 0,
    }
}

async fn verify(
    conn: &mut MockTransport,
    info: &OnionMerkleInfo,
    leaves: &[OnionMerkleLeaf],
    cache: &mut ConnectionTreeTops,
) -> OnionMerkleVerdicts {
    verify_onion_merkle_batch(conn, info, leaves, 0, None, cache)
        .await
        .unwrap()
}

const IN_BIN_JSON: &str = r#"{"onionpir_merkle":{"arity":2,
    "super_root":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    "tree_tops_hash":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
    "tree_tops_size":122000,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}}}"#;

#[test]
fn info_json_parses_the_in_bin_layout() {
    let info = parse_onionpir_merkle(IN_BIN_JSON).unwrap().unwrap();
    assert_eq!(info.index_trees, 75);
    assert_eq!(info.tree_tops_size, 122000);
    assert_eq!(info.super_root[0], 0x00);
    assert_eq!(info.super_root[1], 0x11);
    assert_eq!(info.super_root[31], 0xff);
    assert_eq!(info.tree_tops_hash[0], 0xff);
    assert_eq!(info.tree_tops_hash[31], 0x00);
}

/// A server that publishes no OnionPIR Merkle commitment has no section.
#[test]
fn info_json_without_the_section_has_no_merkle_info() {
    assert!(parse_onionpir_merkle(r#"{"foo":1}"#).unwrap().is_none());
}

/// A section that is present and is not the in-bin layout is an error: the
/// database is not queried.
#[test]
fn info_json_of_another_layout_is_rejected() {
    let json = IN_BIN_JSON;
    let rejected = [
        // Another in-bin depth, arity or tree count.
        json.replace(r#""in_bin_levels":8"#, r#""in_bin_levels":7"#),
        json.replace(r#""arity":2"#, r#""arity":240"#),
        json.replace(r#""arity":2"#, r#""arity":0"#),
        json.replace(r#""data":{"k":1}"#, r#""data":{"k":80}"#),
        json.replace(r#""index":{"k":75}"#, r#""index":{"k":0}"#),
        // No sibling levels in the bins: the layout with per-group sibling
        // databases.
        json.replace(r#""in_bin_levels":8,"#, ""),
        r#"{"onionpir_merkle":{"arity":104,
            "super_root":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "tree_tops_hash":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            "tree_tops_size":1245184,"index":{"k":75,"num_pt":99},"data":{"k":80,"num_pt":364}}}"#
            .to_string(),
        // A missing or malformed field.
        json.replace(r#""index":{"k":75},"#, ""),
        json.replace(r#""tree_tops_size":122000,"#, ""),
        json.replace(
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "deadbeef",
        ),
        json.replace(
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            "zz",
        ),
    ];
    for bad in rejected {
        assert_ne!(bad, json);
        assert!(
            matches!(parse_onionpir_merkle(&bad), Err(PirError::Protocol(_))),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn leaves_verify_against_the_tree_tops_without_any_other_round() {
    let db = db();
    let mut conn = MockTransport::new("mock://in-bin");
    let mut cache = ConnectionTreeTops::default();
    conn.enqueue_response(tree_top_frame(&db.blob));

    // Leaves under every top node of both kinds, an edge bin, and the
    // not-found shape: two INDEX bins of one group, no DATA leaf.
    let leaves = [
        index_leaf(&db, 0, 0),
        index_leaf(&db, 0, 255),
        index_leaf(&db, 1, 256),
        index_leaf(&db, 2, BINS - 1),
        data_leaf(&db, 0),
        data_leaf(&db, 300),
        data_leaf(&db, ENTRIES - 1),
    ];
    let verdicts = verify(&mut conn, &db.info, &leaves, &mut cache).await;
    assert_eq!(verdicts.len(), leaves.len());
    assert!(verdicts.values().all(|ok| *ok), "{verdicts:?}");
    // The tree-top fetch and nothing else.
    assert_eq!(conn.sent.len(), 1);
    assert_eq!(
        conn.sent[0],
        encode_tree_top_request(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, 0)
    );

    // A later batch on the connection sends nothing at all.
    let verdicts = verify(&mut conn, &db.info, &leaves[..2], &mut cache).await;
    assert!(verdicts.values().all(|ok| *ok));
    assert_eq!(conn.sent.len(), 1);
}

#[tokio::test]
async fn a_forged_payload_path_or_position_fails_only_its_own_leaf() {
    let db = db();
    let mut conn = MockTransport::new("mock://in-bin");
    let mut cache = ConnectionTreeTops::default();
    conn.enqueue_response(tree_top_frame(&db.blob));

    let good = index_leaf(&db, 1, 17);
    // Another bin's slots served at this position.
    let mut swapped_payload = index_leaf(&db, 1, 18);
    swapped_payload.hash = index_leaf_hash(1, 18, &index_payload(1, 99));
    // A real bin of another group served for group 0.
    let mut other_group = index_leaf(&db, 2, 40);
    other_group.pbc_group = 0;
    // A flipped sibling.
    let mut bad_path = index_leaf(&db, 0, 200);
    bad_path.path[PATH_BYTES - 1] ^= 1;
    // A path of the wrong length.
    let mut short_path = index_leaf(&db, 0, 201);
    short_path.path.pop();
    // A real packed entry returned for another entry_id: the client
    // hashes it under the id the verified INDEX slot named.
    let mut substituted = data_leaf(&db, 500);
    substituted.hash = entry_leaf_hash(500, &entry_payload(501));
    // An entry_id past the tree.
    let mut past_the_end = data_leaf(&db, 10);
    past_the_end.bin = (ENTRIES + 300) as u32;
    // A group that has no tree.
    let mut no_such_tree = data_leaf(&db, 11);
    no_such_tree.pbc_group = 1;
    let good_data = data_leaf(&db, 12);

    let leaves = [
        good.clone(),
        swapped_payload,
        other_group,
        bad_path,
        short_path,
        substituted,
        past_the_end,
        no_such_tree,
        good_data.clone(),
    ];
    let verdicts = verify(&mut conn, &db.info, &leaves, &mut cache).await;
    for leaf in &leaves {
        let expected = (leaf.bin == good.bin
            && leaf.tree == OnionTreeKind::Index
            && leaf.pbc_group == good.pbc_group)
            || (leaf.bin == good_data.bin
                && leaf.tree == OnionTreeKind::Data
                && leaf.pbc_group == 0);
        assert_eq!(
            verdicts[&(leaf.tree, leaf.pbc_group, leaf.bin)],
            expected,
            "{:?} tree {} leaf {}",
            leaf.tree,
            leaf.pbc_group,
            leaf.bin
        );
    }
}

#[tokio::test]
async fn a_coordinate_probed_twice_verifies_only_if_every_probe_does() {
    let db = db();
    let mut conn = MockTransport::new("mock://in-bin");
    let mut cache = ConnectionTreeTops::default();
    conn.enqueue_response(tree_top_frame(&db.blob));
    let good = index_leaf(&db, 1, 17);
    let mut bad = good.clone();
    bad.path[0] ^= 1;
    for leaves in [[good.clone(), bad.clone()], [bad, good]] {
        let verdicts = verify(&mut conn, &db.info, &leaves, &mut cache).await;
        assert!(!verdicts[&(OnionTreeKind::Index, 1, 17)]);
    }
}

#[tokio::test]
async fn tree_tops_that_do_not_hash_to_the_anchor_fail_every_leaf() {
    let db = db();
    let roots: Vec<Hash256> = db.index.iter().map(Tree::root).collect();
    // The plain concatenation of the same roots, without the domain of
    // `super_root`, is another anchor.
    let undomained = sha256(&[roots.concat(), db.chunk.root().to_vec()].concat());
    let mut wrong = db.info.clone();
    wrong.super_root[0] ^= 1;
    for info in [info_for(&db.blob, undomained), wrong] {
        let mut conn = MockTransport::new("mock://in-bin");
        let mut cache = ConnectionTreeTops::default();
        conn.enqueue_response(tree_top_frame(&db.blob));
        let leaves = [index_leaf(&db, 0, 3), data_leaf(&db, 4)];
        let verdicts = verify(&mut conn, &info, &leaves, &mut cache).await;
        assert!(verdicts.values().all(|ok| !*ok));
        // A rejected blob is not kept.
        assert!(cache.get(0, &info).is_none());
    }
}

#[test]
fn tree_tops_of_another_shape_are_refused() {
    let db = db();
    let roots: Vec<Hash256> = db.index.iter().map(Tree::root).collect();
    let anchor = super_root(&roots, &db.chunk.root());
    let trees: Vec<&Tree> = db.index.iter().chain([&db.chunk]).collect();
    let blob_with = |cache_from: u8, arity: u16, extra_level: bool, drop_tree: bool| {
        let n = trees.len() - usize::from(drop_tree);
        let mut blob = (n as u32).to_le_bytes().to_vec();
        for tree in &trees[..n] {
            let root = [tree.root()];
            let mut levels: Vec<&[Hash256]> = vec![tree.top()];
            if extra_level {
                levels.push(&root);
            }
            tree_top(&mut blob, cache_from, arity, &levels);
        }
        blob
    };
    let accepts = |blob: &[u8]| {
        let tops = parse_onion_tree_top_cache(blob).unwrap();
        check_tree_top_anchor(&info_for(blob, anchor), blob, &tops)
    };
    assert!(accepts(&blob_with(8, 2, false, false)));
    assert!(!accepts(&blob_with(7, 2, false, false)), "another level");
    assert!(!accepts(&blob_with(8, 3, false, false)), "another arity");
    assert!(!accepts(&blob_with(8, 2, true, false)), "two cached levels");
    assert!(!accepts(&blob_with(8, 2, false, true)), "a missing tree");

    // A tree without nodes has no root.
    let mut empty = ((INDEX_K + 1) as u32).to_le_bytes().to_vec();
    for tree in &trees {
        tree_top(&mut empty, 8, 2, &[&tree.top()[..0]]);
    }
    assert!(!accepts(&empty));
}
