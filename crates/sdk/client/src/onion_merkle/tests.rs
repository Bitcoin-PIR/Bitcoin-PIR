use super::*;

/// Build one per-group arity-`arity` Merkle tree over `leaves`, returning
/// `(all levels bottom-up, root)`. Incomplete groups pad with `ZERO_HASH`
/// — mirrors `gen_4_build_merkle_onion::build_group_tree`.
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

/// Build a full 155-tree-style blob with `n_index` + `n_data` identical
/// small trees, returning `(blob, super_root)`.
fn build_blob(
    arity: usize,
    leaves: &[Hash256],
    n_index: usize,
    n_data: usize,
) -> (Vec<u8>, Hash256) {
    let (levels, root) = build_tree(arity, leaves);
    let num_trees = n_index + n_data;
    let mut blob = Vec::new();
    blob.extend_from_slice(&(num_trees as u32).to_le_bytes());
    for _ in 0..num_trees {
        encode_one_tree_top(&mut blob, arity, 1, &levels);
    }
    // super_root = SHA256(concat of all per-group roots). Every tree is
    // identical here, so the preimage is `root` repeated `num_trees`x.
    let mut preimage = Vec::new();
    for _ in 0..num_trees {
        preimage.extend_from_slice(&root);
    }
    (blob, sha256(&preimage))
}

#[test]
fn test_parse_onion_tree_top_cache_multi_tree() {
    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    let (blob, _root) = build_blob(8, &leaves, 3, 2);
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    assert_eq!(tops.len(), 5);
    for t in &tops {
        assert_eq!(t.arity, 8);
        assert_eq!(t.cache_from_level, 1);
        // 40 leaves, arity 8 → levels [40, 5, 1]; cached from 1 → [5, 1].
        assert_eq!(t.levels.len(), 2);
        assert_eq!(t.levels[0].len(), 5);
        assert_eq!(t.levels.last().unwrap().len(), 1);
        assert!(t.root().is_some());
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
    let (mut blob, _) = build_blob(8, &leaves, 1, 0);
    blob.push(0xaa);
    assert!(matches!(
        parse_onion_tree_top_cache(&blob),
        Err(PirError::Decode(ref text)) if text.contains("trailing bytes")
    ));
}

#[test]
fn test_parse_onionpir_merkle_basic() {
    let j = r#"{
        "onionpir_merkle": {
            "arity": 104,
            "super_root": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "tree_tops_hash": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            "tree_tops_size": 1245184,
            "index": {"k": 75, "num_pt": 99},
            "data":  {"k": 80, "num_pt": 364}
        }
    }"#;
    let info = parse_onionpir_merkle(j).unwrap();
    assert_eq!(info.arity, 104);
    assert_eq!(info.index.k, 75);
    assert_eq!(info.index.num_pt, 99);
    assert_eq!(info.data.k, 80);
    assert_eq!(info.data.num_pt, 364);
    assert_eq!(info.tree_tops_size, 1245184);
    assert_eq!(info.super_root[0], 0x00);
    assert_eq!(info.super_root[1], 0x11);
    assert_eq!(info.super_root[31], 0xff);
    assert_eq!(info.tree_tops_hash[0], 0xff);
    assert_eq!(info.tree_tops_hash[31], 0x00);
}

#[test]
fn test_parse_onionpir_merkle_missing() {
    assert!(parse_onionpir_merkle(r#"{"foo":1}"#).is_none());
}

#[test]
fn test_parse_onionpir_merkle_rejects_bad_super_root() {
    // super_root not 64 hex chars → None (fail-safe: skip verification).
    let j = r#"{"onionpir_merkle":{"arity":104,"super_root":"deadbeef",
        "tree_tops_hash":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        "tree_tops_size":10,"index":{"k":75,"num_pt":99},"data":{"k":80,"num_pt":364}}}"#;
    assert!(parse_onionpir_merkle(j).is_none());
}

#[test]
fn test_parse_onionpir_merkle_rejects_arity_zero() {
    let j = r#"{"onionpir_merkle":{"arity":0,
        "super_root":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        "tree_tops_hash":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        "tree_tops_size":10,"index":{"k":75,"num_pt":99},"data":{"k":80,"num_pt":364}}}"#;
    assert!(parse_onionpir_merkle(j).is_none());
}

fn merkle_info(arity: usize, super_root: Hash256, hash: Hash256, size: usize) -> OnionMerkleInfo {
    OnionMerkleInfo {
        arity,
        in_bin_levels: 0,
        super_root,
        tree_tops_hash: hash,
        tree_tops_size: size,
        index: OnionMerkleKindInfo { k: 3, num_pt: 5 },
        data: OnionMerkleKindInfo { k: 2, num_pt: 5 },
    }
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
    use crate::transport::mock::MockTransport;

    let first = leaf(OnionTreeKind::Data, 1, 17, h(3));
    let conflicting = leaf(OnionTreeKind::Data, 1, 17, h(4));
    let info = merkle_info(8, ZERO_HASH, ZERO_HASH, 0);

    for leaves in [
        vec![first.clone(), conflicting.clone()],
        vec![conflicting.clone(), first.clone()],
    ] {
        let mut conn = MockTransport::new("mock://duplicate-leaf");
        let err = verify_onion_merkle_batch(
            &mut conn,
            &info,
            &leaves,
            1,
            &[],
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
            "conflict must be rejected before either Merkle sub-tree sends traffic",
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
    use crate::transport::mock::MockTransport;

    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    let (blob, super_root) = build_blob(8, &leaves, 3, 2);
    let info = merkle_info(8, super_root, sha256(&blob), blob.len());
    let mut conn = MockTransport::new("mock://tree-tops");
    let mut cache = ConnectionTreeTops::default();

    conn.enqueue_response(tree_top_frame(&blob));
    preflight_onion_tree_tops(&mut conn, &info, 0, &mut cache)
        .await
        .unwrap();
    // The preflight, both sub-trees and every later batch share one fetch.
    preflight_onion_tree_tops(&mut conn, &info, 0, &mut cache)
        .await
        .unwrap();
    for tree in [OnionTreeKind::Index, OnionTreeKind::Data] {
        let tops = bound_tree_tops(&mut conn, tree, &info, 0, None, &mut cache)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tops.len(), 5);
    }
    assert_eq!(conn.sent.len(), 1);

    // Another anchor for the same database is fetched and checked afresh;
    // its rejection leaves the accepted entry in place.
    let mut other_anchor = info.clone();
    other_anchor.super_root[0] ^= 0x01;
    conn.enqueue_response(tree_top_frame(&blob));
    let rejected = bound_tree_tops(
        &mut conn,
        OnionTreeKind::Index,
        &other_anchor,
        0,
        None,
        &mut cache,
    )
    .await
    .unwrap();
    assert!(rejected.is_none());
    assert_eq!(conn.sent.len(), 2);
    assert!(cache.get(0, &info).is_some());
    assert!(cache.get(0, &other_anchor).is_none());

    // Another database is not served from db 0's entry.
    conn.enqueue_response(tree_top_frame(&blob));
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

#[test]
fn test_check_tree_top_anchor_accepts_matching_super_root() {
    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    let (blob, super_root) = build_blob(8, &leaves, 3, 2);
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    let info = merkle_info(8, super_root, sha256(&blob), blob.len());
    assert!(check_tree_top_anchor(&info, &blob, &tops));
}

#[test]
fn test_check_tree_top_anchor_rejects_wrong_super_root() {
    // ANCHOR CONSISTENCY: a blob whose roots don't hash to the declared
    // super-root must be rejected even though the blob is internally
    // self-consistent. (The declared anchor is itself server-supplied
    // today — see the module trust-model notes.)
    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    let (blob, super_root) = build_blob(8, &leaves, 3, 2);
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    let mut bad = super_root;
    bad[0] ^= 0x01;
    let info = merkle_info(8, bad, sha256(&blob), blob.len());
    assert!(!check_tree_top_anchor(&info, &blob, &tops));
}

#[test]
fn test_check_tree_top_anchor_rejects_tampered_blob() {
    // Flipping a byte inside the blob breaks tree_tops_hash even when the
    // declared super_root happens to still match the parsed roots.
    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    let (mut blob, super_root) = build_blob(8, &leaves, 3, 2);
    let good_hash = sha256(&blob);
    let size = blob.len();
    // Tamper a hash byte deep in the blob (a leaf-of-an-internal-level).
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    let info = merkle_info(8, super_root, good_hash, size);
    assert!(!check_tree_top_anchor(&info, &blob, &tops));
}

#[test]
fn test_check_tree_top_anchor_rejects_wrong_tree_count() {
    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    // Blob has 5 trees; info expects index.k + data.k = 3 + 2 = 5 — OK.
    // Now make the blob have only 4 trees.
    let (blob, super_root) = build_blob(8, &leaves, 2, 2);
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    let info = merkle_info(8, super_root, sha256(&blob), blob.len());
    assert!(!check_tree_top_anchor(&info, &blob, &tops));
}

#[test]
fn test_check_tree_top_anchor_rejects_arity_drift() {
    let leaves: Vec<Hash256> = (0..40u8).map(h).collect();
    let (blob, super_root) = build_blob(8, &leaves, 3, 2);
    let tops = parse_onion_tree_top_cache(&blob).unwrap();
    // JSON arity (16) disagrees with the blob's per-tree arity (8).
    let info = merkle_info(16, super_root, sha256(&blob), blob.len());
    assert!(!check_tree_top_anchor(&info, &blob, &tops));
}

#[test]
fn test_walk_tree_top_to_root_good() {
    // 64 leaves, arity 8 → levels [64, 8, 1]. Cache from level 1 → the
    // tree-top is [[8 level-1 nodes], [root]]. Walking from each level-1
    // node must reproduce the root.
    let leaves: Vec<Hash256> = (0..64u8).map(h).collect();
    let (levels, root) = build_tree(8, &leaves);
    let top = OnionTreeTopCache {
        cache_from_level: 1,
        arity: 8,
        levels: levels[1..].to_vec(),
    };
    for (idx, node) in levels[1].iter().enumerate() {
        let walked = walk_tree_top_to_root(*node, idx as u32, &top, 8);
        assert_eq!(walked, root, "level-1 node {} did not reach root", idx);
    }
}

#[test]
fn test_walk_tree_top_to_root_tampered_fails() {
    // A wrong level-1 node hash must NOT reconstruct the root.
    let leaves: Vec<Hash256> = (0..64u8).map(h).collect();
    let (levels, root) = build_tree(8, &leaves);
    let top = OnionTreeTopCache {
        cache_from_level: 1,
        arity: 8,
        levels: levels[1..].to_vec(),
    };
    let mut tampered = levels[1][3];
    tampered[0] ^= 0x01;
    let walked = walk_tree_top_to_root(tampered, 3, &top, 8);
    assert_ne!(walked, root);
}

#[test]
fn test_walk_tree_top_deep_tree() {
    // 4096 leaves, arity 8 → levels [4096, 512, 64, 8, 1]. Cache from
    // level 1 → tree-top [[512],[64],[8],[1]]. Exercises a 3-level walk.
    let leaves: Vec<Hash256> = (0..255u8).cycle().take(4096).map(h).collect();
    let (levels, root) = build_tree(8, &leaves);
    assert_eq!(levels.len(), 5);
    let top = OnionTreeTopCache {
        cache_from_level: 1,
        arity: 8,
        levels: levels[1..].to_vec(),
    };
    for idx in [0usize, 1, 17, 200, 511] {
        let walked = walk_tree_top_to_root(levels[1][idx], idx as u32, &top, 8);
        assert_eq!(walked, root, "level-1 node {} did not reach root", idx);
    }
}

#[test]
fn test_wire_code_pairing() {
    // Request/response are the same variant byte per feature (server convention).
    assert_eq!(
        REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP,
        RESP_ONIONPIR_MERKLE_INDEX_TREE_TOP
    );
    assert_eq!(
        REQ_ONIONPIR_MERKLE_INDEX_SIBLING,
        RESP_ONIONPIR_MERKLE_INDEX_SIBLING
    );
    assert_eq!(
        REQ_ONIONPIR_MERKLE_DATA_TREE_TOP,
        RESP_ONIONPIR_MERKLE_DATA_TREE_TOP
    );
    assert_eq!(
        REQ_ONIONPIR_MERKLE_DATA_SIBLING,
        RESP_ONIONPIR_MERKLE_DATA_SIBLING
    );
    assert_eq!(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, 0x54);
    assert_eq!(REQ_ONIONPIR_MERKLE_INDEX_SIBLING, 0x53);
    assert_eq!(REQ_ONIONPIR_MERKLE_DATA_TREE_TOP, 0x56);
    assert_eq!(REQ_ONIONPIR_MERKLE_DATA_SIBLING, 0x55);
}

#[test]
fn test_encode_tree_top_request_no_db_id() {
    let buf = encode_tree_top_request(REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, 0);
    assert_eq!(buf, vec![1, 0, 0, 0, 0x54]);
}

#[test]
fn test_encode_tree_top_request_with_db_id() {
    let buf = encode_tree_top_request(REQ_ONIONPIR_MERKLE_DATA_TREE_TOP, 7);
    assert_eq!(buf, vec![2, 0, 0, 0, 0x56, 7]);
}

#[test]
fn test_sibling_batch_roundtrip() {
    let qs = vec![vec![0x11, 0x22], vec![0x33]];
    let buf = encode_sibling_batch_query(REQ_ONIONPIR_MERKLE_INDEX_SIBLING, 0, &qs, 0);
    // buf[0..4] = length, buf[4] = variant; skip length prefix + variant.
    let decoded = decode_sibling_batch_result(&buf[5..], 0, 2, "test").unwrap();
    assert_eq!(decoded, qs);
}

#[test]
fn test_sibling_batch_rejects_wrong_round_truncation_and_trailing() {
    let qs = vec![vec![0x11, 0x22], vec![0x33]];
    let buf = encode_sibling_batch_query(REQ_ONIONPIR_MERKLE_INDEX_SIBLING, 7, &qs, 0);
    assert!(matches!(
        decode_sibling_batch_result(&buf[5..], 8, 2, "test"),
        Err(PirError::Protocol(ref text)) if text.contains("round_id mismatch")
    ));

    let mut truncated = buf[5..].to_vec();
    truncated.pop();
    assert!(matches!(
        decode_sibling_batch_result(&truncated, 7, 2, "test"),
        Err(PirError::Decode(_))
    ));

    let mut trailing = buf[5..].to_vec();
    trailing.push(0xaa);
    assert!(matches!(
        decode_sibling_batch_result(&trailing, 7, 2, "test"),
        Err(PirError::Decode(ref text)) if text.contains("trailing bytes")
    ));

    assert!(matches!(
        decode_sibling_batch_result(&buf[5..], 7, 1, "test"),
        Err(PirError::Protocol(ref text)) if text.contains("result count mismatch")
    ));
}

#[test]
fn response_payload_rejects_wrong_opcode_and_canonical_error() {
    assert!(matches!(
        response_payload(&[0x91], RESP_ONIONPIR_MERKLE_INDEX_SIBLING, "test"),
        Err(PirError::UnexpectedResponse { .. })
    ));

    let message = b"authorization required";
    let mut error = vec![crate::protocol::RESP_ERROR];
    error.extend_from_slice(&(message.len() as u32).to_le_bytes());
    error.extend_from_slice(message);
    assert!(matches!(
        response_payload(&error, RESP_ONIONPIR_MERKLE_INDEX_SIBLING, "test"),
        Err(PirError::ServerError(ref text)) if text.contains("authorization required")
    ));
}

#[test]
fn test_onion_leaf_hash_matches_sha256() {
    let bytes = b"hello world";
    assert_eq!(onion_leaf_hash(bytes), sha256(bytes));
}

// ─── DB V3: siblings in the bins ────────────────────────────────────────────

mod in_bin {
    use super::*;
    use crate::transport::mock::MockTransport;
    use pir_core::onion_merkle_v3::{
        entry_leaf_hash, index_leaf_hash, super_root, Tree, IN_BIN_LEVELS, PATH_BYTES,
    };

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
            arity: 2,
            in_bin_levels: IN_BIN_LEVELS,
            super_root: anchor,
            tree_tops_hash: sha256(blob),
            tree_tops_size: blob.len(),
            index: OnionMerkleKindInfo {
                k: INDEX_K,
                num_pt: 0,
            },
            data: OnionMerkleKindInfo { k: 1, num_pt: 0 },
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
        // No FHE state: a DB V3 verification makes no sibling query.
        verify_onion_merkle_batch(conn, info, leaves, 0, &[], 0, None, cache)
            .await
            .unwrap()
    }

    #[test]
    fn info_json_with_in_bin_levels_parses_as_trees_without_sibling_dbs() {
        let json = r#"{"onionpir_merkle":{"arity":2,
            "super_root":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "tree_tops_hash":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            "tree_tops_size":122000,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}}}"#;
        let info = parse_onionpir_merkle(json).unwrap();
        assert_eq!((info.arity, info.in_bin_levels), (2, 8));
        assert_eq!((info.index.k, info.index.num_pt), (75, 0));
        assert_eq!((info.data.k, info.data.num_pt), (1, 0));

        // Another in-bin depth, arity or CHUNK tree count is not DB V3.
        for bad in [
            json.replace(r#""in_bin_levels":8"#, r#""in_bin_levels":7"#),
            json.replace(r#""arity":2"#, r#""arity":240"#),
            json.replace(r#""data":{"k":1}"#, r#""data":{"k":80}"#),
        ] {
            assert!(parse_onionpir_merkle(&bad).is_none(), "{bad}");
        }
        // Without in-bin levels the sibling DB sizes are required, as before.
        assert!(parse_onionpir_merkle(&json.replace(r#""in_bin_levels":8,"#, "")).is_none());
    }

    #[tokio::test]
    async fn leaves_verify_against_the_tree_tops_without_any_sibling_round() {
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
            assert_eq!(verdicts[&(OnionTreeKind::Index, 1, 17)], false);
        }
    }

    #[tokio::test]
    async fn tree_tops_that_do_not_hash_to_the_anchor_fail_every_leaf() {
        let db = db();
        let roots: Vec<Hash256> = db.index.iter().map(Tree::root).collect();
        // The DB V2 preimage (no domain, plain concatenation) over the same
        // roots is another anchor.
        let v2_anchor = sha256(&[roots.concat(), db.chunk.root().to_vec()].concat());
        let mut wrong = db.info.clone();
        wrong.super_root[0] ^= 1;
        for info in [info_for(&db.blob, v2_anchor), wrong] {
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
}
