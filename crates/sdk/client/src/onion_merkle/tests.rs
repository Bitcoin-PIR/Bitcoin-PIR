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
