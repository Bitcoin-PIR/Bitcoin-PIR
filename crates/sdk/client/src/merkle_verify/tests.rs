use super::wire::*;
use super::*;
use pir_core::merkle::{compute_bin_leaf_hash, MerkleTreeN};

struct StaticSiblingQuerier {
    row: Option<Vec<u8>>,
    calls: usize,
}

#[derive(Default)]
struct BatchCaptureQuerier {
    levels: Vec<SiblingLevelPlan>,
    pass_calls: usize,
}

struct OrderingTransport {
    id: u8,
    events: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait]
impl BucketMerkleSiblingQuerier for StaticSiblingQuerier {
    async fn query_pass(
        &mut self,
        _table_type: u8,
        _level: usize,
        _level_bins_per_table: u32,
        pass_targets: &[Option<u32>],
        _db_id: u8,
    ) -> PirResult<Vec<Option<Vec<u8>>>> {
        self.calls += 1;
        Ok(pass_targets
            .iter()
            .map(|target| target.as_ref().and(self.row.clone()))
            .collect())
    }
}

#[async_trait]
impl BucketMerkleSiblingQuerier for BatchCaptureQuerier {
    async fn query_pass(
        &mut self,
        _table_type: u8,
        _level: usize,
        _level_bins_per_table: u32,
        targets: &[Option<u32>],
        _db_id: u8,
    ) -> PirResult<Vec<Option<Vec<u8>>>> {
        self.pass_calls += 1;
        Ok(vec![None; targets.len()])
    }

    async fn query_levels(
        &mut self,
        _table_type: u8,
        levels: &[SiblingLevelPlan],
        _db_id: u8,
    ) -> PirResult<Vec<Vec<Vec<Option<Vec<u8>>>>>> {
        self.levels = levels.to_vec();
        Ok(levels
            .iter()
            .map(|level| {
                level
                    .passes
                    .iter()
                    .map(|pass| vec![None; pass.len()])
                    .collect()
            })
            .collect())
    }
}

#[async_trait]
impl PirTransport for OrderingTransport {
    async fn send(&mut self, _data: Vec<u8>) -> PirResult<()> {
        self.events.lock().unwrap().push(format!("s{}", self.id));
        Ok(())
    }
    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        self.events.lock().unwrap().push(format!("r{}", self.id));
        Ok(vec![0; 4])
    }
    async fn roundtrip(&mut self, _request: &[u8]) -> PirResult<Vec<u8>> {
        unreachable!("DPF pipeline uses split send/recv")
    }
    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }
    fn url(&self) -> &str {
        "mock://ordering"
    }
}

async fn verify_one_sibling_row(row: Option<Vec<u8>>) -> (bool, usize) {
    let bin_contents: Vec<Vec<u8>> = (0..64u32).map(|i| vec![i as u8; 68]).collect();
    let leaves: Vec<Hash256> = bin_contents
        .iter()
        .enumerate()
        .map(|(i, c)| compute_bin_leaf_hash(i as u32, c))
        .collect();
    let tree = MerkleTreeN::build(&leaves, BUCKET_MERKLE_ARITY);
    let top = TreeTop {
        cache_from_level: 1,
        levels: tree.levels[1..].to_vec(),
    };
    let items = vec![SubItem {
        pbc_group: 0,
        bin_index: 7,
        bin_content: bin_contents[7].clone(),
    }];
    let mut querier = StaticSiblingQuerier { row, calls: 0 };
    let verified = verify_sibling_levels(&mut querier, &items, 64, 1, 0, &[top], 0)
        .await
        .unwrap();
    (verified[0], querier.calls)
}

#[tokio::test]
async fn sibling_targets_for_all_levels_are_batched_before_hash_walk() {
    let contents: Vec<Vec<u8>> = (0..512u32).map(|i| vec![i as u8; 68]).collect();
    let leaves: Vec<Hash256> = contents
        .iter()
        .enumerate()
        .map(|(i, content)| compute_bin_leaf_hash(i as u32, content))
        .collect();
    let tree = MerkleTreeN::build(&leaves, BUCKET_MERKLE_ARITY);
    let top = TreeTop {
        cache_from_level: 2,
        levels: tree.levels[2..].to_vec(),
    };
    let items = vec![SubItem {
        pbc_group: 0,
        bin_index: 73,
        bin_content: contents[73].clone(),
    }];
    let mut querier = BatchCaptureQuerier::default();
    let verified = verify_sibling_levels(&mut querier, &items, 512, 1, 0, &[top], 0)
        .await
        .unwrap();
    assert_eq!(verified, vec![false]);
    assert_eq!(querier.pass_calls, 0);
    assert_eq!(querier.levels[0].passes, vec![vec![Some(9)]]);
    assert_eq!(querier.levels[1].passes, vec![vec![Some(1)]]);
}

#[tokio::test]
async fn dpf_cross_level_pipeline_sends_all_rounds_before_receiving() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut conn0 = OrderingTransport {
        id: 0,
        events: events.clone(),
    };
    let mut conn1 = OrderingTransport {
        id: 1,
        events: events.clone(),
    };
    let mut querier = DpfSiblingQuerier::new(&mut conn0, &mut conn1);
    let levels = vec![
        SiblingLevelPlan {
            level: 0,
            level_bins_per_table: 1024,
            passes: vec![vec![Some(7)]],
        },
        SiblingLevelPlan {
            level: 1,
            level_bins_per_table: 128,
            passes: vec![vec![Some(0)]],
        },
    ];
    assert!(querier.query_levels(0, &levels, 0).await.is_err());
    assert_eq!(
        *events.lock().unwrap(),
        vec!["s0", "s1", "s0", "s1", "r0", "r1", "r0", "r1"]
    );
}

/// Build a small per-group Merkle tree, turn it into a `TreeTop` that
/// caches the entire tree (so there are zero sibling levels to query),
/// and verify that `walk_tree_top_to_root` (inlined here) matches.
fn build_full_cache_top(tree: &MerkleTreeN) -> TreeTop {
    // Cache EVERY level so the sibling-query phase does nothing.
    TreeTop {
        cache_from_level: 0,
        levels: tree.levels.clone(),
    }
}

/// Walk a tree-top only (no sibling levels) from leaf to root, matching
/// the logic in `verify_sibling_levels`. Used to exercise the top-walk.
fn walk_top_only(leaf_hash: Hash256, mut idx: u32, top: &TreeTop) -> Hash256 {
    let arity = BUCKET_MERKLE_ARITY;
    let mut hash = leaf_hash;
    for cl in 0..top.levels.len().saturating_sub(1) {
        let level_nodes = &top.levels[cl];
        let parent_start = (idx / arity as u32) * arity as u32;
        let child_pos = (idx as usize) % arity;
        let mut children: Vec<Hash256> = Vec::with_capacity(arity);
        for c in 0..arity {
            let node_i = (parent_start as usize) + c;
            if c == child_pos {
                children.push(hash);
            } else if node_i < level_nodes.len() {
                children.push(level_nodes[node_i]);
            } else {
                children.push(ZERO_HASH);
            }
        }
        hash = compute_parent_n(&children);
        idx /= arity as u32;
    }
    hash
}

#[test]
fn test_tree_tops_roundtrip_empty() {
    // Zero trees.
    let blob = 0u32.to_le_bytes().to_vec();
    let tops = parse_tree_tops(&blob).unwrap();
    assert!(tops.is_empty());
}

#[test]
fn test_tree_tops_parse_truncated() {
    // Claims 1 tree but no bytes follow.
    let blob = 1u32.to_le_bytes().to_vec();
    assert!(parse_tree_tops(&blob).is_err());
}

#[test]
fn tree_tops_reject_wrong_arity_and_trailing_bytes() {
    let mut wrong_arity = 1u32.to_le_bytes().to_vec();
    wrong_arity.push(0); // cache_from_level
    wrong_arity.extend_from_slice(&1u32.to_le_bytes()); // total_nodes
    wrong_arity.extend_from_slice(&2u16.to_le_bytes()); // arity
    wrong_arity.push(0); // cached levels
    assert!(matches!(
        parse_tree_tops(&wrong_arity),
        Err(PirError::Decode(ref text)) if text.contains("arity")
    ));

    let mut trailing = 0u32.to_le_bytes().to_vec();
    trailing.push(0xaa);
    assert!(matches!(
        parse_tree_tops(&trailing),
        Err(PirError::Decode(ref text)) if text.contains("trailing bytes")
    ));
}

#[test]
fn tree_tops_response_binds_outer_length_opcode_and_canonical_error() {
    let mut body = vec![RESP_BUCKET_MERKLE_TREE_TOPS];
    body.extend_from_slice(&0u32.to_le_bytes());
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&body);
    assert!(decode_tree_tops_response(&frame).unwrap().is_empty());

    let mut wrong_opcode = frame.clone();
    wrong_opcode[4] = 0x91;
    assert!(matches!(
        decode_tree_tops_response(&wrong_opcode),
        Err(PirError::UnexpectedResponse { .. })
    ));

    let mut trailing_frame = frame.clone();
    trailing_frame.push(0xaa);
    assert!(matches!(
        decode_tree_tops_response(&trailing_frame),
        Err(PirError::Decode(ref text)) if text.contains("length mismatch")
    ));

    let message = b"authorization required";
    let mut error_body = vec![crate::protocol::RESP_ERROR];
    error_body.extend_from_slice(&(message.len() as u32).to_le_bytes());
    error_body.extend_from_slice(message);
    let mut error_frame = (error_body.len() as u32).to_le_bytes().to_vec();
    error_frame.extend_from_slice(&error_body);
    assert!(matches!(
        decode_tree_tops_response(&error_frame),
        Err(PirError::ProtocolSkew { .. })
    ));

    let malformed_error = vec![1, 0, 0, 0, crate::protocol::RESP_ERROR];
    assert!(matches!(
        decode_tree_tops_response(&malformed_error),
        Err(PirError::Decode(_))
    ));
}

#[test]
fn tree_tops_super_root_requires_exact_ordered_roots() {
    let tops = vec![
        TreeTop {
            cache_from_level: 0,
            levels: vec![vec![[1; 32]]],
        },
        TreeTop {
            cache_from_level: 0,
            levels: vec![vec![[2; 32]]],
        },
    ];
    let mut hasher = Sha256::new();
    hasher.update([1; 32]);
    hasher.update([2; 32]);
    let expected: [u8; 32] = hasher.finalize().into();
    verify_tree_tops_super_root(&tops, 1, 1, &expected).unwrap();

    assert!(verify_tree_tops_super_root(&tops[..1], 1, 1, &expected).is_err());
    let reversed = vec![tops[1].clone(), tops[0].clone()];
    assert!(verify_tree_tops_super_root(&reversed, 1, 1, &expected).is_err());
}

#[test]
fn test_encode_tree_tops_request_no_db() {
    let req = encode_tree_tops_request(0);
    assert_eq!(req, vec![1, 0, 0, 0, REQ_BUCKET_MERKLE_TREE_TOPS]);
}

#[test]
fn test_encode_tree_tops_request_with_db() {
    let req = encode_tree_tops_request(7);
    assert_eq!(req, vec![2, 0, 0, 0, REQ_BUCKET_MERKLE_TREE_TOPS, 7]);
}

#[test]
fn test_encode_sibling_batch_layout() {
    // One key per group, 2 groups.
    let keys = vec![vec![0xAAu8, 0xBB], vec![0xCCu8]];
    let req = encode_sibling_batch(/* db_id */ 0, /* round_id */ 3, &keys);
    // Payload: [0x33][3 0][2][1][2 0][AA BB][1 0][CC]
    // Expected total payload length = 1 + 2 + 1 + 1 + (2+2) + (2+1) = 12
    assert_eq!(&req[0..4], &[12, 0, 0, 0]);
    assert_eq!(req[4], REQ_BUCKET_MERKLE_SIB_BATCH);
    assert_eq!(&req[5..7], &[3, 0]); // round_id LE
    assert_eq!(req[7], 2); // num_groups
    assert_eq!(req[8], 1); // keys_per_group
    assert_eq!(&req[9..11], &[2, 0]); // key_len = 2
    assert_eq!(&req[11..13], &[0xAA, 0xBB]);
    assert_eq!(&req[13..15], &[1, 0]); // key_len = 1
    assert_eq!(req[15], 0xCC);
    // Total message = 4-byte length prefix + 12-byte payload
    assert_eq!(req.len(), 16);
}

#[test]
fn test_decode_sibling_batch_roundtrip() {
    // Build a minimal valid response: 2 groups, 1 key each.
    let mut body = vec![RESP_BUCKET_MERKLE_SIB_BATCH];
    body.extend_from_slice(&0u16.to_le_bytes()); // round_id
    body.push(2); // num_groups
    body.push(1); // results_per_group
    for data in [&[1u8, 2, 3][..], &[0xAA, 0xBB, 0xCC, 0xDD][..]] {
        body.extend_from_slice(&(data.len() as u16).to_le_bytes());
        body.extend_from_slice(data);
    }
    let out = decode_sibling_batch(&body).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].len(), 1);
    assert_eq!(out[0][0], vec![1, 2, 3]);
    assert_eq!(out[1][0], vec![0xAA, 0xBB, 0xCC, 0xDD]);

    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&body);
    assert!(decode_sibling_batch_frame(&frame, 0, 2, "test").is_ok());
    assert!(matches!(
        decode_sibling_batch_frame(&frame, 1, 2, "test"),
        Err(PirError::Protocol(ref text)) if text.contains("round_id mismatch")
    ));
    assert!(matches!(
        decode_sibling_batch_frame(&frame, 0, 1, "test"),
        Err(PirError::Protocol(ref text)) if text.contains("group count mismatch")
    ));

    let mut trailing_body = frame.clone();
    trailing_body[0..4].copy_from_slice(&((body.len() + 1) as u32).to_le_bytes());
    trailing_body.push(0xaa);
    assert!(matches!(
        decode_sibling_batch_frame(&trailing_body, 0, 2, "test"),
        Err(PirError::Decode(ref text)) if text.contains("trailing bytes")
    ));

    let mut trailing_frame = frame;
    trailing_frame.push(0xaa);
    assert!(matches!(
        decode_sibling_batch_frame(&trailing_frame, 0, 2, "test"),
        Err(PirError::Decode(ref text)) if text.contains("length mismatch")
    ));
}

#[test]
fn test_decode_sibling_batch_error_variant() {
    use pir_sdk::ErrorKind;
    let msg = b"not supported";
    let mut body = vec![0xFF];
    body.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    body.extend_from_slice(msg);
    let err = decode_sibling_batch(&body).unwrap_err();
    // Mid-Merkle-round server error ⇒ MerkleVerificationFailed so
    // callers can distinguish untrusted data from generic server
    // errors via `PirError::kind()`.
    assert!(matches!(err, PirError::MerkleVerificationFailed(_)));
    assert_eq!(err.kind(), ErrorKind::MerkleVerificationFailed);

    let malformed = [0xff, 1, 0, 0];
    assert!(matches!(
        decode_sibling_batch(&malformed),
        Err(PirError::Decode(_))
    ));
}

#[test]
fn test_bin_leaf_hash_matches_pir_core() {
    let content = vec![0u8; 68];
    let leaf = compute_bin_leaf_hash(42, &content);
    // Sanity: hashing again yields the same thing.
    assert_eq!(leaf, compute_bin_leaf_hash(42, &content));
    // And a different bin_index produces a different hash.
    assert_ne!(leaf, compute_bin_leaf_hash(43, &content));
}

/// End-to-end proof walk using only the tree-top cache (no sibling rounds).
/// This exercises the top-walk logic directly, which is the same code path
/// used after sibling rounds complete.
#[test]
fn test_verify_good_proof_top_only() {
    // 64 leaves, fully cached → 0 sibling levels required.
    let bin_contents: Vec<Vec<u8>> = (0..64u32).map(|i| vec![i as u8; 68]).collect();
    let leaves: Vec<Hash256> = bin_contents
        .iter()
        .enumerate()
        .map(|(i, c)| compute_bin_leaf_hash(i as u32, c))
        .collect();
    let tree = MerkleTreeN::build(&leaves, BUCKET_MERKLE_ARITY);
    let top = build_full_cache_top(&tree);

    for (i, c) in bin_contents.iter().enumerate() {
        let leaf = compute_bin_leaf_hash(i as u32, c);
        let computed_root = walk_top_only(leaf, i as u32, &top);
        assert_eq!(&computed_root, tree.root(), "leaf {} mismatch", i);
    }
}

/// Same tree, but walk with TAMPERED content — proof must fail.
#[test]
fn test_verify_bad_proof_tampered_content() {
    let bin_contents: Vec<Vec<u8>> = (0..64u32).map(|i| vec![i as u8; 68]).collect();
    let leaves: Vec<Hash256> = bin_contents
        .iter()
        .enumerate()
        .map(|(i, c)| compute_bin_leaf_hash(i as u32, c))
        .collect();
    let tree = MerkleTreeN::build(&leaves, BUCKET_MERKLE_ARITY);
    let top = build_full_cache_top(&tree);

    // Flip one byte of the content for leaf 7.
    let mut tampered = bin_contents[7].clone();
    tampered[0] ^= 0x01;
    let tampered_leaf = compute_bin_leaf_hash(7, &tampered);
    let computed_root = walk_top_only(tampered_leaf, 7, &top);
    assert_ne!(&computed_root, tree.root());
}

/// Walking the proof with a WRONG bin_index (tampering with position) fails.
#[test]
fn test_verify_bad_proof_wrong_index() {
    let bin_contents: Vec<Vec<u8>> = (0..64u32).map(|i| vec![i as u8; 68]).collect();
    let leaves: Vec<Hash256> = bin_contents
        .iter()
        .enumerate()
        .map(|(i, c)| compute_bin_leaf_hash(i as u32, c))
        .collect();
    let tree = MerkleTreeN::build(&leaves, BUCKET_MERKLE_ARITY);
    let top = build_full_cache_top(&tree);

    // Use content for leaf 3 but claim it's at index 4 — the leaf hash
    // itself will differ because bin_index is part of the hash.
    let wrong_leaf = compute_bin_leaf_hash(4, &bin_contents[3]);
    let computed_root = walk_top_only(wrong_leaf, 4, &top);
    assert_ne!(&computed_root, tree.root());
}

/// Partial cache walk: caches top 2 levels, leaves bottom levels to the
/// caller to walk via simulated sibling hashes.
#[test]
fn test_partial_cache_walk_matches_pir_core_verify_proof_n() {
    let bin_contents: Vec<Vec<u8>> = (0..64u32).map(|i| vec![i as u8; 68]).collect();
    let leaves: Vec<Hash256> = bin_contents
        .iter()
        .enumerate()
        .map(|(i, c)| compute_bin_leaf_hash(i as u32, c))
        .collect();
    let tree = MerkleTreeN::build(&leaves, BUCKET_MERKLE_ARITY);

    // Build a partial top that only caches level 1 and root (level 2).
    // depth = log_8(64) = 2, so levels = [level0 (64 leaves), level1 (8 parents), level2 (root)].
    assert_eq!(tree.levels.len(), 3);
    let top = TreeTop {
        cache_from_level: 1,
        levels: tree.levels[1..].to_vec(),
    };

    for target_leaf in [0u32, 7, 13, 42, 63] {
        let leaf_hash = leaves[target_leaf as usize];
        // Simulate a single sibling round: reconstruct the parent at level 0
        // by using the known sibling hashes.
        let arity = BUCKET_MERKLE_ARITY as u32;
        let parent_start = (target_leaf / arity) * arity;
        let child_pos = (target_leaf % arity) as usize;
        let mut children: Vec<Hash256> = Vec::with_capacity(arity as usize);
        for c in 0..arity as usize {
            let leaf_i = (parent_start as usize) + c;
            if c == child_pos {
                children.push(leaf_hash);
            } else {
                children.push(leaves[leaf_i]);
            }
        }
        let parent_hash = compute_parent_n(&children);
        let parent_idx = target_leaf / arity;

        // Now walk the top cache from that parent.
        let root = walk_top_only(parent_hash, parent_idx, &top);
        assert_eq!(&root, tree.root());
    }
}

#[tokio::test]
async fn test_valid_sibling_row_verifies() {
    let bin_contents: Vec<Vec<u8>> = (0..64u32).map(|i| vec![i as u8; 68]).collect();
    let row: Vec<u8> = bin_contents
        .iter()
        .take(BUCKET_MERKLE_ARITY)
        .enumerate()
        .flat_map(|(i, content)| compute_bin_leaf_hash(i as u32, content))
        .collect();

    let (verified, calls) = verify_one_sibling_row(Some(row)).await;
    assert!(verified);
    assert_eq!(calls, 1);
}

#[tokio::test]
async fn test_missing_sibling_row_is_explicit_verification_failure() {
    let (verified, calls) = verify_one_sibling_row(None).await;
    assert!(!verified);
    assert_eq!(calls, 1, "the padded sibling round must still complete");
}

#[tokio::test]
async fn test_short_sibling_row_is_explicit_verification_failure() {
    let short = vec![0u8; BUCKET_MERKLE_SIB_ROW_SIZE - 1];
    let (verified, calls) = verify_one_sibling_row(Some(short)).await;
    assert!(!verified);
    assert_eq!(calls, 1, "the padded sibling round must still complete");
}

#[tokio::test]
async fn test_oversized_sibling_row_is_explicit_verification_failure() {
    let oversized = vec![0u8; BUCKET_MERKLE_SIB_ROW_SIZE + 1];
    let (verified, calls) = verify_one_sibling_row(Some(oversized)).await;
    assert!(!verified);
    assert_eq!(calls, 1, "the padded sibling round must still complete");
}
