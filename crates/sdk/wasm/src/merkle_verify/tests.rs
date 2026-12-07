use super::*;

fn arity8_leaves(count: usize) -> Vec<Hash256> {
    // Deterministic mock leaves — just hash `i` as the bin content.
    (0..count)
        .map(|i| compute_bin_leaf_hash(i as u32, &(i as u64).to_le_bytes()))
        .collect()
}

/// Build a full tree (no sibling levels — everything cached) from
/// `leaves`, serialised as a tree-tops blob with `cache_from_level=0`.
fn build_full_cache_blob(leaves: &[Hash256]) -> Vec<u8> {
    // Build the tree bottom-up; every level is cached.
    let mut levels: Vec<Vec<Hash256>> = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next: Vec<Hash256> = Vec::new();
        let chunks = cur.len().div_ceil(8);
        for c in 0..chunks {
            let mut children: Vec<Hash256> = Vec::with_capacity(8);
            for k in 0..8 {
                let i = c * 8 + k;
                children.push(if i < cur.len() { cur[i] } else { ZERO_HASH });
            }
            next.push(compute_parent_n(&children));
        }
        levels.push(next);
    }

    // Serialise as one-tree blob.
    let mut blob: Vec<u8> = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes()); // num_trees
    blob.push(0u8); // cache_from_level = 0
    blob.extend_from_slice(&(leaves.len() as u32).to_le_bytes()); // total_nodes (informational)
    blob.extend_from_slice(&8u16.to_le_bytes()); // arity (informational)
    blob.push(levels.len() as u8); // num_cached_levels
    for level in &levels {
        blob.extend_from_slice(&(level.len() as u32).to_le_bytes());
        for h in level {
            blob.extend_from_slice(h);
        }
    }
    blob
}

#[test]
fn empty_blob_errors() {
    assert!(parse_tree_tops_bytes(&[]).is_err());
    assert!(parse_tree_tops_bytes(&[1, 2]).is_err());
}

#[test]
fn zero_trees_parses_to_empty() {
    let blob = 0u32.to_le_bytes().to_vec();
    let tops = parse_tree_tops_bytes(&blob).unwrap();
    assert!(tops.is_empty());
}

#[test]
fn leaf_hash_matches_core() {
    let content = b"hello world";
    let got = bucket_merkle_leaf_hash(42, content);
    let want = compute_bin_leaf_hash(42, content).to_vec();
    assert_eq!(got, want);
}

#[test]
fn parent_n_matches_core() {
    // Three children, 32B each.
    let mut flat = Vec::new();
    for i in 0..3u8 {
        flat.extend_from_slice(&[i; 32]);
    }
    let got = bucket_merkle_parent_n(&flat);
    let children: Vec<Hash256> = (0..3).map(|i: u8| [i; 32]).collect();
    let want = compute_parent_n(&children).to_vec();
    assert_eq!(got, want);
}

#[test]
fn parent_n_rejects_odd_length() {
    // Not a multiple of 32: returns empty instead of panicking.
    assert!(bucket_merkle_parent_n(&[0u8; 33]).is_empty());
    assert!(bucket_merkle_parent_n(&[]).is_empty());
}

#[test]
fn verifier_accepts_fully_cached_tree() {
    // 16 leaves → two-level arity-8 tree. With cache_from_level=0, the
    // sibling walk is a no-op and verification reduces to a tree-top walk.
    let leaves = arity8_leaves(16);
    let blob = build_full_cache_blob(&leaves);
    let tops = WasmBucketMerkleTreeTops::from_bytes(&blob).unwrap();
    assert_eq!(tops.tree_count(), 1);

    // bin_index = 5 → re-derive content as the test leaf did.
    let content = (5u64).to_le_bytes();
    // Empty sibling rows because cache_from_level = 0.
    let ok = verify_bucket_merkle_item(5, &content, 0, &[], &tops);
    assert!(ok, "verifier should accept a correct proof");
}

#[test]
fn verifier_rejects_tampered_bin_content() {
    let leaves = arity8_leaves(16);
    let blob = build_full_cache_blob(&leaves);
    let tops = WasmBucketMerkleTreeTops::from_bytes(&blob).unwrap();

    // Wrong content → wrong leaf → different root.
    let ok = verify_bucket_merkle_item(5, b"bogus", 0, &[], &tops);
    assert!(!ok, "verifier should reject tampered content");
}

#[test]
fn verifier_rejects_wrong_bin_index() {
    let leaves = arity8_leaves(16);
    let blob = build_full_cache_blob(&leaves);
    let tops = WasmBucketMerkleTreeTops::from_bytes(&blob).unwrap();

    // Right content for bin 5, but presented at bin 6 — the leaf prefix
    // bind fails.
    let content = (5u64).to_le_bytes();
    let ok = verify_bucket_merkle_item(6, &content, 0, &[], &tops);
    assert!(
        !ok,
        "verifier should reject a leaf presented at the wrong index"
    );
}

#[test]
fn verifier_rejects_out_of_range_group() {
    let leaves = arity8_leaves(16);
    let blob = build_full_cache_blob(&leaves);
    let tops = WasmBucketMerkleTreeTops::from_bytes(&blob).unwrap();

    let content = (5u64).to_le_bytes();
    let ok = verify_bucket_merkle_item(5, &content, /* pbc_group */ 99, &[], &tops);
    assert!(!ok, "out-of-range group should fail, not panic");
}

#[test]
fn verifier_with_one_sibling_level() {
    // Build an 8-leaf tree manually: cache_from_level = 1 means the
    // client must XOR one sibling row before hitting the cached root.
    let leaves = arity8_leaves(8);
    let root = compute_parent_n(&leaves);

    // Serialise: one tree, cache_from_level=1, one cached level = [root].
    let mut blob: Vec<u8> = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes()); // num_trees
    blob.push(1u8); // cache_from_level = 1
    blob.extend_from_slice(&1u32.to_le_bytes()); // total_nodes
    blob.extend_from_slice(&8u16.to_le_bytes()); // arity
    blob.push(1u8); // num_cached_levels
    blob.extend_from_slice(&1u32.to_le_bytes()); // nodes at this level
    blob.extend_from_slice(&root);

    let tops = WasmBucketMerkleTreeTops::from_bytes(&blob).unwrap();
    assert_eq!(tops.cache_from_level(0), 1);
    assert_eq!(tops.root(0), root.to_vec());

    // The sibling row for item 3 is all 8 leaves XOR'd into position —
    // it contains the real 8 sibling hashes because the padded pass has
    // one real child at child_pos=3. The verifier substitutes its own
    // running hash at child_pos=3, so the row can legitimately carry
    // *any* value there; the rest must equal leaves[c] for c != 3.
    let mut row = Vec::with_capacity(BUCKET_MERKLE_SIB_ROW_SIZE);
    for (c, leaf) in leaves.iter().enumerate() {
        if c == 3 {
            // Slot the verifier ignores — stuff garbage in to prove it
            // isn't being read.
            row.extend_from_slice(&[0xAAu8; 32]);
        } else {
            row.extend_from_slice(leaf);
        }
    }

    let content = (3u64).to_le_bytes();
    let ok = verify_bucket_merkle_item(3, &content, 0, &row, &tops);
    assert!(ok, "verifier should accept correct sibling row");

    // Flip a byte in a sibling slot (NOT the one the verifier overwrites)
    // and confirm the walk fails.
    let mut bad_row = row.clone();
    bad_row[0] ^= 0x01;
    let ok = verify_bucket_merkle_item(3, &content, 0, &bad_row, &tops);
    assert!(!ok, "tampered sibling row must fail");
}

#[test]
fn xor_buffers_equal_length() {
    let a = [0x0F, 0xF0, 0xAA];
    let b = [0xF0, 0x0F, 0x55];
    assert_eq!(xor_buffers(&a, &b), vec![0xFF, 0xFF, 0xFF]);
}

#[test]
fn xor_buffers_length_mismatch() {
    assert!(xor_buffers(&[0u8; 3], &[0u8; 4]).is_empty());
}

#[test]
fn short_sibling_rows_fail_gracefully() {
    let leaves = arity8_leaves(8);
    let root = compute_parent_n(&leaves);

    let mut blob: Vec<u8> = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.push(1u8); // cache_from_level = 1 → needs 256B of sibling rows
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&8u16.to_le_bytes());
    blob.push(1u8);
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&root);
    let tops = WasmBucketMerkleTreeTops::from_bytes(&blob).unwrap();

    // Only 200B provided — fewer than one full row. Verifier must return
    // false rather than panic.
    let content = (3u64).to_le_bytes();
    let short_row = vec![0u8; 200];
    assert!(!verify_bucket_merkle_item(
        3, &content, 0, &short_row, &tops
    ));
}
