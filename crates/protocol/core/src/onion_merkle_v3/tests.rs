use super::*;

fn leaves(n: usize) -> Vec<Hash256> {
    (0..n)
        .map(|i| entry_leaf_hash(i as u32, &[i as u8; 40]))
        .collect()
}

#[test]
fn every_leaf_verifies_against_the_top_for_sizes_around_the_boundaries() {
    for n in [1usize, 2, 3, 255, 256, 257, 511, 513, 1000] {
        let all = leaves(n);
        let tree = Tree::build(all.clone()).unwrap();
        assert_eq!(tree.top().len(), n.div_ceil(1 << IN_BIN_LEVELS));
        assert_eq!(root_of_top(tree.top()), Some(tree.root()));
        for (i, leaf) in all.iter().enumerate() {
            let mut path = [0u8; PATH_BYTES];
            tree.write_path(i, &mut path);
            assert!(
                verify_path(*leaf, i as u32, &path, tree.top()),
                "n={n} i={i}"
            );
        }
    }
}

#[test]
fn a_wrong_leaf_index_path_or_top_does_not_verify() {
    let all = leaves(600);
    let tree = Tree::build(all.clone()).unwrap();
    let mut path = [0u8; PATH_BYTES];
    tree.write_path(300, &mut path);
    assert!(verify_path(all[300], 300, &path, tree.top()));

    assert!(!verify_path(all[301], 300, &path, tree.top()));
    // Same path, another position: the neighbour, and the same offset
    // under another top node.
    assert!(!verify_path(all[300], 301, &path, tree.top()));
    assert!(!verify_path(all[300], 300 - 256, &path, tree.top()));
    assert!(!verify_path(all[300], 300 + 256, &path, tree.top()));
    for level in 0..IN_BIN_LEVELS {
        let mut bad = path;
        bad[level * HASH_SIZE] ^= 1;
        assert!(!verify_path(all[300], 300, &bad, tree.top()));
    }
    assert!(!verify_path(all[300], 300, &path[1..], tree.top()));
    let mut top = tree.top().to_vec();
    top[1][0] ^= 1;
    assert!(!verify_path(all[300], 300, &path, &top));
    // An index past the tree has no top node.
    assert!(!verify_path(
        all[300],
        300 + (3 << IN_BIN_LEVELS),
        &path,
        tree.top()
    ));
}

#[test]
fn leaf_hashes_bind_their_position_and_domain() {
    let payload = [7u8; 64];
    assert_ne!(
        index_leaf_hash(1, 2, &payload),
        index_leaf_hash(2, 1, &payload)
    );
    assert_ne!(
        index_leaf_hash(0, 5, &payload),
        index_leaf_hash(0, 6, &payload)
    );
    assert_ne!(entry_leaf_hash(5, &payload), entry_leaf_hash(6, &payload));
    // `le16(0) || le32(5)` and `le32(5) || 0 0` are different strings
    // under different domains.
    assert_ne!(
        index_leaf_hash(0, 5, &payload),
        entry_leaf_hash(5, &payload)
    );
}

#[test]
fn golden_vectors() {
    // Shared with web/src/__tests__/onion-merkle-v3.test.ts.
    let hex = |h: Hash256| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let payload: Vec<u8> = (0..7424u32).map(|i| (i * 31 + 7) as u8).collect();
    assert_eq!(
        hex(index_leaf_hash(74, 7_174, &payload)),
        "37209ad65a7b2bc1ab26ff263d7036815a4f0ce36f4a0d9d05e2e393b5f5193b"
    );
    assert_eq!(
        hex(entry_leaf_hash(421_199, &payload)),
        "2cf9a9c6b9bb4c3db4080cea04f78cb54fe7a5b52e874c7e2470954d34ee425f"
    );
    let tree = Tree::build(leaves(600)).unwrap();
    assert_eq!(
        hex(tree.root()),
        "63cfb22d65aafb8d5de42d987be721851b1f562c65b4d03d26070f971eacff48"
    );
    let mut path = [0u8; PATH_BYTES];
    tree.write_path(599, &mut path);
    assert_eq!(
        hex(crate::merkle::sha256(&path)),
        "aa4484e9dc98dbe17938587e1bb9db254d5d3b8699c395e1c6777bd6470eb703"
    );
    assert_eq!(
        hex(super_root(&[tree.root(), tree.top()[0]], &tree.top()[1])),
        "8b3ee59b197c5d69e8ad70daf25681fd8c08a214faedc9fdaec53e4627e8d226"
    );
    assert_eq!(payload_bytes(7_680), Some(7_424));
    assert_eq!(payload_bytes(256), None);
}
