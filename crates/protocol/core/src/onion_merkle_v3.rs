//! DB V3 OnionPIR Merkle proofs carried inside the bins
//! (docs/DB_V3_DESIGN.md §3).
//!
//! Every 7680-byte OnionPIR plaintext of a DB V3 database — an INDEX bin or
//! a packed CHUNK entry — is `payload || path`: the last [`PATH_BYTES`] hold
//! the sibling hashes of the bottom [`IN_BIN_LEVELS`] levels of a binary
//! Merkle tree, leaf level first. A client folds them over the payload's leaf
//! hash and compares the result with a level-[`IN_BIN_LEVELS`] node of the
//! public tree-top, so no sibling is fetched by PIR.
//!
//! There are 75 INDEX trees, one per PBC group over that group's bins, and
//! one CHUNK tree over all packed entries. A leaf hash binds the leaf's
//! position (`group`, `bin` or `entry_id`) and covers the payload only, so it
//! does not depend on the path stored next to it.
//!
//! A level has `ceil(n / 2)` parents of its `n` nodes; a node without a
//! right-hand sibling is paired with [`ZERO_HASH`]. A tree always has at
//! least `IN_BIN_LEVELS` levels above its leaves, so every leaf has a full
//! path.

use crate::merkle::{compute_parent_n, Hash256, HASH_SIZE, ZERO_HASH};
use sha2::{Digest, Sha256};

/// Levels of sibling hashes stored inside a bin.
pub const IN_BIN_LEVELS: usize = 8;
/// Bytes at the end of a bin that hold its path.
pub const PATH_BYTES: usize = IN_BIN_LEVELS * HASH_SIZE;

pub const INDEX_LEAF_DOMAIN: &[u8] = b"BPIR_ONION_INDEX_V3\0";
pub const ENTRY_LEAF_DOMAIN: &[u8] = b"BPIR_ONION_ENTRY_V3\0";
pub const SUPER_ROOT_DOMAIN: &[u8] = b"BPIR_ONION_SUPER_ROOT_V3\0";

/// Payload bytes of a bin of `entry_size` bytes; `None` when the path would
/// leave no payload.
pub fn payload_bytes(entry_size: usize) -> Option<usize> {
    entry_size.checked_sub(PATH_BYTES).filter(|&n| n > 0)
}

/// Leaf hash of INDEX bin `bin` of PBC group `group`.
pub fn index_leaf_hash(group: u16, bin: u32, payload: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update(INDEX_LEAF_DOMAIN);
    h.update(group.to_le_bytes());
    h.update(bin.to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

/// Leaf hash of packed CHUNK entry `entry_id`.
pub fn entry_leaf_hash(entry_id: u32, payload: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update(ENTRY_LEAF_DOMAIN);
    h.update(entry_id.to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

/// The root a database proof commits to: the INDEX roots in group order,
/// then the CHUNK root.
pub fn super_root(index_roots: &[Hash256], chunk_root: &Hash256) -> Hash256 {
    let mut h = Sha256::new();
    h.update(SUPER_ROOT_DOMAIN);
    for root in index_roots {
        h.update(root);
    }
    h.update(chunk_root);
    h.finalize().into()
}

fn parent_level(level: &[Hash256]) -> Vec<Hash256> {
    level
        .chunks(2)
        .map(|pair| compute_parent_n(&[pair[0], *pair.get(1).unwrap_or(&ZERO_HASH)]))
        .collect()
}

/// Root of the tree whose level-[`IN_BIN_LEVELS`] nodes are `top`.
pub fn root_of_top(top: &[Hash256]) -> Option<Hash256> {
    let mut level = top.to_vec();
    while level.len() > 1 {
        level = parent_level(&level);
    }
    level.first().copied()
}

/// One tree, all levels in memory: what the builder needs to write the paths.
pub struct Tree {
    /// `levels[0]` are the leaves; the last level is the root alone.
    levels: Vec<Vec<Hash256>>,
}

impl Tree {
    /// `None` for no leaves.
    pub fn build(leaves: Vec<Hash256>) -> Option<Self> {
        if leaves.is_empty() {
            return None;
        }
        let mut levels = vec![leaves];
        while levels.len() <= IN_BIN_LEVELS || levels.last().unwrap().len() > 1 {
            levels.push(parent_level(levels.last().unwrap()));
        }
        Some(Self { levels })
    }

    pub fn root(&self) -> Hash256 {
        self.levels.last().unwrap()[0]
    }

    /// The level-[`IN_BIN_LEVELS`] nodes: the public tree-top.
    pub fn top(&self) -> &[Hash256] {
        &self.levels[IN_BIN_LEVELS]
    }

    /// Write the path of leaf `leaf` into `out` ([`PATH_BYTES`] long).
    pub fn write_path(&self, leaf: usize, out: &mut [u8]) {
        assert_eq!(out.len(), PATH_BYTES);
        for (level, slot) in out.chunks_exact_mut(HASH_SIZE).enumerate() {
            let sibling = (leaf >> level) ^ 1;
            slot.copy_from_slice(self.levels[level].get(sibling).unwrap_or(&ZERO_HASH));
        }
    }
}

/// Whether `path` leads from leaf `index` with hash `leaf` to its node in
/// `top`, the level-[`IN_BIN_LEVELS`] nodes of the leaf's tree.
pub fn verify_path(leaf: Hash256, index: u32, path: &[u8], top: &[Hash256]) -> bool {
    if path.len() != PATH_BYTES {
        return false;
    }
    let mut hash = leaf;
    for (level, sibling) in path.chunks_exact(HASH_SIZE).enumerate() {
        let sibling: Hash256 = sibling.try_into().unwrap();
        hash = if (index >> level) & 1 == 0 {
            compute_parent_n(&[hash, sibling])
        } else {
            compute_parent_n(&[sibling, hash])
        };
    }
    top.get((index >> IN_BIN_LEVELS) as usize) == Some(&hash)
}

#[cfg(test)]
mod tests {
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
}
