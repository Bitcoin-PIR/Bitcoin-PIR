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
mod tests;
