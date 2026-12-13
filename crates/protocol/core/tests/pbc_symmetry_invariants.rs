//! Protocol-level PBC placement and symmetry invariants converted from recurring
//! multi-replicate edge-case gaps (`bins_per_table = 1`, group collisions,
//! fixed `K`/`K_CHUNK` padding widths, and 2-probe INDEX Merkle count symmetry).

use pir_core::hash::{
    cuckoo_hash_int, cuckoo_hash_v3, derive_cuckoo_key, derive_groups_3_v3, derive_int_groups_3,
};
use pir_core::params::{CHUNK_CUCKOO_NUM_HASHES, INDEX_CUCKOO_NUM_HASHES, K, K_CHUNK, NUM_HASHES};

/// Any master seed: the properties below hold for every one.
const MASTER_SEED: u64 = 0;
use pir_core::pbc::pbc_plan_rounds;
use std::collections::HashMap;

#[test]
fn cuckoo_hash_handles_single_bin_tables() {
    let sh = [0x42u8; 32];
    for group_id in [0, 1, K - 1, K_CHUNK - 1] {
        for h in 0..INDEX_CUCKOO_NUM_HASHES {
            let key = derive_cuckoo_key(MASTER_SEED, group_id, h);
            assert_eq!(cuckoo_hash_v3(&sh, key, 1), 0);
        }
        for h in 0..CHUNK_CUCKOO_NUM_HASHES {
            let key = derive_cuckoo_key(MASTER_SEED ^ 1, group_id, h);
            assert_eq!(cuckoo_hash_int(group_id as u32, key, 1), 0);
        }
    }
}

#[test]
fn colliding_group0_items_split_cleanly_across_candidate_groups_or_rounds() {
    let mut first_by_g0: HashMap<usize, [u8; 32]> = HashMap::new();
    let mut pair = None;
    for i in 0u32..10_000 {
        let mut sh = [0u8; 32];
        sh[..4].copy_from_slice(&i.to_le_bytes());
        let g0 = derive_groups_3_v3(&sh, K)[0];
        if let Some(prev) = first_by_g0.insert(g0, sh) {
            pair = Some((prev, sh));
            break;
        }
    }
    let (a, b) = pair.expect("expected derive_groups_3_v3[0] collision within 10_000 hashes");
    let cands = vec![derive_groups_3_v3(&a, K), derive_groups_3_v3(&b, K)];
    assert_eq!(cands[0][0], cands[1][0]);

    let rounds = pbc_plan_rounds(&cands, K, NUM_HASHES, 500);
    assert_eq!(rounds.len(), 1);
    let r = &rounds[0];
    assert_eq!(r.len(), 2);
    assert_ne!(r[0].1, r[1].1);
    for &(item_idx, g) in r {
        assert!(g < K);
        assert!(cands[item_idx].contains(&g));
    }
}

#[test]
fn two_probe_index_merkle_rounds_match_assigned_group_count() {
    let hashes: Vec<[u8; 32]> = (0u8..8)
        .map(|i| {
            let mut sh = [0u8; 32];
            sh[0] = i;
            sh[31] = i.wrapping_mul(37);
            sh
        })
        .collect();
    let item_groups: Vec<[usize; 3]> = hashes.iter().map(|sh| derive_groups_3_v3(sh, K)).collect();
    let index_rounds = pbc_plan_rounds(&item_groups, K, NUM_HASHES, 500);
    assert_eq!(index_rounds.len(), 1);

    let merkle_single_group_probes: Vec<Vec<usize>> = index_rounds[0]
        .iter()
        .flat_map(|&(_, g)| [vec![g], vec![g]])
        .collect();
    let merkle_rounds = pbc_plan_rounds(&merkle_single_group_probes, K, 1, 500);
    assert_eq!(merkle_rounds.len(), INDEX_CUCKOO_NUM_HASHES);
    for round in &merkle_rounds {
        assert_eq!(round.len(), hashes.len());
    }
}

#[test]
fn chunk_pbc_rounds_cover_all_unique_ids_with_k_chunk_bounds() {
    let cands: Vec<[usize; 3]> = (0u32..(K_CHUNK as u32 + 10))
        .map(|cid| derive_int_groups_3(cid, K_CHUNK))
        .collect();
    let rounds = pbc_plan_rounds(&cands, K_CHUNK, NUM_HASHES, 500);
    assert!(rounds.len() >= 2);
    let mut seen = vec![false; cands.len()];
    for r in rounds {
        assert!(r.len() <= K_CHUNK);
        for (item_idx, g) in r {
            assert!(g < K_CHUNK);
            assert!(cands[item_idx].contains(&g));
            assert!(!seen[item_idx]);
            seen[item_idx] = true;
        }
    }
    assert!(seen.into_iter().all(|v| v));
}
