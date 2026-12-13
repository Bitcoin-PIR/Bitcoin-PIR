use super::*;

#[test]
fn test_splitmix64_known_values() {
    // Splitmix64 is deterministic
    assert_eq!(splitmix64(0), 0); // 0 is a fixed point of this finalizer
    assert_ne!(splitmix64(1), splitmix64(2));
    // Bijective: different non-zero inputs → different outputs
    let vals: Vec<u64> = (1..101).map(splitmix64).collect();
    for i in 0..vals.len() {
        for j in (i + 1)..vals.len() {
            assert_ne!(vals[i], vals[j]);
        }
    }
}

#[test]
fn test_derive_groups_3_v3_distinct() {
    for sh in [[0u8; 32], [0xFF; 32], [0x5A; 32]] {
        let groups = derive_groups_3_v3(&sh, 75);
        assert_ne!(groups[0], groups[1]);
        assert_ne!(groups[0], groups[2]);
        assert_ne!(groups[1], groups[2]);
        for &g in &groups {
            assert!(g < 75);
        }
        assert_eq!(groups.to_vec(), derive_groups_v3(&sh, 75, 3));
    }
}

#[test]
fn test_derive_int_groups_3_distinct() {
    let groups = derive_int_groups_3(42, 80);
    assert_ne!(groups[0], groups[1]);
    assert_ne!(groups[0], groups[2]);
    assert_ne!(groups[1], groups[2]);
    for &g in &groups {
        assert!(g < 80);
    }
}

#[test]
fn test_cuckoo_hash_v3_deterministic() {
    let sh = [2u8; 32];
    let key = derive_cuckoo_key(0x71a2ef38b4c90d15, 0, 0);
    let bin1 = cuckoo_hash_v3(&sh, key, 1000);
    let bin2 = cuckoo_hash_v3(&sh, key, 1000);
    assert_eq!(bin1, bin2);
    assert!(bin1 < 1000);
}

/// Every one of the four 8-byte words of the key reaches the group hash
/// and the cuckoo hash.
#[test]
fn every_word_of_the_script_key_is_mixed() {
    let base = [0x33u8; 32];
    let key = derive_cuckoo_key(7, 1, 0);
    for word in 0..4 {
        let mut other = base;
        other[word * 8] ^= 1;
        assert_ne!(hash_for_group_v3(&base, 0), hash_for_group_v3(&other, 0));
        assert_ne!(
            cuckoo_hash_v3(&base, key, usize::MAX),
            cuckoo_hash_v3(&other, key, usize::MAX)
        );
        assert_ne!(compute_tag_v3(9, &base), compute_tag_v3(9, &other));
    }
}

#[test]
fn db_v3_known_answer_vectors() {
    let sh: Vec<u8> = (0..32).collect();
    assert_eq!(hash_for_group_v3(&sh, 0), 0xd84481e5e52ef03d);
    assert_eq!(hash_for_group_v3(&sh, 1), 0x2521b9d86777ccd1);
    assert_eq!(hash_for_group_v3(&sh, 2), 0x3b4e964d1e395438);
    assert_eq!(derive_groups_3_v3(&sh, 75), [18, 41, 51]);
    let key = derive_cuckoo_key(0x71a2ef38b4c90d15, 3, 1);
    assert_eq!(key, 0xa6bd4e9214b7a32f);
    assert_eq!(cuckoo_hash_v3(&sh, key, 1009), 972);
    assert_eq!(
        compute_tag_v3(0x0123456789abcdef, &sh),
        [0x20, 0x29, 0x90, 0x33, 0x7b, 0xb3, 0xfd, 0xb7]
    );
}

#[test]
fn test_compute_tag_v3_deterministic() {
    let sh = [3u8; 32];
    let tag1 = compute_tag_v3(0xd4e5f6a7b8c91023, &sh);
    let tag2 = compute_tag_v3(0xd4e5f6a7b8c91023, &sh);
    assert_eq!(tag1, tag2);
    // Different seed → different tag
    let tag3 = compute_tag_v3(0x1234567890abcdef, &sh);
    assert_ne!(tag1, tag3);
}

#[test]
#[should_panic(expected = "DB V3 script hash must be 32 bytes")]
fn a_20_byte_key_has_no_tag() {
    compute_tag_v3(1, &[3u8; 20]);
}
