use super::*;

#[test]
fn db_v3_layout_sizes() {
    assert_eq!(SCRIPT_HASH_V3_SIZE, 32);
    assert_eq!(TAG_V3_SIZE, 16);
    assert_eq!(INDEX_RECORD_V3_SIZE, 37);
    assert_eq!(ONION_INDEX_RECORD_V3_SIZE, 39);
    assert_eq!(INDEX_SLOT_V3_SIZE, 21);
    assert_eq!(ONION_INDEX_SLOT_V3_SIZE, 23);
    assert_eq!(INDEX_PARAMS_V3.bin_size(), 84);
}

/// The padding the privacy argument rests on (CLAUDE.md "Privacy
/// invariants"; Bitcoin-PIR/protocol-proofs).
#[test]
fn privacy_padding_constants_are_fixed() {
    assert_eq!(K, 75);
    assert_eq!(K_CHUNK, 80);
    assert_eq!(NUM_HASHES, 3);
    assert_eq!(INDEX_CUCKOO_NUM_HASHES, 2);
    assert_eq!(CHUNK_CUCKOO_NUM_HASHES, 2);
}

#[test]
fn test_compute_dpf_n() {
    assert_eq!(compute_dpf_n(0), 1);
    assert_eq!(compute_dpf_n(1), 1);
    assert_eq!(compute_dpf_n(2), 1);
    assert_eq!(compute_dpf_n(3), 2);
    assert_eq!(compute_dpf_n(4), 2);
    assert_eq!(compute_dpf_n(5), 3);
    assert_eq!(compute_dpf_n(1024), 10);
    assert_eq!(compute_dpf_n(1025), 11);
    // Main UTXO database INDEX: ~565K bins → dpf_n=20
    assert_eq!(compute_dpf_n(565684), 20);
    // Main UTXO database CHUNK: ~1.06M bins → dpf_n=21
    assert_eq!(compute_dpf_n(1064454), 21);
    // A small delta database: ~10K bins → dpf_n=14
    assert_eq!(compute_dpf_n(10000), 14);
    // Merkle sibling level 15: ~1K nodes → dpf_n=10
    assert_eq!(compute_dpf_n(1000), 10);
}

#[test]
fn test_dpf_n_covers_bins() {
    for bins in [1, 2, 100, 1000, 565684, 1064454, 2_000_000] {
        let n = compute_dpf_n(bins);
        assert!(
            (1usize << n) >= bins,
            "2^{} = {} < {}",
            n,
            1usize << n,
            bins
        );
        if n > 1 {
            assert!(
                (1usize << (n - 1)) < bins,
                "2^{} = {} >= {}",
                n - 1,
                1usize << (n - 1),
                bins
            );
        }
    }
}
