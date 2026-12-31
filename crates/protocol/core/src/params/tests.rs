use super::*;

#[test]
fn db_v4_layout_sizes() {
    assert_eq!(SCRIPT_HASH_V3_SIZE, 32);
    assert_eq!(TAG_V3_SIZE, 8);
    assert_eq!(INDEX_RECORD_V3_SIZE, 37);
    assert_eq!(ONION_INDEX_RECORD_V3_SIZE, 39);
    assert_eq!(ONION_INDEX_SLOT_V3_SIZE, 15);
}

#[test]
fn privacy_padding_constants_are_fixed() {
    assert_eq!(K, 75);
    assert_eq!(K_CHUNK, 80);
    assert_eq!(NUM_HASHES, 3);
    assert_eq!(INDEX_CUCKOO_NUM_HASHES, 2);
}
