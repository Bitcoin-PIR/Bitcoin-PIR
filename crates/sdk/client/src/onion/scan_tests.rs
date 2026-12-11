//! Scanning a decrypted INDEX bin for the queried fingerprint tag.

use super::helpers::*;
use super::*;

#[test]
fn test_scan_index_bin_hit() {
    // Single slot: tag=0x42, entry_id=7, byte_offset=100, num_entries=3
    let mut entry = vec![0u8; 15];
    entry[0..8].copy_from_slice(&0x42u64.to_le_bytes());
    entry[8..12].copy_from_slice(&7u32.to_le_bytes());
    entry[12..14].copy_from_slice(&100u16.to_le_bytes());
    entry[14] = 3;
    let ir = scan_index_bin(&entry, 0x42, 1, 15)
        .unwrap()
        .expect("should find");
    assert_eq!(ir.entry_id, 7);
    assert_eq!(ir.byte_offset, 100);
    assert_eq!(ir.num_entries, 3);
}

/// The builder marks a whale with `num_entries = 0x40`; the client must
/// read it as a whale, not as 64 packed entries starting at entry 0.
#[test]
fn test_scan_index_bin_whale_flag() {
    let mut entry = vec![0u8; 15];
    entry[0..8].copy_from_slice(&0x42u64.to_le_bytes());
    entry[14] = 0x40;
    let ir = scan_index_bin(&entry, 0x42, 1, 15)
        .unwrap()
        .expect("should find");
    assert_eq!(ir.entry_id, 0);
    assert_eq!(ir.num_entries, 0);
}

#[test]
fn test_scan_index_bin_miss() {
    let entry = vec![0u8; 15];
    assert!(scan_index_bin(&entry, 0x42, 1, 15).unwrap().is_none());
}

#[test]
fn test_scan_index_bin_refuses_other_widths() {
    let wide = [0x42u8; 16];
    let tag = &wide[..8];
    let mut entry = vec![0u8; 15];
    entry[..8].copy_from_slice(tag);
    entry[8..12].copy_from_slice(&9u32.to_le_bytes());
    entry[12..14].copy_from_slice(&5000u16.to_le_bytes());
    entry[14] = 2;
    let ir = scan_index_bin_with_layout(&entry, tag, 1, 15)
        .unwrap()
        .expect("hit");
    assert_eq!(ir.entry_id, 9);
    assert_eq!(ir.byte_offset, 5000);
    assert_eq!(ir.num_entries, 2);
    // A second slot with the tag and another entry is ambiguous; the same
    // slot seen twice is not.
    let mut two = entry.repeat(3);
    two[15..23].fill(0x17);
    assert_eq!(
        scan_index_bin_with_layout(&two, tag, 3, 15)
            .unwrap()
            .unwrap()
            .entry_id,
        9
    );
    two[38..42].copy_from_slice(&10u32.to_le_bytes());
    assert!(matches!(
        scan_index_bin_with_layout(&two, tag, 3, 15),
        Err(PirError::VerificationFailed(ref message)) if message.contains("ambiguous")
    ));
    // A tag or a slot of another width is an error, not a miss.
    assert!(scan_index_bin_with_layout(&entry, &wide, 1, 15).is_err());
    assert!(scan_index_bin_with_layout(&entry, &wide, 1, 23).is_err());
    assert!(scan_index_bin_with_layout(&entry, tag, 1, 23).is_err());
}
