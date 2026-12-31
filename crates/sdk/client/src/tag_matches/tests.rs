use super::*;

fn slot(tag: u64, payload: [u8; 5]) -> Vec<u8> {
    let mut s = tag.to_le_bytes().to_vec();
    s.extend_from_slice(&payload);
    s
}

fn scan_all(bins: &[Vec<u8>], tag: u64) -> bool {
    let mut matches = TagMatches::default();
    for bin in bins {
        matches.scan(bin, &tag.to_le_bytes(), 13);
    }
    matches.is_ambiguous()
}

#[test]
fn one_match_or_none_is_not_ambiguous() {
    let empty = vec![0u8; 4 * 13];
    let mut bin = empty.clone();
    bin[13..26].copy_from_slice(&slot(7, [1, 0, 0, 0, 2]));
    bin[26..39].copy_from_slice(&slot(9, [3, 0, 0, 0, 1]));
    assert!(!scan_all(&[empty.clone(), empty.clone()], 7));
    assert!(!scan_all(&[bin.clone(), empty], 7));
    assert!(!scan_all(&[bin], 8));
}

#[test]
fn the_same_slot_seen_twice_is_one_match() {
    let mut bin = vec![0u8; 4 * 13];
    bin[..13].copy_from_slice(&slot(7, [1, 0, 0, 0, 2]));
    // The two cuckoo bins of a script can be the same bin.
    assert!(!scan_all(&[bin.clone(), bin], 7));
}

#[test]
fn two_payloads_under_one_tag_are_ambiguous() {
    let mut bin = vec![0u8; 4 * 13];
    bin[..13].copy_from_slice(&slot(7, [1, 0, 0, 0, 2]));
    let mut within = bin.clone();
    within[39..52].copy_from_slice(&slot(7, [5, 0, 0, 0, 1]));
    assert!(scan_all(&[within], 7));

    let mut other = vec![0u8; 4 * 13];
    other[13..26].copy_from_slice(&slot(7, [5, 0, 0, 0, 1]));
    assert!(scan_all(&[bin.clone(), other.clone()], 7));
    assert!(scan_all(&[other, bin], 7));
}

#[test]
fn an_empty_slot_never_matches() {
    // A zero tag reads as an empty slot; only a non-empty slot can match it.
    let empty = vec![0u8; 4 * 13];
    assert!(!scan_all(std::slice::from_ref(&empty), 0));
    let mut bin = empty;
    bin[..13].copy_from_slice(&slot(0, [1, 0, 0, 0, 1]));
    bin[13..26].copy_from_slice(&slot(0, [2, 0, 0, 0, 1]));
    assert!(scan_all(&[bin], 0));
}

#[test]
fn an_ambiguous_result_is_returned_unverified() {
    let mut found = Some(QueryResult {
        merkle_verified: true,
        ..QueryResult::empty()
    });
    mark_unverified(&mut found);
    assert!(!found.unwrap().merkle_verified);
    let mut absent = None;
    mark_unverified(&mut absent);
    assert!(!absent.unwrap().merkle_verified);
}
