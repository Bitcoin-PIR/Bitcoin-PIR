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

/// Both schemas: a verified result of a script whose probed bins are
/// ambiguous comes back unverified; the other results are left alone.
#[test]
fn a_batch_marks_only_its_ambiguous_scripts() {
    use pir_sdk::{DatabaseKind, DbSchema};
    for (schema, keys) in [
        (
            DbSchema::V2,
            [
                ScriptKey::Hash160([0x11; 20]),
                ScriptKey::Hash160([0x22; 20]),
            ],
        ),
        (
            DbSchema::V3,
            [ScriptKey::Sha256([0x11; 32]), ScriptKey::Sha256([0x22; 32])],
        ),
    ] {
        let db = DatabaseInfo {
            db_id: 0,
            kind: DatabaseKind::Full,
            name: "main".into(),
            height: 1,
            index_bins: 2,
            chunk_bins: 2,
            index_k: 75,
            chunk_k: 80,
            tag_seed: 7,
            dpf_n_index: 1,
            dpf_n_chunk: 1,
            has_bucket_merkle: true,
            index_master_seed: 0,
            chunk_master_seed: 0,
            anchor_kind: 0,
            anchor_bytes: Vec::new(),
            schema,
        };
        let slot_size = db.index_slot_size();
        let bin_with = |key: &ScriptKey, chunk: u32| {
            let mut bin = vec![0u8; 4 * slot_size];
            bin[..8].copy_from_slice(&key.tag(db.tag_seed));
            bin[8..12].copy_from_slice(&chunk.to_le_bytes());
            bin[12] = 1;
            bin
        };
        // Script 0: its tag with two entries across its two bins. Script 1:
        // one entry, seen in both probes.
        let bins = [
            vec![bin_with(&keys[0], 5), bin_with(&keys[0], 9)],
            vec![bin_with(&keys[1], 3), bin_with(&keys[1], 3)],
        ];
        let verified = || {
            Some(QueryResult {
                merkle_verified: true,
                ..QueryResult::empty()
            })
        };
        let mut results = vec![verified(), verified()];
        mark_ambiguous_results(&mut results, &keys, &db, |query| {
            bins[query].iter().map(|bin| bin.as_slice())
        });
        assert!(!results[0].as_ref().unwrap().merkle_verified, "{schema:?}");
        assert!(results[1].as_ref().unwrap().merkle_verified, "{schema:?}");
    }
}
