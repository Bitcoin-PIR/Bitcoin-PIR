use super::*;
use pir_sdk::DatabaseKind;

fn sample_info() -> DatabaseInfo {
    DatabaseInfo {
        db_id: 7,
        kind: DatabaseKind::Full,
        name: "t".into(),
        height: 12_345,
        index_bins: 1024,
        chunk_bins: 2048,
        index_k: 3,
        chunk_k: 5,
        tag_seed: 0x_DEAD_BEEF_DEAD_BEEF,
        dpf_n_index: 10,
        dpf_n_chunk: 11,
        has_bucket_merkle: true,
        index_master_seed: 0x_1111_2222_3333_4444,
        chunk_master_seed: 0x_5555_6666_7777_8888,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
    }
}

#[test]
fn fingerprint_is_deterministic() {
    let info = sample_info();
    let k1 = CacheKey::from_db_info([1u8; 16], 0, &info);
    let k2 = CacheKey::from_db_info([1u8; 16], 0, &info);
    assert_eq!(k1.fingerprint(), k2.fingerprint());
    assert_eq!(k1.filename(), k2.filename());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The fingerprint names the cache file and is checked on load, and the blob
/// is what is stored: a change to either makes every stored cache unusable.
/// These are the bytes of fixed inputs.
#[test]
fn fingerprint_and_blob_bytes_are_pinned() {
    let info = sample_info();
    let key = CacheKey::from_db_info([1u8; 16], 0, &info);
    assert_eq!(hex(&key.fingerprint()), "154fc81ba3964593b38e494b221cd039");
    assert_eq!(key.filename(), "154fc81ba3964593b38e494b221cd039.hints");
    let key_256 = CacheKey::from_db_info_256([0x42; 32], 3, &info);
    assert_eq!(
        hex(&key_256.fingerprint()),
        "3040fc2e2c18b3123225dec5ae7f897c"
    );

    let mut bundle = HintBundle::new();
    bundle.main_index.insert(0, vec![1, 2, 3]);
    bundle.main_chunk.insert(4, vec![9; 5]);
    bundle.index_sib.insert((1, 2), vec![20; 4]);
    let blob = encode_hints(&key, &bundle);
    assert_eq!(
        hex(&blob),
        "505348310200c4b4030b5fe2e2120267c4548cea1fb33526999f7a3b2ee26fdd5eb2efe7461b\
         154fc81ba3964593b38e494b221cd0390007393000000004000000080000efbeaddeefbeadde\
         030544443333222211118888777766665555032008010000000003000000010203010000000405\
         000000090909090901010000000102040000001414141400000000"
    );
    let decoded = decode_hints(&blob, Some(&key.fingerprint())).unwrap();
    assert_eq!(decoded.bundle.main_index, bundle.main_index);
    assert_eq!(decoded.bundle.index_sib, bundle.index_sib);
}

/// The blob header ends with the schema record `[3, 32, 8]`, and the format
/// version is 2. A blob of another format version or record is rejected.
#[test]
fn decode_rejects_another_format_version_or_schema_record() {
    let key = CacheKey::from_db_info([1u8; 16], 0, &sample_info());
    let blob = encode_hints(&key, &HintBundle::new());
    assert_eq!(u16::from_le_bytes([blob[4], blob[5]]), 2);
    // magic(4) + ver(2) + schema hash(32) + fp(16) + 40 key bytes.
    let record = 4 + 2 + 32 + 16 + 40;
    assert_eq!(blob[record..record + 3], [3, 32, 8]);

    let mut version_1 = blob.clone();
    version_1[4] = 1;
    assert!(matches!(
        decode_hints(&version_1, None),
        Err(PirError::Decode(_))
    ));
    for other in [[2, 20, 8], [3, 20, 8], [3, 32, 16]] {
        let mut changed = blob.clone();
        changed[record..record + 3].copy_from_slice(&other);
        assert!(matches!(
            decode_hints(&changed, None),
            Err(PirError::Decode(_))
        ));
    }
}

#[test]
fn fingerprint_varies_with_master_key() {
    let info = sample_info();
    let k1 = CacheKey::from_db_info([1u8; 16], 0, &info);
    let k2 = CacheKey::from_db_info([2u8; 16], 0, &info);
    assert_ne!(k1.fingerprint(), k2.fingerprint());
    assert_ne!(k1.filename(), k2.filename());
}

#[test]
fn fingerprint_varies_with_backend() {
    let info = sample_info();
    let k0 = CacheKey::from_db_info([0u8; 16], 0, &info);
    let k1 = CacheKey::from_db_info([0u8; 16], 1, &info);
    let k2 = CacheKey::from_db_info([0u8; 16], 2, &info);
    assert_ne!(k0.fingerprint(), k1.fingerprint());
    assert_ne!(k1.fingerprint(), k2.fingerprint());
    assert_ne!(k0.fingerprint(), k2.fingerprint());
}

#[test]
fn fingerprint_varies_with_height() {
    let info1 = sample_info();
    let mut info2 = sample_info();
    info2.height += 1;
    let k1 = CacheKey::from_db_info([0u8; 16], 0, &info1);
    let k2 = CacheKey::from_db_info([0u8; 16], 0, &info2);
    assert_ne!(k1.fingerprint(), k2.fingerprint());
}

#[test]
fn fingerprint_varies_with_shape() {
    let info1 = sample_info();
    let mut info2 = sample_info();
    info2.index_bins *= 2;
    let k1 = CacheKey::from_db_info([0u8; 16], 0, &info1);
    let k2 = CacheKey::from_db_info([0u8; 16], 0, &info2);
    assert_ne!(k1.fingerprint(), k2.fingerprint());
}

#[test]
fn fingerprint_varies_with_db_id() {
    let info1 = sample_info();
    let mut info2 = sample_info();
    info2.db_id = info1.db_id + 1;
    let k1 = CacheKey::from_db_info([0u8; 16], 0, &info1);
    let k2 = CacheKey::from_db_info([0u8; 16], 0, &info2);
    assert_ne!(k1.fingerprint(), k2.fingerprint());
}

#[test]
fn encode_decode_round_trip_empty_bundle() {
    let info = sample_info();
    let key = CacheKey::from_db_info([5u8; 16], 0, &info);
    let bundle = HintBundle::new();
    let blob = encode_hints(&key, &bundle);

    let decoded = decode_hints(&blob, Some(&key.fingerprint())).unwrap();
    assert_eq!(decoded.bundle.main_index.len(), 0);
    assert_eq!(decoded.bundle.main_chunk.len(), 0);
    assert!(!decoded.bundle.has_siblings());
    assert_eq!(decoded.key.db_id, info.db_id);
    assert_eq!(decoded.key.height, info.height);
    assert_eq!(decoded.key.index_bins, info.index_bins);
    assert_eq!(decoded.key.chunk_bins, info.chunk_bins);
    assert_eq!(decoded.key.tag_seed, info.tag_seed);
    // Master key is deliberately zeroed on disk.
    assert_eq!(decoded.key.master_prp_key, [0u8; 16]);
}

#[test]
fn encode_decode_round_trip_with_main_and_sibling_groups() {
    let info = sample_info();
    let key = CacheKey::from_db_info([9u8; 16], 1, &info);
    let mut bundle = HintBundle::new();
    bundle.main_index.insert(0, vec![1, 2, 3]);
    bundle.main_index.insert(1, vec![4, 5, 6, 7]);
    bundle.main_index.insert(2, vec![]); // zero-len is legal
    bundle.main_chunk.insert(0, vec![8, 9]);
    bundle.main_chunk.insert(4, vec![10; 100]);
    bundle.index_sib.insert((0, 0), vec![11; 8]);
    bundle.index_sib.insert((1, 2), vec![20; 4]);
    bundle.chunk_sib.insert((0, 0), vec![30; 2]);

    let blob = encode_hints(&key, &bundle);
    let decoded = decode_hints(&blob, Some(&key.fingerprint())).unwrap();
    assert_eq!(decoded.bundle.main_index, bundle.main_index);
    assert_eq!(decoded.bundle.main_chunk, bundle.main_chunk);
    assert_eq!(decoded.bundle.index_sib, bundle.index_sib);
    assert_eq!(decoded.bundle.chunk_sib, bundle.chunk_sib);
    assert!(decoded.bundle.has_siblings());
    assert_eq!(decoded.bundle.total_hint_bytes(), bundle.total_hint_bytes());
}

#[test]
fn encode_is_deterministic() {
    // Sorting the group-id iterators inside `encode_hints` must
    // produce byte-identical output no matter the HashMap insertion
    // order — otherwise cache files would churn on every write
    // and cross-client reproduction tests would fail.
    let info = sample_info();
    let key = CacheKey::from_db_info([0u8; 16], 0, &info);
    let mut a = HintBundle::new();
    a.main_index.insert(3, vec![1, 2]);
    a.main_index.insert(0, vec![5, 6]);
    a.main_index.insert(1, vec![7]);
    let mut b = HintBundle::new();
    b.main_index.insert(1, vec![7]);
    b.main_index.insert(3, vec![1, 2]);
    b.main_index.insert(0, vec![5, 6]);
    assert_eq!(encode_hints(&key, &a), encode_hints(&key, &b));
}

#[test]
fn decode_rejects_bad_magic() {
    let info = sample_info();
    let key = CacheKey::from_db_info([0u8; 16], 0, &info);
    let mut blob = encode_hints(&key, &HintBundle::new());
    blob[0] = b'X';
    let err = decode_hints(&blob, None).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

#[test]
fn decode_rejects_bad_format_version() {
    let info = sample_info();
    let key = CacheKey::from_db_info([0u8; 16], 0, &info);
    let mut blob = encode_hints(&key, &HintBundle::new());
    blob[4] = 0xFE;
    blob[5] = 0xFF;
    let err = decode_hints(&blob, None).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

#[test]
fn decode_rejects_bad_schema_hash() {
    let info = sample_info();
    let key = CacheKey::from_db_info([0u8; 16], 0, &info);
    let mut blob = encode_hints(&key, &HintBundle::new());
    // Flip one bit in the schema hash (bytes 6..38).
    blob[6] ^= 0x01;
    let err = decode_hints(&blob, None).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

#[test]
fn decode_rejects_wrong_fingerprint() {
    let info = sample_info();
    let key = CacheKey::from_db_info([0u8; 16], 0, &info);
    let blob = encode_hints(&key, &HintBundle::new());
    let mut wrong = key.fingerprint();
    wrong[0] ^= 0xAA;
    let err = decode_hints(&blob, Some(&wrong)).unwrap_err();
    assert!(matches!(err, PirError::InvalidState(_)));
}

#[test]
fn decode_rejects_truncated_body() {
    let info = sample_info();
    let key = CacheKey::from_db_info([0u8; 16], 0, &info);
    let mut bundle = HintBundle::new();
    bundle.main_index.insert(0, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let mut blob = encode_hints(&key, &bundle);
    blob.truncate(blob.len() - 3);
    let err = decode_hints(&blob, None).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

#[test]
fn decode_rejects_too_small_buffer() {
    let tiny = [0u8; 10];
    let err = decode_hints(&tiny, None).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)));
}

#[test]
fn filename_is_stable_and_unique() {
    let info1 = sample_info();
    let mut info2 = sample_info();
    info2.height += 1;
    let k1 = CacheKey::from_db_info([0u8; 16], 0, &info1);
    let k2 = CacheKey::from_db_info([0u8; 16], 0, &info2);
    assert_eq!(k1.filename(), k1.filename());
    assert_ne!(k1.filename(), k2.filename());
    assert!(k1.filename().ends_with(".hints"));
    // 16-byte fingerprint → 32 hex chars, plus ".hints".
    assert_eq!(k1.filename().len(), 32 + ".hints".len());
}

#[test]
fn resolve_cache_dir_from_prefers_override() {
    let p = resolve_cache_dir_from(Some("/tmp/override"), Some("/xdg"), Some("/home/u")).unwrap();
    assert_eq!(p, PathBuf::from("/tmp/override"));
}

#[test]
fn resolve_cache_dir_from_falls_back_to_xdg() {
    let p = resolve_cache_dir_from(None, Some("/xdg"), Some("/home/u")).unwrap();
    assert_eq!(p, PathBuf::from("/xdg/pir-sdk/hints"));
}

#[test]
fn resolve_cache_dir_from_falls_back_to_home() {
    let p = resolve_cache_dir_from(None, None, Some("/home/u")).unwrap();
    assert_eq!(p, PathBuf::from("/home/u/.cache/pir-sdk/hints"));
}

#[test]
fn resolve_cache_dir_from_returns_none_when_empty() {
    assert!(resolve_cache_dir_from(None, None, None).is_none());
    // Empty strings must not fool the resolver into joining from ""
    assert!(resolve_cache_dir_from(Some(""), Some(""), Some("")).is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn write_and_read_cache_file_round_trip() {
    let tmp = std::env::temp_dir().join(format!(
        "pir-sdk-hint-cache-test-{}-{}",
        std::process::id(),
        pir_core::merkle::sha256(b"round-trip")[0]
    ));
    let path = tmp.join("a").join("b").join("test.hints");

    let payload = b"hello hints".to_vec();
    write_cache_file(&path, &payload).unwrap();
    let got = read_cache_file(&path).unwrap().unwrap();
    assert_eq!(got, payload);

    // Re-write should overwrite, not append.
    let payload2 = b"second".to_vec();
    write_cache_file(&path, &payload2).unwrap();
    let got2 = read_cache_file(&path).unwrap().unwrap();
    assert_eq!(got2, payload2);

    // Cold-cache path.
    let missing = tmp.join("does-not-exist.hints");
    assert!(read_cache_file(&missing).unwrap().is_none());

    // Cleanup.
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cache_key_256_depends_on_trailing_16_bytes() {
    let info = sample_info();
    let k1 = CacheKey::from_db_info_256([0x42; 32], 3, &info);
    let mut key2 = [0x42; 32];
    key2[31] ^= 1;
    let k2 = CacheKey::from_db_info_256(key2, 3, &info);
    assert_ne!(k1.fingerprint(), k2.fingerprint());
    assert_ne!(k1.filename(), k2.filename());

    let bundle = HintBundle::new();
    let blob = encode_hints(&k1, &bundle);
    let decoded = decode_hints(&blob, Some(&k1.fingerprint())).unwrap();
    assert_eq!(decoded.key.prp_backend, 3);
    assert!(decode_hints(&blob, Some(&k2.fingerprint())).is_err());
}
