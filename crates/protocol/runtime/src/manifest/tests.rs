use super::*;

fn write_files(dir: &Path, files: &[(&str, &[u8])]) {
    for (name, content) in files {
        let p = dir.join(name);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }
}

fn write_manifest_for(dir: &Path, files: &[(&str, &[u8])]) {
    let mut s = String::from(
        "[manifest]\nversion = 1\ngenerated_at = \"2026-01-01T00:00:00Z\"\n\n[files]\n",
    );
    let mut sorted: Vec<_> = files.iter().collect();
    sorted.sort_by_key(|(n, _)| *n);
    for (name, content) in sorted {
        s.push_str(&format!(
            "\"{}\" = \"{}\"\n",
            name,
            hex_encode(&sha256(content))
        ));
    }
    fs::write(dir.join(MANIFEST_FILENAME), s).unwrap();
}

#[test]
fn no_manifest_returns_none() {
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &[("a.bin", b"hello")]);
    let r = DbManifest::load_and_verify(dir.path()).unwrap();
    assert!(r.is_none());
}

#[test]
fn happy_path_returns_root_matching_manifest_sha256() {
    let dir = tempfile::tempdir().unwrap();
    let files: &[(&str, &[u8])] = &[("a.bin", b"hello"), ("sub/b.bin", b"world")];
    write_files(dir.path(), files);
    write_manifest_for(dir.path(), files);

    let (m, root) = DbManifest::load_and_verify(dir.path())
        .unwrap()
        .expect("Some");
    assert_eq!(m.files.len(), 2);
    let raw = fs::read(dir.path().join(MANIFEST_FILENAME)).unwrap();
    assert_eq!(root, sha256(&raw));
}

#[test]
fn streamed_hash_of_multi_buffer_file_matches_manifest() {
    // 2.5 MiB spans three 1 MiB read buffers, the last one partial.
    let content: Vec<u8> = (0..(5u32 << 19)).map(|i| (i % 251) as u8).collect();
    let dir = tempfile::tempdir().unwrap();
    let files: &[(&str, &[u8])] = &[("onion_shared_ntt.bin", &content)];
    write_files(dir.path(), files);
    write_manifest_for(dir.path(), files);

    assert_eq!(
        sha256_file(&dir.path().join("onion_shared_ntt.bin")).unwrap(),
        sha256(&content)
    );
    assert!(DbManifest::load_and_verify(dir.path()).unwrap().is_some());
}

#[test]
fn root_changes_when_listed_file_changes() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    write_files(dir1.path(), &[("a.bin", b"hello")]);
    write_manifest_for(dir1.path(), &[("a.bin", b"hello")]);
    write_files(dir2.path(), &[("a.bin", b"hello world")]);
    write_manifest_for(dir2.path(), &[("a.bin", b"hello world")]);
    let r1 = DbManifest::load_and_verify(dir1.path()).unwrap().unwrap().1;
    let r2 = DbManifest::load_and_verify(dir2.path()).unwrap().unwrap().1;
    assert_ne!(r1, r2);
}

#[test]
fn detects_hash_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &[("a.bin", b"hello")]);
    // Manifest claims a different content.
    write_manifest_for(dir.path(), &[("a.bin", b"BOGUS")]);
    let err = DbManifest::load_and_verify(dir.path()).unwrap_err();
    assert!(
        matches!(err, ManifestError::HashMismatch { .. }),
        "got {:?}",
        err
    );
}

#[test]
fn detects_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &[("a.bin", b"hello")]);
    write_manifest_for(
        dir.path(),
        &[("a.bin", b"hello"), ("missing.bin", b"absent")],
    );
    let err = DbManifest::load_and_verify(dir.path()).unwrap_err();
    assert!(
        matches!(err, ManifestError::MissingFile { .. }),
        "got {:?}",
        err
    );
}

#[test]
fn rejects_unsupported_version() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join(MANIFEST_FILENAME),
        "[manifest]\nversion = 99\n[files]\n",
    )
    .unwrap();
    let err = DbManifest::load_and_verify(dir.path()).unwrap_err();
    assert!(
        matches!(err, ManifestError::UnsupportedVersion(99)),
        "got {:?}",
        err
    );
}

#[test]
fn rejects_invalid_hash_hex() {
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &[("a.bin", b"hello")]);
    // Hash field too short
    fs::write(
        dir.path().join(MANIFEST_FILENAME),
        "[manifest]\nversion = 1\n[files]\n\"a.bin\" = \"deadbeef\"\n",
    )
    .unwrap();
    let err = DbManifest::load_and_verify(dir.path()).unwrap_err();
    assert!(
        matches!(err, ManifestError::InvalidHashHex { .. }),
        "got {:?}",
        err
    );
}

#[test]
fn accepts_uppercase_hash_hex() {
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &[("a.bin", b"hello")]);
    let upper = hex_encode(&sha256(b"hello")).to_uppercase();
    fs::write(
        dir.path().join(MANIFEST_FILENAME),
        format!(
            "[manifest]\nversion = 1\n[files]\n\"a.bin\" = \"{}\"\n",
            upper
        ),
    )
    .unwrap();
    DbManifest::load_and_verify(dir.path()).unwrap().unwrap();
}

#[test]
fn nested_directories_are_walked() {
    let dir = tempfile::tempdir().unwrap();
    let files: &[(&str, &[u8])] = &[
        ("top.bin", b"x"),
        ("a/inner.bin", b"y"),
        ("a/b/deep.bin", b"z"),
    ];
    write_files(dir.path(), files);
    write_manifest_for(dir.path(), files);
    DbManifest::load_and_verify(dir.path()).unwrap().unwrap();
}

#[test]
fn cuckoo_all_zero_sentinel_checks_presence_only_while_other_hashes_verify() {
    let zeros = "0".repeat(HASH_SIZE * 2);
    let wrong = "1".repeat(HASH_SIZE * 2);

    // (a) cuckoo with all-zero placeholder passes when present, fails when missing.
    let present = tempfile::tempdir().unwrap();
    write_files(
        present.path(),
        &[
            ("onion_chunk_cuckoo.bin", b"actual data"),
            ("index.bin", b"small index"),
        ],
    );
    let index_line = format!(
        "\"index.bin\" = \"{}\"",
        hex_encode(&sha256(b"small index"))
    );
    let cuckoo_zero = format!("\"onion_chunk_cuckoo.bin\" = \"{zeros}\"");
    fs::write(
        present.path().join(MANIFEST_FILENAME),
        [
            "[manifest]",
            "version = 1",
            "",
            "[files]",
            &cuckoo_zero,
            &index_line,
        ]
        .join("\n"),
    )
    .unwrap();
    assert!(DbManifest::load_and_verify(present.path())
        .unwrap()
        .is_some());

    fs::remove_file(present.path().join("onion_chunk_cuckoo.bin")).unwrap();
    let err = DbManifest::load_and_verify(present.path()).unwrap_err();
    assert!(matches!(err, ManifestError::MissingFile { .. }), "{err:?}");

    // (b) cuckoo with a non-zero wrong hash fails HashMismatch.
    let bad_cuckoo = tempfile::tempdir().unwrap();
    write_files(
        bad_cuckoo.path(),
        &[("onion_chunk_cuckoo.bin", b"actual data")],
    );
    fs::write(
        bad_cuckoo.path().join(MANIFEST_FILENAME),
        format!("[manifest]\nversion = 1\n\n[files]\n\"onion_chunk_cuckoo.bin\" = \"{wrong}\"\n"),
    )
    .unwrap();
    let err = DbManifest::load_and_verify(bad_cuckoo.path()).unwrap_err();
    assert!(matches!(err, ManifestError::HashMismatch { .. }), "{err:?}");

    // (c) non-cuckoo file with an all-zero hash fails HashMismatch.
    let bad_non_cuckoo = tempfile::tempdir().unwrap();
    write_files(bad_non_cuckoo.path(), &[("index.bin", b"small index")]);
    fs::write(
        bad_non_cuckoo.path().join(MANIFEST_FILENAME),
        format!("[manifest]\nversion = 1\n\n[files]\n\"index.bin\" = \"{zeros}\"\n"),
    )
    .unwrap();
    let err = DbManifest::load_and_verify(bad_non_cuckoo.path()).unwrap_err();
    assert!(matches!(err, ManifestError::HashMismatch { .. }), "{err:?}");
}

#[test]
fn hex_encode_roundtrip_via_sha256_known_vector() {
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let h = sha256(b"abc");
    assert_eq!(
        hex_encode(&h),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn direct_oram_section_preserves_exact_u64_binding() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join(MANIFEST_FILENAME),
        format!(
            "[manifest]\nversion = 1\n\n[direct_oram]\nversion = 2\nscript_hash_len = 32\n\
                 index_sha256 = \"{}\"\nindex_bytes = 74\nindex_records = 2\n\
                 chunk_sha256 = \"{}\"\nchunk_bytes = 120\nchunk_records = 3\n\
                 index_slots_per_bin = 4\nindex_hash_fns = 2\n\
                 index_load_factor_ppb = 950000000\nindex_seed = {}\n\n[files]\n",
            "11".repeat(32),
            "22".repeat(32),
            i64::MAX,
        ),
    )
    .unwrap();

    let (manifest, _) = DbManifest::load_and_verify(dir.path()).unwrap().unwrap();
    let binding = manifest.direct_oram.unwrap().validate().unwrap();
    assert_eq!(binding.script_hash_len, 32);
    assert_eq!(binding.index_records, 2);
    assert_eq!(binding.chunk_records, 3);
    assert_eq!(binding.index_seed, i64::MAX as u64);
}

#[test]
fn direct_oram_section_rejects_unknown_fields_and_bad_record_math() {
    let render = |extra: &str, index_bytes: u64| {
        format!(
            "[manifest]\nversion = 1\n\n[direct_oram]\nversion = 2\nscript_hash_len = 32\n\
                 index_sha256 = \"{}\"\nindex_bytes = {index_bytes}\nindex_records = 2\n\
                 chunk_sha256 = \"{}\"\nchunk_bytes = 120\nchunk_records = 3\n\
                 index_slots_per_bin = 4\nindex_hash_fns = 2\n\
                 index_load_factor_ppb = 950000000\nindex_seed = 7\n{extra}\n[files]\n",
            "11".repeat(32),
            "22".repeat(32),
        )
    };

    let unknown = tempfile::tempdir().unwrap();
    fs::write(
        unknown.path().join(MANIFEST_FILENAME),
        render("unexpected = 1", 74),
    )
    .unwrap();
    assert!(matches!(
        DbManifest::load_and_verify(unknown.path()).unwrap_err(),
        ManifestError::InvalidToml { .. }
    ));

    let bad_math = tempfile::tempdir().unwrap();
    // 50 bytes is two 25-byte records, the width of a 20-byte script key.
    fs::write(bad_math.path().join(MANIFEST_FILENAME), render("", 50)).unwrap();
    assert!(matches!(
        DbManifest::load_and_verify(bad_math.path()).unwrap_err(),
        ManifestError::InvalidDirectOram(_)
    ));
}

/// A `[direct_oram]` section of a database with 20-byte script keys:
/// version 1, with or without `script_hash_len = 20`.
#[test]
fn direct_oram_section_of_another_schema_is_refused() {
    let render = |version: u32, key_len: Option<u32>, index_bytes: u64| {
        format!(
            "[manifest]\nversion = 1\n\n[direct_oram]\nversion = {version}\n{}\
             index_sha256 = \"{}\"\nindex_bytes = {index_bytes}\nindex_records = 2\n\
             chunk_sha256 = \"{}\"\nchunk_bytes = 120\nchunk_records = 3\n\
             index_slots_per_bin = 4\nindex_hash_fns = 2\n\
             index_load_factor_ppb = 950000000\nindex_seed = 7\n\n[files]\n",
            key_len.map_or(String::new(), |len| format!("script_hash_len = {len}\n")),
            "11".repeat(32),
            "22".repeat(32),
        )
    };
    let refused = |text: String| -> String {
        match DbManifest::parse(text.as_bytes(), "MANIFEST.toml").unwrap_err() {
            ManifestError::InvalidDirectOram(message) => message,
            other => panic!("unexpected error: {other}"),
        }
    };
    DbManifest::parse(render(2, Some(32), 74).as_bytes(), "MANIFEST.toml").unwrap();

    for text in [
        render(1, None, 50),
        render(1, Some(20), 50),
        render(1, Some(32), 74),
    ] {
        let message = refused(text);
        assert!(
            message.contains("unsupported direct_oram version 1"),
            "{message}"
        );
    }
    for (key_len, shown) in [(None, 0), (Some(20), 20), (Some(33), 33)] {
        let message = refused(render(2, key_len, 74));
        assert!(
            message.contains(&format!("unsupported script_hash_len {shown}")),
            "{message}"
        );
    }
}
