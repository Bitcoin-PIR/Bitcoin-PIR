use super::*;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn test_binding(fingerprint: u8) -> PoolFileBinding {
    PoolFileBinding {
        fingerprint: [fingerprint; 32],
        bound_db_id: 0,
        prp_backend: remote::PRP_HMR12,
        index_groups: 2,
        chunk_groups: 1,
        index_bins: 8,
        chunk_bins: 6,
        index_entry_size: 4,
        chunk_entry_size: 5,
    }
}

fn test_hint_frame(group: usize, bins: usize, entry_size: usize) -> Vec<u8> {
    let (n, t, m, len) = expected_hint_frame_len(bins, entry_size).unwrap();
    let mut frame = Vec::with_capacity(len);
    frame.extend_from_slice(&((len - 4) as u32).to_le_bytes());
    frame.push(RESP_HARMONY_HINTS);
    frame.push(group as u8);
    frame.extend_from_slice(&n.to_le_bytes());
    frame.extend_from_slice(&t.to_le_bytes());
    frame.extend_from_slice(&m.to_le_bytes());
    frame.resize(len, group as u8);
    frame
}

fn test_entry(binding: &PoolFileBinding, prp_key: [u8; 16]) -> PoolEntry {
    PoolEntry {
        prp_key,
        prp_key_256: None,
        prp_backend: binding.prp_backend,
        index_frames: (0..binding.index_groups)
            .map(|group| test_hint_frame(group, binding.index_bins, binding.index_entry_size))
            .collect(),
        chunk_frames: (0..binding.chunk_groups)
            .map(|group| test_hint_frame(group, binding.chunk_bins, binding.chunk_entry_size))
            .collect(),
        key_preamble: build_key_preamble(binding.prp_backend, binding.total_groups(), &prp_key),
        persisted_path: None,
    }
}

fn test_entry_256(binding: &PoolFileBinding, prp_key_256: [u8; 32]) -> PoolEntry {
    let mut prp_key = [0u8; 16];
    prp_key.copy_from_slice(&prp_key_256[..16]);
    PoolEntry {
        prp_key,
        prp_key_256: Some(prp_key_256),
        prp_backend: binding.prp_backend,
        index_frames: (0..binding.index_groups)
            .map(|group| test_hint_frame(group, binding.index_bins, binding.index_entry_size))
            .collect(),
        chunk_frames: (0..binding.chunk_groups)
            .map(|group| test_hint_frame(group, binding.chunk_bins, binding.chunk_entry_size))
            .collect(),
        key_preamble: build_key_preamble_v3(
            binding.prp_backend,
            binding.total_groups(),
            &prp_key_256,
        ),
        persisted_path: None,
    }
}

fn test_pool(entries: Vec<PoolEntry>) -> HintPool {
    let prp_backend = entries
        .first()
        .map_or(remote::PRP_HMR12, |entry| entry.prp_backend);
    HintPool {
        prp_backend,
        entries: Arc::new(Mutex::new(entries.into())),
        shutdown: Arc::new(AtomicBool::new(true)),
        generator: None,
    }
}

fn test_mapped_subtable(
    params: pir_core::params::TableParams,
) -> pir_runtime_core::table::MappedSubTable {
    let mmap = memmap2::MmapOptions::new()
        .len(1)
        .map_anon()
        .unwrap()
        .make_read_only()
        .unwrap();
    pir_runtime_core::table::MappedSubTable {
        mmap: Arc::new(mmap),
        params,
        schema_version: 2,
        bins_per_table: 0,
        table_byte_size: 0,
        data_offset: 0,
        tag_seed: 0,
        master_seed: 0,
        anchor: None,
    }
}

#[test]
fn persisted_entry_round_trips_through_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let binding = test_binding(0x11);
    assert!(open_pool_directory(dir.path(), &binding, 4)
        .unwrap()
        .is_empty());
    let entry = test_entry(&binding, [0x42; 16]);
    let path = persist_pool_entry(dir.path(), &binding, &entry).unwrap();

    let loaded = open_pool_directory(dir.path(), &binding, 4).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].prp_key, entry.prp_key);
    assert_eq!(loaded[0].index_frames, entry.index_frames);
    assert_eq!(loaded[0].chunk_frames, entry.chunk_frames);
    assert_eq!(loaded[0].key_preamble, entry.key_preamble);
    assert_eq!(loaded[0].persisted_path.as_deref(), Some(path.as_path()));
}

// Earlier releases only load owner-only, single-link files from a 0700
// directory, so a rollback keeps these.
#[cfg(unix)]
#[test]
fn pool_directory_and_files_are_owner_only() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("pool");
    let binding = test_binding(0x12);
    open_pool_directory(&dir, &binding, 1).unwrap();
    let path = persist_pool_entry(&dir, &binding, &test_entry(&binding, [1; 16])).unwrap();

    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&dir.join(BINDING_MARKER_FILE)), 0o600);
    assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 1);
}

#[test]
fn take_removes_the_file_so_each_entry_is_served_once() {
    let dir = tempfile::tempdir().unwrap();
    let binding = test_binding(0x13);
    open_pool_directory(dir.path(), &binding, 1).unwrap();
    let path = persist_pool_entry(dir.path(), &binding, &test_entry(&binding, [2; 16])).unwrap();

    // Two processes sharing the directory both load the entry.
    let first = test_pool(open_pool_directory(dir.path(), &binding, 1).unwrap());
    let second = test_pool(open_pool_directory(dir.path(), &binding, 1).unwrap());
    assert_eq!(first.try_take().unwrap().prp_key, [2; 16]);
    assert!(!path.exists());
    assert!(second.try_take().is_none());

    // A memory-only entry has no file to remove.
    let memory = test_pool(vec![test_entry(&binding, [3; 16])]);
    assert!(memory.try_take().is_some());
    assert!(memory.try_take().is_none());
}

#[test]
fn files_for_another_database_or_backend_are_removed_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let original = test_binding(0x14);
    open_pool_directory(dir.path(), &original, 1).unwrap();
    let path = persist_pool_entry(dir.path(), &original, &test_entry(&original, [4; 16])).unwrap();

    // A new database rewrites the marker; the old file fails its
    // fingerprint check.
    let rotated = test_binding(0x15);
    assert!(open_pool_directory(dir.path(), &rotated, 1)
        .unwrap()
        .is_empty());
    assert!(!path.exists());
    assert_eq!(
        std::fs::read(dir.path().join(BINDING_MARKER_FILE)).unwrap(),
        rotated.marker_bytes().unwrap()
    );
}

#[test]
fn corrupt_files_and_interrupted_writes_are_removed_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let binding = test_binding(0x16);
    open_pool_directory(dir.path(), &binding, 1).unwrap();
    let path = persist_pool_entry(dir.path(), &binding, &test_entry(&binding, [5; 16])).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    file.write_all(&[0xff]).unwrap();
    let tmp = dir
        .path()
        .join(format!("pool_{}{TMP_MARKER}123", "06".repeat(16)));
    std::fs::write(&tmp, b"partial").unwrap();

    assert!(open_pool_directory(dir.path(), &binding, 1)
        .unwrap()
        .is_empty());
    assert!(!path.exists());
    assert!(!tmp.exists());
}

#[test]
fn generator_owns_mmaps_and_drop_joins_before_releasing_them() {
    let index_params = pir_core::params::INDEX_PARAMS.clone();
    let chunk_params = pir_core::params::CHUNK_PARAMS.clone();
    let db = MappedDatabase {
        descriptor: pir_runtime_core::table::DatabaseDescriptor {
            name: "hint-worker-lifetime".to_owned(),
            db_type: pir_runtime_core::table::DatabaseType::Full,
            base_height: 0,
            height: 0,
            index_params: index_params.clone(),
            chunk_params: chunk_params.clone(),
        },
        index: test_mapped_subtable(index_params),
        chunk: test_mapped_subtable(chunk_params),
        bucket_merkle_index_siblings: Vec::new(),
        bucket_merkle_chunk_siblings: Vec::new(),
        bucket_merkle_tree_tops: None,
        bucket_merkle_roots: None,
        bucket_merkle_root: None,
        manifest_root: None,
        manifest: None,
        db_proof: None,
        db_proof_v2: None,
    };
    let index_owner = Arc::clone(&db.index.mmap);
    let chunk_owner = Arc::clone(&db.chunk.mmap);
    let pool = HintPool::new(
        HintPoolConfig {
            pool_size: 0,
            prp_backend: remote::PRP_HMR12,
            pool_dir: None,
        },
        0,
        &db,
    )
    .unwrap();

    assert_eq!(Arc::strong_count(&index_owner), 3);
    drop(db);
    assert_eq!(Arc::strong_count(&index_owner), 2);
    drop(pool);
    assert_eq!(Arc::strong_count(&index_owner), 1);
    assert_eq!(Arc::strong_count(&chunk_owner), 1);
}

#[test]
fn generation_timing_window_reports_aggregates_on_the_interval_only() {
    let start = Instant::now();
    let mut window = GenerationTimingWindow::new(3, Duration::from_secs(60), start);
    assert_eq!(window.due(start), None);
    window.record(Duration::from_secs(10));
    window.record(Duration::from_secs(14));
    assert_eq!(window.due(start + Duration::from_secs(59)), None);
    assert_eq!(
        window.due(start + Duration::from_secs(60)).unwrap(),
        "[hint-pool db=3] last 60s: generated=2 wall_mean_s=12.0 wall_max_s=14.0"
    );
    // The window resets: an idle interval reports zero, not the old numbers.
    assert_eq!(
        window.due(start + Duration::from_secs(120)).unwrap(),
        "[hint-pool db=3] last 60s: generated=0 wall_mean_s=0.0 wall_max_s=0.0"
    );
}

#[cfg(not(feature = "fastprp"))]
#[test]
fn no_fastprp_build_defaults_to_hmr12() {
    assert_eq!(default_prp_backend(), remote::PRP_HMR12);
    assert!(validate_prp_backend(remote::PRP_FASTPRP).is_err());
    assert!(validate_prp_backend(remote::PRP_FASTPRP_256).is_err());
}

#[test]
fn persisted_v3_aes256_entry_round_trips_and_validates_32_byte_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut binding = test_binding(0x27);
    binding.prp_backend = remote::PRP_HMR12_256;

    assert!(open_pool_directory(dir.path(), &binding, 4)
        .unwrap()
        .is_empty());
    let key256 = [0x9du8; 32];
    let entry = test_entry_256(&binding, key256);
    assert_eq!(entry.key_preamble.len(), 4 + 36);
    assert_eq!(entry.key_preamble[4], RESP_HARMONY_HINTS_KEY_V3);

    let path = persist_pool_entry(dir.path(), &binding, &entry).unwrap();
    assert!(path
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .ends_with(&format!("{}.hints", "9d".repeat(32))));

    let loaded = open_pool_directory(dir.path(), &binding, 4).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].prp_key_256, Some(key256));
    assert_eq!(loaded[0].key_preamble, entry.key_preamble);
}
