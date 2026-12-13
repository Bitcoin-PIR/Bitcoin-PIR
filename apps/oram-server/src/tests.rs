#![cfg(test)]
use super::*;

mod direct_oram_tests {
    use super::*;
    use crate::oram::*;
    use bitcoinpir_oram::{
        circuit_meta_page_bytes, circuit_payload_page_bytes, CircuitOram, CircuitOramState,
        CircuitStoreAuthState, DirectChunkPackedBlockReader, DirectIndexPackedBlockReader,
        DirectLevel, DirectTableInfo, DirectTableMetadata, FilePageStore, OramParams, PageStore,
        TieredMerklePageStore, DIRECT_CHUNK_RECORD_SIZE, DIRECT_INDEX_INPUT_RECORD_V3_SIZE,
    };

    static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_suffix() -> String {
        let n = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!(
            "{}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            n,
        )
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("unified_dos_{}_{}", tag, temp_suffix()));
        p
    }

    struct DirectLookupFixture {
        found_sh: [u8; SCRIPT_HASH_LEN],
        whale_sh: [u8; SCRIPT_HASH_LEN],
        missing_sh: [u8; SCRIPT_HASH_LEN],
        chunks: Vec<Vec<u8>>,
    }

    fn direct_chunk_record(txid_byte: u8, vout: u32, amount: u64) -> Vec<u8> {
        let mut raw = pir_core::codec::serialize_utxo_data(&[pir_core::codec::UtxoEntry {
            txid: [txid_byte; 32],
            vout,
            amount,
        }]);
        assert!(raw.len() <= DIRECT_CHUNK_RECORD_SIZE);
        raw.resize(DIRECT_CHUNK_RECORD_SIZE, 0);
        raw
    }

    #[test]
    fn direct_oram_response_padding_fills_public_chunk_budget() {
        let access_budget = 8usize;
        let slots = 3usize;
        let hash_fns = 2usize;
        let actual_chunk_bytes = DIRECT_CHUNK_RECORD_SIZE;

        assert_eq!(
            direct_oram_response_padding_bytes(access_budget, slots, hash_fns, actual_chunk_bytes)
                .unwrap(),
            DIRECT_CHUNK_RECORD_SIZE,
        );
        assert!(direct_oram_response_padding_bytes(
            access_budget,
            slots,
            hash_fns,
            3 * DIRECT_CHUNK_RECORD_SIZE,
        )
        .is_err());
    }

    fn write_direct_lookup_files(db_dir: &std::path::Path) -> DirectLookupFixture {
        std::fs::create_dir_all(db_dir).unwrap();

        let found_sh = [0x51u8; SCRIPT_HASH_LEN];
        let whale_sh = [0x52u8; SCRIPT_HASH_LEN];
        let missing_sh = [0x53u8; SCRIPT_HASH_LEN];

        let mut index_bytes = Vec::new();
        index_bytes.extend_from_slice(&found_sh);
        index_bytes.extend_from_slice(&3u32.to_le_bytes());
        index_bytes.push(2);
        index_bytes.extend_from_slice(&whale_sh);
        index_bytes.extend_from_slice(&1u32.to_le_bytes());
        index_bytes.push(0);
        assert_eq!(index_bytes.len(), 2 * DIRECT_INDEX_INPUT_RECORD_V3_SIZE);

        let chunks = vec![
            vec![0u8; DIRECT_CHUNK_RECORD_SIZE],
            vec![0u8; DIRECT_CHUNK_RECORD_SIZE],
            vec![0u8; DIRECT_CHUNK_RECORD_SIZE],
            direct_chunk_record(0xA1, 1, 42),
            direct_chunk_record(0xB2, 2, 77),
            vec![0u8; DIRECT_CHUNK_RECORD_SIZE],
        ];
        let mut chunk_bytes = Vec::new();
        for chunk in &chunks {
            chunk_bytes.extend_from_slice(chunk);
        }

        std::fs::write(db_dir.join("utxo_chunks_index_nodust.bin"), index_bytes).unwrap();
        std::fs::write(db_dir.join("utxo_chunks_nodust.bin"), chunk_bytes).unwrap();

        DirectLookupFixture {
            found_sh,
            whale_sh,
            missing_sh,
            chunks,
        }
    }

    fn build_test_direct_oram_image(
        db_dir: &std::path::Path,
        oram_dir: &std::path::Path,
        level: DirectLevel,
        pack: usize,
    ) {
        match level {
            DirectLevel::Index => {
                let info = DirectTableInfo::from_index_file_v3(
                    db_dir.join("utxo_chunks_index_nodust.bin"),
                    4,
                    2,
                    0.20,
                    0x6469_7265_6374_0001,
                )
                .unwrap();
                let source = DirectIndexPackedBlockReader::build(info, pack).unwrap();
                let metadata = source.metadata().clone();
                build_test_direct_oram_from_source(oram_dir, level, metadata, source);
            }
            DirectLevel::Chunk => {
                let info =
                    DirectTableInfo::from_chunks_file_v3(db_dir.join("utxo_chunks_nodust.bin"))
                        .unwrap();
                let source = DirectChunkPackedBlockReader::open(info, pack).unwrap();
                let metadata = source.metadata().clone();
                build_test_direct_oram_from_source(oram_dir, level, metadata, source);
            }
        }
    }

    fn build_test_direct_oram_from_source<S: bitcoinpir_oram::TrustedBlockSource>(
        oram_dir: &std::path::Path,
        level: DirectLevel,
        metadata: DirectTableMetadata,
        source: S,
    ) {
        let params = OramParams::with_leaves(
            source.logical_blocks(),
            source.block_size(),
            source.logical_blocks().max(2).next_power_of_two(),
        )
        .unwrap()
        .with_bucket_size(2)
        .unwrap()
        .with_stash_capacity(128)
        .unwrap();
        let paths = DirectOramPaths::new(oram_dir, level);
        let meta_store = FilePageStore::open(
            &paths.meta_image,
            params.bucket_count(),
            circuit_meta_page_bytes(params.bucket_size),
        )
        .unwrap();
        let payload_store = FilePageStore::open(
            &paths.payload_image,
            params.bucket_count(),
            circuit_payload_page_bytes(params.bucket_size, params.block_size),
        )
        .unwrap();
        let mut oram = CircuitOram::build_trusted_from_source(
            params,
            meta_store,
            payload_store,
            source,
            [5; 32],
        )
        .unwrap();
        oram.flush().unwrap();
        oram.snapshot().save_atomic(&paths.state).unwrap();
        metadata.save(&paths.metadata).unwrap();
    }

    fn build_test_direct_oram_auth_store(
        oram_dir: &std::path::Path,
        level: DirectLevel,
        trusted_levels: usize,
    ) {
        let paths = DirectOramPaths::new(oram_dir, level);
        let state = CircuitOramState::load(&paths.state).unwrap();
        let params = state.params.clone();
        let hash_page_size = 4096usize;
        let meta_store = FilePageStore::open(
            &paths.meta_image,
            params.bucket_count(),
            circuit_meta_page_bytes(params.bucket_size),
        )
        .unwrap();
        let payload_store = FilePageStore::open(
            &paths.payload_image,
            params.bucket_count(),
            circuit_payload_page_bytes(params.bucket_size, params.block_size),
        )
        .unwrap();
        let meta_hash_store = FilePageStore::open(
            &paths.meta_hash_image,
            tiered_hash_pages(params.bucket_count(), hash_page_size, trusted_levels).unwrap(),
            hash_page_size,
        )
        .unwrap();
        let payload_hash_store = FilePageStore::open(
            &paths.payload_hash_image,
            tiered_hash_pages(params.bucket_count(), hash_page_size, trusted_levels).unwrap(),
            hash_page_size,
        )
        .unwrap();
        let mut meta = TieredMerklePageStore::build(
            meta_store,
            meta_hash_store,
            direct_auth_store_id(level, CircuitAuthStoreKind::Meta),
            trusted_levels,
        )
        .unwrap();
        let mut payload = TieredMerklePageStore::build(
            payload_store,
            payload_hash_store,
            direct_auth_store_id(level, CircuitAuthStoreKind::Payload),
            trusted_levels,
        )
        .unwrap();
        PageStore::flush(&mut meta).unwrap();
        PageStore::flush(&mut payload).unwrap();
        CircuitStoreAuthState::new(meta.trusted_state(), payload.trusted_state())
            .save_atomic(&paths.auth_state)
            .unwrap();
    }

    #[test]
    fn direct_oram_lookup_reads_direct_entries_without_pbc() {
        let db_dir = temp_dir("direct_lookup_db");
        let oram_dir = temp_dir("direct_lookup_img");
        std::fs::create_dir_all(&oram_dir).unwrap();
        let fixture = write_direct_lookup_files(&db_dir);

        let pack = 2usize;
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Index, pack);
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Chunk, pack);

        let tables =
            DirectOramTables::open(&oram_dir, 2, 8, false, None, None, 0, false, true).unwrap();
        let got = direct_native_lookup_batch(
            &tables,
            &[fixture.found_sh, fixture.missing_sh, fixture.whale_sh],
        )
        .unwrap();

        let mut expected_payload = Vec::new();
        expected_payload.extend_from_slice(&fixture.chunks[3]);
        expected_payload.extend_from_slice(&fixture.chunks[4]);

        assert_eq!(got.len(), 3);
        assert!(got[0].found);
        assert!(!got[0].whale);
        assert_eq!(got[0].start_chunk_id, Some(3));
        assert_eq!(got[0].num_chunks, 2);
        assert_eq!(got[0].raw_chunk_data, expected_payload);

        assert!(!got[1].found);
        assert!(!got[1].whale);
        assert_eq!(got[1].raw_chunk_data.len(), 0);

        assert!(got[2].found);
        assert!(got[2].whale);
        assert_eq!(got[2].start_chunk_id, Some(1));
        assert_eq!(got[2].num_chunks, 0);
        assert_eq!(got[2].raw_chunk_data.len(), 0);

        std::fs::remove_dir_all(&db_dir).ok();
        std::fs::remove_dir_all(&oram_dir).ok();
    }

    #[test]
    fn direct_oram_opens_controller_state_and_metadata_from_trusted_directory() {
        let db_dir = temp_dir("direct_lookup_trusted_db");
        let oram_dir = temp_dir("direct_lookup_trusted_img");
        let trusted_state_dir = temp_dir("direct_lookup_trusted_state");
        std::fs::create_dir_all(&oram_dir).unwrap();
        std::fs::create_dir_all(&trusted_state_dir).unwrap();
        let fixture = write_direct_lookup_files(&db_dir);

        let pack = 2usize;
        for level in [DirectLevel::Index, DirectLevel::Chunk] {
            build_test_direct_oram_image(&db_dir, &oram_dir, level, pack);
            let disk_paths = DirectOramPaths::new(&oram_dir, level);
            let trusted_paths =
                DirectOramPaths::new_with_trusted_state(&oram_dir, Some(&trusted_state_dir), level);
            std::fs::rename(&disk_paths.state, &trusted_paths.state).unwrap();
            std::fs::rename(&disk_paths.metadata, &trusted_paths.metadata).unwrap();
        }

        let tables = DirectOramTables::open_with_trusted_state(
            &oram_dir,
            Some(&trusted_state_dir),
            2,
            8,
            false,
            None,
            None,
            0,
            false,
            true,
        )
        .unwrap();
        let got = direct_native_lookup_batch(&tables, &[fixture.found_sh]).unwrap();
        assert!(got[0].found);
        assert!(trusted_state_dir.join("direct-index.state").exists());
        assert!(trusted_state_dir.join("direct-chunk.state").exists());
        assert!(!oram_dir.join("direct-index.state").exists());
        assert!(!oram_dir.join("direct-chunk.state").exists());

        std::fs::remove_dir_all(&db_dir).ok();
        std::fs::remove_dir_all(&oram_dir).ok();
        std::fs::remove_dir_all(&trusted_state_dir).ok();
    }

    #[test]
    fn direct_oram_lookup_spends_dummy_index_reads_for_empty_slots() {
        let db_dir = temp_dir("direct_lookup_padded_db");
        let oram_dir = temp_dir("direct_lookup_padded_img");
        std::fs::create_dir_all(&oram_dir).unwrap();
        let fixture = write_direct_lookup_files(&db_dir);

        let pack = 2usize;
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Index, pack);
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Chunk, pack);

        let tables =
            DirectOramTables::open(&oram_dir, 2, 8, false, None, None, 0, false, true).unwrap();
        let got = tables
            .lookup_batch(
                &[fixture.found_sh, [0u8; SCRIPT_HASH_LEN], fixture.missing_sh],
                &[true, false, true],
            )
            .unwrap();

        let mut expected_payload = Vec::new();
        expected_payload.extend_from_slice(&fixture.chunks[3]);
        expected_payload.extend_from_slice(&fixture.chunks[4]);

        assert_eq!(got.len(), 3);
        assert!(got[0].found);
        assert_eq!(got[0].raw_chunk_data, expected_payload);
        assert!(!got[1].found);
        assert_eq!(got[1].num_chunks, 0);
        assert_eq!(got[1].raw_chunk_data.len(), 0);
        assert!(!got[2].found);

        std::fs::remove_dir_all(&db_dir).ok();
        std::fs::remove_dir_all(&oram_dir).ok();
    }

    #[test]
    fn direct_oram_same_db_requests_serialize_complete_state_commits() {
        use std::sync::{mpsc, Arc};
        use std::time::Duration;

        let db_dir = temp_dir("direct_lookup_serial_db");
        let oram_dir = temp_dir("direct_lookup_serial_img");
        std::fs::create_dir_all(&oram_dir).unwrap();
        let fixture = write_direct_lookup_files(&db_dir);

        let pack = 2usize;
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Index, pack);
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Chunk, pack);
        build_test_direct_oram_auth_store(&oram_dir, DirectLevel::Index, 2);
        build_test_direct_oram_auth_store(&oram_dir, DirectLevel::Chunk, 2);

        let tables = Arc::new(
            DirectOramTables::open(&oram_dir, 2, 8, false, None, None, 0, true, true).unwrap(),
        );

        // Hold the per-DB transaction gate while both workers reach the
        // production lookup entrypoint. Neither request may complete until
        // the gate is released; afterwards both must commit cleanly in turn.
        let gate = tables.request_transaction.lock().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let mut workers = Vec::new();
        for _ in 0..2 {
            let tables = Arc::clone(&tables);
            let ready_tx = ready_tx.clone();
            let done_tx = done_tx.clone();
            let script_hash = fixture.found_sh;
            workers.push(std::thread::spawn(move || {
                ready_tx.send(()).unwrap();
                done_tx
                    .send(tables.lookup_batch(&[script_hash], &[true]))
                    .unwrap();
            }));
        }
        drop(ready_tx);
        drop(done_tx);
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));

        drop(gate);
        for _ in 0..2 {
            let got = done_rx
                .recv_timeout(Duration::from_secs(15))
                .expect("serialized direct ORAM request did not finish")
                .expect("serialized direct ORAM request failed");
            assert_eq!(got.len(), 1);
            assert!(got[0].found);
        }
        for worker in workers {
            worker.join().unwrap();
        }

        tables.index.check_not_poisoned().unwrap();
        tables.chunk.check_not_poisoned().unwrap();
        for name in [
            "direct-index.state.tmp",
            "direct-index.auth.state.tmp",
            "direct-chunk.state.tmp",
            "direct-chunk.auth.state.tmp",
        ] {
            assert!(
                !oram_dir.join(name).exists(),
                "serialized save left temporary file {name}"
            );
        }

        // Reopening validates that state and authenticated roots were saved as
        // one coherent sequence, not merely that neither worker saw ENOENT.
        drop(tables);
        let reopened =
            DirectOramTables::open(&oram_dir, 2, 8, false, None, None, 0, true, true).unwrap();
        let got = reopened.lookup_batch(&[fixture.found_sh], &[true]).unwrap();
        assert!(got[0].found);

        std::fs::remove_dir_all(&db_dir).ok();
        std::fs::remove_dir_all(&oram_dir).ok();
    }

    #[test]
    fn direct_oram_different_databases_keep_independent_transaction_gates() {
        use std::sync::{mpsc, Arc};
        use std::time::Duration;

        let db_dir = temp_dir("direct_lookup_parallel_db");
        let oram_dir_0 = temp_dir("direct_lookup_parallel_img_0");
        let oram_dir_1 = temp_dir("direct_lookup_parallel_img_1");
        let fixture = write_direct_lookup_files(&db_dir);

        let pack = 2usize;
        for oram_dir in [&oram_dir_0, &oram_dir_1] {
            std::fs::create_dir_all(oram_dir).unwrap();
            build_test_direct_oram_image(&db_dir, oram_dir, DirectLevel::Index, pack);
            build_test_direct_oram_image(&db_dir, oram_dir, DirectLevel::Chunk, pack);
        }

        let db0 =
            DirectOramTables::open(&oram_dir_0, 2, 8, false, None, None, 0, false, true).unwrap();
        let db1 = Arc::new(
            DirectOramTables::open(&oram_dir_1, 2, 8, false, None, None, 0, false, true).unwrap(),
        );

        let db0_gate = db0.request_transaction.lock().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let worker_db1 = Arc::clone(&db1);
        let script_hash = fixture.found_sh;
        let worker = std::thread::spawn(move || {
            done_tx
                .send(worker_db1.lookup_batch(&[script_hash], &[true]))
                .unwrap();
        });

        let got = done_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("DB1 request was incorrectly blocked by DB0 transaction")
            .expect("DB1 request failed while DB0 transaction was held");
        assert!(got[0].found);
        worker.join().unwrap();
        drop(db0_gate);

        std::fs::remove_dir_all(&db_dir).ok();
        std::fs::remove_dir_all(&oram_dir_0).ok();
        std::fs::remove_dir_all(&oram_dir_1).ok();
    }

    #[test]
    fn direct_oram_lookup_rejects_when_index_reads_exceed_budget() {
        let db_dir = temp_dir("direct_lookup_db");
        let oram_dir = temp_dir("direct_lookup_img");
        std::fs::create_dir_all(&oram_dir).unwrap();
        let fixture = write_direct_lookup_files(&db_dir);

        let pack = 2usize;
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Index, pack);
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Chunk, pack);

        let tables =
            DirectOramTables::open(&oram_dir, 2, 1, false, None, None, 0, false, true).unwrap();
        let err = direct_native_lookup_batch(&tables, &[fixture.found_sh]).unwrap_err();
        assert!(err.contains("access budget 1 too small"));

        std::fs::remove_dir_all(&db_dir).ok();
        std::fs::remove_dir_all(&oram_dir).ok();
    }

    #[test]
    fn direct_oram_lookup_rejects_when_chunk_demand_exceeds_remaining_budget() {
        let db_dir = temp_dir("direct_lookup_db");
        let oram_dir = temp_dir("direct_lookup_img");
        std::fs::create_dir_all(&oram_dir).unwrap();
        let fixture = write_direct_lookup_files(&db_dir);

        let pack = 2usize;
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Index, pack);
        build_test_direct_oram_image(&db_dir, &oram_dir, DirectLevel::Chunk, pack);

        let tables =
            DirectOramTables::open(&oram_dir, 2, 3, false, None, None, 0, false, true).unwrap();
        let err = direct_native_lookup_batch(&tables, &[fixture.found_sh]).unwrap_err();
        assert!(err.contains("chunk demand 2 exceeds remaining access budget 1"));

        std::fs::remove_dir_all(&db_dir).ok();
        std::fs::remove_dir_all(&oram_dir).ok();
    }
}

mod oram_only_tests {
    use super::*;
    use pir_core::cuckoo::HeaderAnchor;
    use pir_core::seeds::{DeltaSeeds, SnapshotSeeds};
    use pir_db_attest::{BuildEvidence, BuildKind, EvidenceMode, OnionQueryLayoutV2};
    use std::path::Path;

    /// The published proof of the production DB V3 snapshot.
    const SNAPSHOT: &str = "mainnet-976083-7680-v3";

    /// Lay a committed proof out the way `load_database_proof_bundle` reads
    /// it (the web copy flattens `server-db/MANIFEST.toml`).
    fn proof_dir(name: &str) -> tempfile::TempDir {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../web/public/proofs/oram-source")
            .join(name);
        let dir = tempfile::tempdir().unwrap();
        for file in [
            "build-evidence.bin",
            "root-bundle-payload.bin",
            "build-evidence.sev-snp-report.bin",
            "database.manifest.sha256",
            "all-artifacts.manifest.sha256",
        ] {
            std::fs::copy(source.join(file), dir.path().join(file)).unwrap();
        }
        std::fs::create_dir(dir.path().join("server-db")).unwrap();
        std::fs::copy(
            source.join("server-db-MANIFEST.toml"),
            dir.path().join("server-db/MANIFEST.toml"),
        )
        .unwrap();
        dir
    }

    fn descriptor(db_type: DatabaseType, base_height: u32, height: u32) -> DatabaseDescriptor {
        DatabaseDescriptor {
            name: "test".into(),
            db_type,
            base_height,
            height,
            index_params: INDEX_PARAMS,
            chunk_params: CHUNK_PARAMS,
        }
    }

    /// A `server-db` manifest with a `[direct_oram]` section of the given
    /// version and script-key width.
    fn manifest(direct_version: u32, key_len: u64) -> String {
        format!(
            "[manifest]\nversion = 1\n\n[direct_oram]\nversion = {direct_version}\n\
             script_hash_len = {key_len}\n\
             index_sha256 = \"{}\"\nindex_bytes = {}\nindex_records = 2\n\
             chunk_sha256 = \"{}\"\nchunk_bytes = 120\nchunk_records = 3\n\
             index_slots_per_bin = 4\nindex_hash_fns = 2\n\
             index_load_factor_ppb = 950000000\nindex_seed = 7\n\n[files]\n",
            "11".repeat(32),
            2 * (key_len + 5),
            "22".repeat(32),
        )
    }

    /// A delta proof directory 976083 → 977000 with version 3 evidence that
    /// binds `manifest`. `load_oram_only_database_v1` reads the evidence
    /// and the manifest; clients verify the rest of a proof.
    fn delta_proof_dir(manifest: &str) -> tempfile::TempDir {
        let layout = OnionQueryLayoutV2::v3(1_000, 965, 4_792, 7_680);
        let evidence = BuildEvidence {
            version: pir_db_attest::EVIDENCE_VERSION_V3,
            builder_git_commit: "abc123".into(),
            builder_binary_sha256: [1; 32],
            tee_platform: "sev-snp".into(),
            tee_image_measurement: Vec::new(),
            core_version: "Bitcoin Core v31.0.0".into(),
            snapshot_sha256: [2; 32],
            snapshot_bytes: 42,
            network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
            build_kind: BuildKind::Delta,
            from_anchor: pir_db_attest::ChainAnchor {
                block_hash: [3; 32],
                height: 976_083,
            },
            anchor: pir_db_attest::ChainAnchor {
                block_hash: [4; 32],
                height: 977_000,
            },
            utxo_muhash: [5; 32],
            dust_threshold_sats: 576,
            max_utxos_per_spk: 100,
            params_hash: [6; 32],
            index_bins_per_table: 53_282,
            chunk_bins_per_table: 112_332,
            onion_entry_size: 7_680,
            bucket_super_root: [7; 32],
            onion_super_root: [8; 32],
            root_bundle_payload_sha256: [9; 32],
            signed_root_bundle_sha256: None,
            database_manifest_sha256: [10; 32],
            all_artifacts_manifest_sha256: [11; 32],
            server_db_manifest_sha256: pir_core::merkle::sha256(manifest.as_bytes()),
            evidence_mode: EvidenceMode::FullBuild,
            predecessor_evidence_sha256: None,
            predecessor_report_sha256: None,
            onion_layout_v2: Some(layout),
        };
        let dir = tempfile::tempdir().unwrap();
        let write =
            |name: &str, bytes: &[u8]| std::fs::write(dir.path().join(name), bytes).unwrap();
        write("build-evidence.bin", &evidence.encode().unwrap());
        write("root-bundle-payload.bin", b"payload");
        write("build-evidence.sev-snp-report.bin", b"report");
        write("database.manifest.sha256", b"database\n");
        write("all-artifacts.manifest.sha256", b"all\n");
        std::fs::create_dir(dir.path().join("server-db")).unwrap();
        write("server-db/MANIFEST.toml", manifest.as_bytes());
        dir
    }

    #[test]
    fn oram_only_databases_take_geometry_anchor_and_manifest_from_the_evidence() {
        let snapshot = proof_dir(SNAPSHOT);
        let db = load_oram_only_database_v1(
            0,
            snapshot.path(),
            descriptor(DatabaseType::Full, 0, 976_083),
        )
        .unwrap();
        assert_eq!(
            hex::encode(db.manifest_root.unwrap()),
            "2aadf73fe60032881ccd286426638e9caf8ba1061f63401a6b63589326f9f26c"
        );
        let direct = db.manifest.as_ref().unwrap().direct_oram.as_ref().unwrap();
        assert_eq!((direct.version, direct.script_hash_len), (2, 32));
        assert_eq!(
            (db.index.bins_per_table, db.chunk.bins_per_table),
            (577_384, 1_085_476)
        );
        let Some(HeaderAnchor::Snapshot(anchor)) = db.index.anchor else {
            panic!("snapshot anchor expected");
        };
        assert_eq!(anchor.block_height, 976_083);
        let seeds = SnapshotSeeds::derive_v3(&anchor);
        assert_eq!(
            (
                db.index.master_seed,
                db.index.tag_seed,
                db.chunk.master_seed
            ),
            (seeds.index_master, seeds.index_tag, seeds.chunk_master)
        );
        assert!(db.db_proof_v2.is_some());
        assert!(db.index.try_group_bytes(0).is_none());

        let delta = delta_proof_dir(&manifest(2, 32));
        let db = load_oram_only_database_v1(
            1,
            delta.path(),
            descriptor(DatabaseType::Delta, 976_083, 977_000),
        )
        .unwrap();
        assert_eq!(
            db.manifest_root.unwrap(),
            pir_core::merkle::sha256(manifest(2, 32).as_bytes())
        );
        assert_eq!(
            (db.index.bins_per_table, db.chunk.bins_per_table),
            (53_282, 112_332)
        );
        let Some(HeaderAnchor::Delta(anchor)) = db.chunk.anchor else {
            panic!("delta anchor expected");
        };
        assert_eq!(
            (anchor.from.block_height, anchor.to.block_height),
            (976_083, 977_000)
        );
        assert_eq!(
            (anchor.from.block_hash, anchor.to.block_hash),
            ([3; 32], [4; 32])
        );
        let seeds = DeltaSeeds::derive_v3(&anchor);
        assert_eq!(db.chunk.master_seed, seeds.chunk_master);
        assert_eq!(
            (db.index.master_seed, db.index.tag_seed),
            (seeds.index_master, seeds.index_tag)
        );
    }

    #[test]
    fn oram_only_refuses_a_configuration_the_evidence_does_not_describe() {
        let snapshot = proof_dir(SNAPSHOT);
        for wrong in [
            descriptor(DatabaseType::Full, 0, 976_082),
            descriptor(DatabaseType::Delta, 948_454, 976_083),
        ] {
            let Err(error) = load_oram_only_database_v1(0, snapshot.path(), wrong) else {
                panic!("a configuration the evidence does not describe was accepted");
            };
            assert!(error.contains("does not match"), "{error}");
        }
        let delta = delta_proof_dir(&manifest(2, 32));
        for wrong in [
            descriptor(DatabaseType::Delta, 976_082, 977_000),
            descriptor(DatabaseType::Delta, 976_083, 977_001),
            descriptor(DatabaseType::Full, 0, 977_000),
        ] {
            let Err(error) = load_oram_only_database_v1(1, delta.path(), wrong) else {
                panic!("a configuration the evidence does not describe was accepted");
            };
            assert!(error.contains("does not match"), "{error}");
        }
        let tampered = proof_dir(SNAPSHOT);
        let manifest = tampered.path().join("server-db/MANIFEST.toml");
        let mut bytes = std::fs::read(&manifest).unwrap();
        bytes.push(b'\n');
        std::fs::write(&manifest, bytes).unwrap();
        let Err(error) = load_oram_only_database_v1(
            0,
            tampered.path(),
            descriptor(DatabaseType::Full, 0, 976_083),
        ) else {
            panic!("a manifest the evidence does not bind was accepted");
        };
        assert!(error.contains("the build evidence binds"), "{error}");
    }

    /// A database with 20-byte script keys is not loaded: evidence of
    /// version 1 or 2, or a `[direct_oram]` section of version 1 or with
    /// 20-byte keys under version 3 evidence. The error names the database.
    #[test]
    fn oram_only_refuses_a_database_that_is_not_db_v3() {
        let delta = || descriptor(DatabaseType::Delta, 976_083, 977_000);
        let refused = |dir: &tempfile::TempDir| -> String {
            match load_oram_only_database_v1(1, dir.path(), delta()) {
                Ok(_) => panic!("a database that is not DB V3 was loaded"),
                Err(error) => {
                    assert!(error.starts_with("[DB:test]"), "{error}");
                    error
                }
            }
        };

        // Evidence whose version field (its first two bytes) is 2.
        let version_2 = delta_proof_dir(&manifest(1, 20));
        let evidence = version_2.path().join("build-evidence.bin");
        let mut bytes = std::fs::read(&evidence).unwrap();
        assert_eq!(bytes[..2], [3, 0]);
        bytes[0] = 2;
        std::fs::write(&evidence, &bytes).unwrap();
        let error = refused(&version_2);
        assert!(
            error.contains("is build evidence version 2, not version 3 (DB V3)"),
            "{error}"
        );
        // The same as version 1, which ends 15 bytes earlier.
        bytes[0] = 1;
        bytes.truncate(bytes.len() - 15);
        std::fs::write(&evidence, bytes).unwrap();
        let error = refused(&version_2);
        assert!(
            error.contains("is build evidence version 1, not version 3 (DB V3)"),
            "{error}"
        );

        for (direct_version, key_len, expected) in [
            (1, 20, "unsupported direct_oram version 1"),
            (1, 32, "unsupported direct_oram version 1"),
            (2, 20, "unsupported script_hash_len 20"),
        ] {
            let dir = delta_proof_dir(&manifest(direct_version, key_len));
            let error = refused(&dir);
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn oram_only_servers_attest_the_tagged_root_of_each_manifest() {
        let snapshot = proof_dir(SNAPSHOT);
        let db = load_oram_only_database_v1(
            0,
            snapshot.path(),
            descriptor(DatabaseType::Full, 0, 976_083),
        )
        .unwrap();
        let root = db.manifest_root.unwrap();
        let databases = [db];
        assert_eq!(
            front::attested_manifest_roots(&databases, false),
            vec![root]
        );
        assert_eq!(
            front::attested_manifest_roots(&databases, true),
            vec![pir_core::attest::oram_only_manifest_root(&root)]
        );
    }

    /// Collects the WebSocket messages a handler writes.
    #[derive(Default)]
    struct Outbox(Vec<Vec<u8>>);

    impl futures_util::Sink<Message> for Outbox {
        type Error = tokio_tungstenite::tungstenite::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            mut self: std::pin::Pin<&mut Self>,
            item: Message,
        ) -> Result<(), Self::Error> {
            self.0.push(item.into_data());
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// What the server writes for `request`: the shared front first, then
    /// the Direct ORAM engine, as the connection loop runs them.
    async fn answer(server: &Arc<OramServerData>, request: &[u8], encrypted: bool) -> String {
        let mut outbox = Outbox::default();
        let mut session = None;
        let mut gas = pir_server_common::credit_gate::GasBalanceV1::new();
        let frame = Frame {
            payload: request,
            sink: &mut outbox,
            channel_session: &mut session,
            request_was_encrypted: encrypted,
            role_name: "primary",
            client_id: 1,
            peer: "127.0.0.1:1".parse().unwrap(),
            gas_balance: &mut gas,
            client_supports_chunks: false,
            free_pool: None,
        };
        if let Some(frame) = front::handle_shared(server, frame).await {
            Arc::clone(server).handle(frame).await;
        }
        assert_eq!(outbox.0.len(), 1, "one response message");
        match Response::decode(&outbox.0[0][4..]).unwrap() {
            Response::Error(message) => message,
            other => panic!("unexpected {other:?}"),
        }
    }

    /// A Direct ORAM lookup of 20-byte script keys (`0x60`) and the other
    /// removed requests are answered as any variant byte no request has.
    #[tokio::test]
    async fn removed_requests_get_the_unknown_request_error() {
        let snapshot = proof_dir(SNAPSHOT);
        let db = load_oram_only_database_v1(
            0,
            snapshot.path(),
            descriptor(DatabaseType::Full, 0, 976_083),
        )
        .unwrap();
        let args = pir_server_common::cli::parse_args_from(vec![
            "oram_server".into(),
            "--serve-queries".into(),
        ]);
        let keypair = pir_runtime_core::channel::ChannelKeypair::generate();
        let (state, identity) =
            front::build_server_state(&args, vec![db], keypair.public_bytes(), true);
        let front = Front::new(&args, state, identity, keypair, &[], &BTreeMap::new(), true).await;
        let server = Arc::new(OramServerData {
            front,
            direct_oram: HashMap::new(),
        });
        let unsupported =
            |variant: u8| format!("unsupported request 0x{variant:02x} for primary role");

        assert_eq!(answer(&server, &[0x99], true).await, unsupported(0x99));

        // One 20-byte script key of database 0.
        let mut old_lookup = vec![0x60u8, 0, 1, 0];
        old_lookup.extend_from_slice(&[7u8; 20]);
        for encrypted in [false, true] {
            assert_eq!(
                answer(&server, &old_lookup, encrypted).await,
                unsupported(0x60)
            );
            assert_eq!(answer(&server, &[0x60], encrypted).await, unsupported(0x60));
        }
        for request in [
            &[0x02u8][..],
            &[0x0a, 0],
            &[0x53, 0, 0, 0],
            &[0x55, 0, 0, 0],
        ] {
            assert!(!serve::is_query_bearing_variant(request[0]));
            assert_eq!(
                answer(&server, request, true).await,
                unsupported(request[0])
            );
        }

        // The lookup of 32-byte script keys is the request of this server:
        // refused in cleartext, and answered inside the channel (here by
        // saying that no Direct ORAM image is open).
        let mut lookup = vec![0x61u8, 0, 1, 0];
        lookup.extend_from_slice(&[7u8; 32]);
        assert_eq!(
            answer(&server, &lookup, false).await,
            "REQ_ORAM_LOOKUP must be sent inside the encrypted channel"
        );
        assert_eq!(
            answer(&server, &lookup, true).await,
            "Direct ORAM not configured for db_id 0; start with --direct-oram-db 0=<dir>"
        );
        // 20-byte keys under that variant do not decode.
        old_lookup[0] = 0x61;
        assert_eq!(
            answer(&server, &old_lookup, true).await,
            "ORAM lookup decode error: truncated ORAM scripthash list"
        );
    }
}
