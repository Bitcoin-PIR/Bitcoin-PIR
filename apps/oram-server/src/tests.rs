#![cfg(test)]
use super::*;

mod direct_oram_tests {
    use super::*;
    use crate::oram::*;
    use bitcoinpir_oram::{
        circuit_meta_page_bytes, circuit_payload_page_bytes, CircuitOram, CircuitOramState,
        CircuitStoreAuthState, DirectChunkPackedBlockReader, DirectIndexPackedBlockReader,
        DirectLevel, DirectTableInfo, DirectTableMetadata, FilePageStore, OramParams, PageStore,
        TieredMerklePageStore, DIRECT_CHUNK_RECORD_SIZE, DIRECT_INDEX_INPUT_RECORD_SIZE,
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
        found_sh: [u8; pir_core::params::SCRIPT_HASH_SIZE],
        whale_sh: [u8; pir_core::params::SCRIPT_HASH_SIZE],
        missing_sh: [u8; pir_core::params::SCRIPT_HASH_SIZE],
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

        let found_sh = [0x51u8; pir_core::params::SCRIPT_HASH_SIZE];
        let whale_sh = [0x52u8; pir_core::params::SCRIPT_HASH_SIZE];
        let missing_sh = [0x53u8; pir_core::params::SCRIPT_HASH_SIZE];

        let mut index_bytes = Vec::new();
        index_bytes.extend_from_slice(&found_sh);
        index_bytes.extend_from_slice(&3u32.to_le_bytes());
        index_bytes.push(2);
        index_bytes.extend_from_slice(&whale_sh);
        index_bytes.extend_from_slice(&1u32.to_le_bytes());
        index_bytes.push(0);
        assert_eq!(index_bytes.len(), 2 * DIRECT_INDEX_INPUT_RECORD_SIZE);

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
                let info = DirectTableInfo::from_index_file(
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
                let info = DirectTableInfo::from_chunks_file(db_dir.join("utxo_chunks_nodust.bin"))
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
                &[
                    fixture.found_sh,
                    [0u8; pir_core::params::SCRIPT_HASH_SIZE],
                    fixture.missing_sh,
                ],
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
    use std::path::Path;

    /// The evidence version fixes the DB schema; a manifest whose
    /// `[direct_oram]` key width belongs to the other schema is refused.
    #[test]
    fn direct_manifest_key_width_must_match_the_schema() {
        use crate::oram::check_direct_key_width;
        check_direct_key_width(20, 2).unwrap();
        check_direct_key_width(32, 3).unwrap();
        for (key_len, schema) in [(32, 2), (20, 3), (20, 4), (32, 1)] {
            assert!(check_direct_key_width(key_len, schema).is_err());
        }
    }

    /// Lay a committed V2 proof out the way `load_database_proof_bundle`
    /// reads it (the web copy flattens `server-db/MANIFEST.toml`).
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

    #[test]
    fn oram_only_databases_take_geometry_anchor_and_manifest_from_the_v2_evidence() {
        let snapshot = proof_dir("mainnet-948454-v2");
        let db = load_oram_only_database_v1(
            0,
            snapshot.path(),
            descriptor(DatabaseType::Full, 0, 948_454),
        )
        .unwrap();
        assert_eq!(
            hex::encode(db.manifest_root.unwrap()),
            "91421138ba94e44665bef2617af296b1c1847dea13c4df29b565012d1e0b74a6"
        );
        assert!(db.manifest.as_ref().unwrap().direct_oram.is_some());
        assert_eq!(
            (db.index.bins_per_table, db.chunk.bins_per_table),
            (567_558, 1_066_928)
        );
        let Some(HeaderAnchor::Snapshot(anchor)) = db.index.anchor else {
            panic!("snapshot anchor expected");
        };
        assert_eq!(anchor.block_height, 948_454);
        let seeds = SnapshotSeeds::derive(&anchor);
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

        let delta = proof_dir("delta-940611-948454-v2");
        let db = load_oram_only_database_v1(
            1,
            delta.path(),
            descriptor(DatabaseType::Delta, 940_611, 948_454),
        )
        .unwrap();
        assert_eq!(
            hex::encode(db.manifest_root.unwrap()),
            "047a5b6713bf0df29d9de308fb47ff757243e365a9818cf746f399bea457d00c"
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
            (940_611, 948_454)
        );
        let seeds = DeltaSeeds::derive(&anchor);
        assert_eq!(db.chunk.master_seed, seeds.chunk_master);
    }

    #[test]
    fn oram_only_refuses_a_configuration_the_evidence_does_not_describe() {
        let snapshot = proof_dir("mainnet-948454-v2");
        for wrong in [
            descriptor(DatabaseType::Full, 0, 948_453),
            descriptor(DatabaseType::Delta, 940_611, 948_454),
        ] {
            let Err(error) = load_oram_only_database_v1(0, snapshot.path(), wrong) else {
                panic!("a configuration the evidence does not describe was accepted");
            };
            assert!(error.contains("does not match"), "{error}");
        }
        let tampered = proof_dir("mainnet-948454-v2");
        let manifest = tampered.path().join("server-db/MANIFEST.toml");
        let mut bytes = std::fs::read(&manifest).unwrap();
        bytes.push(b'\n');
        std::fs::write(&manifest, bytes).unwrap();
        let Err(error) = load_oram_only_database_v1(
            0,
            tampered.path(),
            descriptor(DatabaseType::Full, 0, 948_454),
        ) else {
            panic!("a manifest the evidence does not bind was accepted");
        };
        assert!(error.contains("the build evidence binds"), "{error}");
    }

    #[test]
    fn oram_only_servers_attest_the_tagged_root_of_each_manifest() {
        let snapshot = proof_dir("mainnet-948454-v2");
        let db = load_oram_only_database_v1(
            0,
            snapshot.path(),
            descriptor(DatabaseType::Full, 0, 948_454),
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
}
