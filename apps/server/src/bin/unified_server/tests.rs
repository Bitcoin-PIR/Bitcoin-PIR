#![cfg(test)]
use super::*;
use runtime::protocol::*;

mod announce_dispatch_tests {
    //! Tests for the REQ_ANNOUNCE response builder used by the
    //! production dispatch loop. The full per-connection match lives
    //! inline in `main` and needs a multi-GB checkpoint to boot, so we
    //! exercise the shared `build_announce_response` seam directly.
    //! Routing (opcode 0x07 reaching this arm rather than the catch-all
    //! "unsupported request" arm) is verified live by the operator-
    //! identity end-to-end check, since it can only be observed against
    //! a running binary.
    use super::*;

    #[test]
    fn announce_response_configured_returns_bundle_verbatim() {
        let bundle = vec![0xDEu8, 0xAD, 0xBE, 0xEF, 0x07];
        match build_announce_response(&Some(bundle.clone())) {
            Response::Announce(b) => assert_eq!(b, bundle),
            other => panic!("expected Announce, got {:?}", other),
        }
    }

    #[test]
    fn announce_response_configured_wire_roundtrips_to_same_bundle() {
        // The arm sends `resp.encode()` on the wire; a client decodes it
        // back to identical bundle bytes — proving the dispatch arm emits
        // a well-formed RESP_ANNOUNCE frame the SDK `announce()` parses.
        let bundle = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let wire = build_announce_response(&Some(bundle.clone())).encode();
        // Wire layout: [u32 LE outer len][RESP_ANNOUNCE][u32 LE blen][bundle];
        // `Response::decode` consumes everything after the outer length.
        match Response::decode(&wire[4..]).expect("decode RESP_ANNOUNCE") {
            Response::Announce(b) => assert_eq!(b, bundle),
            other => panic!("expected Announce after round-trip, got {:?}", other),
        }
    }

    #[test]
    fn announce_response_unconfigured_returns_error() {
        // None (server started without --identity-* flags, or with an
        // inconsistent key/cert pair) must surface as RESP_ERROR carrying
        // the documented "announce not configured" message — the client's
        // `announce()` maps this to PirError::ServerError.
        match build_announce_response(&None) {
            Response::Error(msg) => assert!(
                msg.contains("announce not configured"),
                "unexpected error message: {msg}"
            ),
            other => panic!("expected Error, got {:?}", other),
        }
    }
}

mod harmony_dos_guard_tests {
    //! S4/S5 guards for this binary's inline Harmony handlers. With the release profile's
    //! `panic = 'abort'`, each unguarded path was a single-frame
    //! unauthenticated full-process kill.
    //!
    //! Exercised through the free-function seams
    //! (`harmony_query_response`, `harmony_batch_response`,
    //! `validate_harmony_hints_request`, `compute_hints_for_group`)
    //! because the full `UnifiedServerData` needs a multi-GB
    //! checkpoint to boot — same pattern as `announce_dispatch_tests`.
    use super::*;
    use pir_core::cuckoo::write_header_with_anchor;
    use runtime::table::MappedSubTable;
    use std::io::Write as _;

    /// bins_per_table for the synthetic test DB (mirrors the
    /// pir-runtime-core dos_guard_tests geometry).
    const TEST_BINS: usize = 256;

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

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("unified_dos_{}_{}.bin", tag, temp_suffix()));
        p
    }

    fn write_subtable_file(
        path: &std::path::Path,
        params: &pir_core::params::TableParams,
        bins_per_table: usize,
    ) {
        let bin_size = params.bin_size();
        let mut bytes = write_header_with_anchor(params, bins_per_table, 0, None);
        for g in 0..params.k {
            for bin in 0..bins_per_table {
                let marker = (g as u8) ^ (bin as u8);
                bytes.extend(std::iter::repeat_n(marker, bin_size));
            }
        }
        std::fs::File::create(path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
    }

    /// Write a legacy (anchor-less) cuckoo file with k groups of
    /// TEST_BINS bins, every byte of bin `b` in group `g` set to
    /// `g ^ b`, then mmap it.
    fn make_subtable(tag: &str, params: pir_core::params::TableParams) -> MappedSubTable {
        let path = temp_path(tag);
        write_subtable_file(&path, &params, TEST_BINS);
        let st = MappedSubTable::load(&path, params);
        // mmap keeps the inode alive; unlink immediately so failing
        // tests don't leak temp files.
        std::fs::remove_file(&path).ok();
        st
    }

    /// Synthetic DB with one bucket-Merkle INDEX sibling level so the
    /// sibling branches of `harmony_level_table` are reachable.
    fn make_db() -> MappedDatabase {
        MappedDatabase {
            descriptor: DatabaseDescriptor {
                name: "dos-test".into(),
                db_type: DatabaseType::Full,
                base_height: 0,
                height: 0,
                index_params: INDEX_PARAMS.clone(),
                chunk_params: CHUNK_PARAMS.clone(),
            },
            index: make_subtable("idx", INDEX_PARAMS.clone()),
            chunk: make_subtable("chk", CHUNK_PARAMS.clone()),
            bucket_merkle_index_siblings: vec![make_subtable("isib0", INDEX_PARAMS.clone())],
            bucket_merkle_chunk_siblings: Vec::new(),
            bucket_merkle_tree_tops: None,
            bucket_merkle_roots: None,
            bucket_merkle_root: None,
            manifest_root: None,
            manifest: None,
            db_proof: None,
            db_proof_v2: None,
        }
    }

    fn expect_error(resp: Response, needle: &str) {
        match resp {
            Response::Error(msg) => {
                assert!(msg.contains(needle), "error {:?} missing {:?}", msg, needle)
            }
            other => panic!("expected Error, got {:?}", other),
        }
    }

    #[test]
    fn mmap_table_access_matches_direct_group_slice() {
        let db = make_db();
        let access = MmapCuckooTable::new(&db.chunk, db.chunk.params.bin_size());
        let group_id = 4usize;
        let indices = [0usize, 17, TEST_BINS - 1];

        let mut via_access = Vec::new();
        for idx in indices {
            access.append_entry(group_id, idx, &mut via_access).unwrap();
        }

        let entry_size = db.chunk.params.bin_size();
        let group_bytes = db.chunk.group_bytes(group_id);
        let mut direct = Vec::new();
        for idx in indices {
            let off = idx * entry_size;
            direct.extend_from_slice(&group_bytes[off..off + entry_size]);
        }

        assert_eq!(via_access, direct);
    }

    // ─── S4: wire group_id slices the mmap ──────────────────────────────

    #[test]
    fn batch_query_group_id_out_of_range_returns_error() {
        let db = make_db();
        let q = HarmonyBatchQuery {
            level: 1,
            round_id: 7,
            sub_queries_per_group: 1,
            items: vec![HarmonyBatchItem {
                group_id: 250,
                sub_queries: vec![vec![0]],
            }],
            db_id: 0,
        };
        expect_error(harmony_batch_response(&db, &q), "out of range");
    }

    #[test]
    fn batch_query_unknown_level_returns_error() {
        // Sibling levels that don't exist for this DB (INDEX sib L1,
        // any CHUNK sib) and junk levels all map to a clean error.
        let db = make_db();
        for level in [2u8, 11, 19, 20, 29, 42, 255] {
            let q = HarmonyBatchQuery {
                level,
                round_id: 0,
                sub_queries_per_group: 1,
                items: vec![HarmonyBatchItem {
                    group_id: 0,
                    sub_queries: vec![vec![0]],
                }],
                db_id: 0,
            };
            expect_error(harmony_batch_response(&db, &q), "invalid level");
        }
    }

    // ─── S5: index count drives the pre-allocation ───────────────────────

    #[test]
    fn batch_query_too_many_indices_returns_error() {
        let db = make_db();
        let q = HarmonyBatchQuery {
            level: 0,
            round_id: 0,
            sub_queries_per_group: 1,
            items: vec![HarmonyBatchItem {
                group_id: 0,
                sub_queries: vec![vec![0; TEST_BINS + 1]],
            }],
            db_id: 0,
        };
        expect_error(harmony_batch_response(&db, &q), "too many indices");
    }

    // ─── Happy paths: legitimate traffic is byte-identical ───────────────

    #[test]
    fn batch_query_serves_main_and_sibling_levels_and_zero_fills() {
        let db = make_db();
        // level 10 = INDEX sibling L0 — exists in make_db.
        for level in [0u8, 1, 10] {
            let (sub_table, bin_size, _) = harmony_level_table(&db, level).unwrap();
            assert_eq!(sub_table.bins_per_table, TEST_BINS);
            let q = HarmonyBatchQuery {
                level,
                round_id: 4,
                sub_queries_per_group: 1,
                // One in-range index and one out-of-range *value*
                // (zero-filled — pre-existing wire behavior).
                items: vec![HarmonyBatchItem {
                    group_id: 2,
                    sub_queries: vec![vec![1, TEST_BINS as u32]],
                }],
                db_id: 0,
            };
            match harmony_batch_response(&db, &q) {
                Response::HarmonyBatchResult(r) => {
                    assert_eq!(r.level, level);
                    assert_eq!(r.items.len(), 1);
                    let data = &r.items[0].sub_results[0];
                    assert_eq!(data.len(), 2 * bin_size);
                    assert!(data[..bin_size].iter().all(|&b| b == 2u8 ^ 1u8));
                    assert!(data[bin_size..].iter().all(|&b| b == 0));
                }
                other => panic!(
                    "level {}: expected HarmonyBatchResult, got {:?}",
                    level, other
                ),
            }
        }
    }

    // ─── REQ_HARMONY_HINTS pre-validation + total hint computation ──────

    #[test]
    fn hints_validation_rejects_bad_level_group_and_count() {
        let db = make_db();
        // Unknown levels (11 = INDEX sib L1 doesn't exist, 20 = no
        // CHUNK sibs at all).
        for level in [2u8, 11, 20, 42] {
            assert!(validate_harmony_hints_request(&db, level, &[0]).is_err());
        }
        // group_id ≥ k (k = 75 for INDEX).
        assert!(validate_harmony_hints_request(&db, 0, &[0, 74]).is_ok());
        assert!(validate_harmony_hints_request(&db, 0, &[75]).is_err());
        assert!(validate_harmony_hints_request(&db, 0, &[250]).is_err());
        // More group_ids than groups (duplicate-amplification cap).
        let too_many = vec![0u8; INDEX_PARAMS.k + 1];
        assert!(validate_harmony_hints_request(&db, 0, &too_many).is_err());
        // The full legitimate sweep 0..k is accepted for every level
        // that exists.
        for (level, k) in [
            (0u8, INDEX_PARAMS.k),
            (1, CHUNK_PARAMS.k),
            (10, INDEX_PARAMS.k),
        ] {
            let all: Vec<u8> = (0..k as u8).collect();
            assert!(validate_harmony_hints_request(&db, level, &all).is_ok());
        }
    }

    #[test]
    fn compute_hints_invalid_level_returns_err_not_panic() {
        // Previously `panic!("invalid hint level {}")` inside the rayon
        // pool → abort.
        let db = make_db();
        let key = [7u8; 16];
        let backend = hint_pool::default_prp_backend();
        assert!(compute_hints_for_group(&db, &key, backend, 42, 0).is_err());
        assert!(compute_hints_for_group(&db, &key, backend, 11, 0).is_err());
    }

    #[test]
    fn compute_hints_group_out_of_range_returns_err_not_panic() {
        // Previously sliced the mmap at group 250 of 75 → panic → abort.
        let db = make_db();
        let key = [7u8; 16];
        assert!(
            compute_hints_for_group(&db, &key, hint_pool::default_prp_backend(), 0, 250).is_err()
        );
    }

    #[test]
    fn compute_hints_happy_path_still_serves() {
        let db = make_db();
        let key = [7u8; 16];
        let (group_id, n, t, m, flat) =
            compute_hints_for_group(&db, &key, hint_pool::default_prp_backend(), 0, 3)
                .expect("legitimate hint request must still be served");
        assert_eq!(group_id, 3);
        assert!(n as usize >= TEST_BINS);
        assert!(t > 0 && m > 0);
        assert_eq!(flat.len(), m as usize * db.index.params.bin_size());
    }

    /// A connection that stops taking hint records must not hold the pool
    /// that computes them, and every record must still arrive.
    #[test]
    fn hint_stream_leaves_its_pool_free_while_nobody_reads() {
        let db = Arc::new(make_db());
        let key = [7u8; 16];
        let backend = hint_pool::default_prp_backend();
        let group_ids: Vec<u8> = (0..INDEX_PARAMS.k as u8).collect();
        let pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap(),
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let rt = tokio::runtime::Runtime::new().unwrap();
        {
            let (db, pool, group_ids) = (db.clone(), pool.clone(), group_ids.clone());
            rt.spawn_blocking(move || {
                stream_hints(&db, Some(&pool), &key, backend, 0, &group_ids, &tx)
            });
        }

        // Nobody reads: the stream fills the channel and stops there.
        let deadline = Instant::now() + Duration::from_secs(60);
        while rx.len() < 2 {
            assert!(Instant::now() < deadline, "the hint stream never started");
            std::thread::sleep(Duration::from_millis(1));
        }
        let (ran, has_run) = std::sync::mpsc::channel();
        pool.spawn(move || {
            let _ = ran.send(());
        });
        let pool_was_free = has_run.recv_timeout(Duration::from_secs(10)).is_ok();

        // Reading again lets the stream finish, whatever the pool did.
        let mut records = Vec::new();
        while let Some(record) = rx.blocking_recv() {
            records.push(record);
        }
        assert!(pool_was_free, "the stalled hint stream held its pool");
        records.sort_by_key(|record| record.0);
        let solo: Vec<_> = group_ids
            .iter()
            .map(|&group| compute_hints_for_group(&db, &key, backend, 0, group).unwrap())
            .collect();
        assert_eq!(records, solo);
    }

    #[test]
    fn compute_hints_unsupported_backend_returns_err() {
        let db = make_db();
        let error = compute_hints_for_group(&db, &[7u8; 16], 0xfe, 0, 3).unwrap_err();
        assert!(error.contains("unsupported"));
    }

    #[test]
    fn v2_half_pending_token_rejects_a_different_database_id() {
        assert!(validate_harmony_v2_half_database(0, 0).is_ok());
        assert!(validate_harmony_v2_half_database(7, 7).is_ok());
        let error = validate_harmony_v2_half_database(0, 1).unwrap_err();
        assert!(error.contains("bound to db 0"));
        assert!(error.contains("requested db 1"));
    }

    #[test]
    fn compute_hints_aes256_matches_remote_client_and_rejects_short_key() {
        let db = make_db();
        let key256 = [0x6du8; 32];
        let short_key = [0x6du8; 16];

        assert!(
            compute_hints_for_group(&db, &short_key, harmonypir::remote::PRP_HMR12_256, 0, 0)
                .is_err()
        );

        let mut backends = vec![harmonypir::remote::PrpBackend::Hmr12Aes256];
        #[cfg(feature = "fastprp")]
        backends.push(harmonypir::remote::PrpBackend::FastPrpAes256);

        for backend in backends {
            let (gid, n, t, m, flat) = compute_hints_for_group(&db, &key256, backend as u8, 0, 2)
                .expect("valid 256-bit hint computation");
            assert_eq!(gid, 2);
            let mut client = harmonypir::remote::RemoteClient::new_with_backend(
                db.index.bins_per_table as u32,
                db.index.params.bin_size() as u32,
                0,
                &key256,
                2,
                backend,
            )
            .unwrap();
            assert_eq!(client.padded_n(), n);
            assert_eq!(client.segment_size(), t);
            assert_eq!(client.segment_count(), m);
            client.load_hints(&flat).unwrap();
        }
    }
}

mod cli_informational_tests {
    //! `--help`/`--version` are answered before the parser runs.
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        std::iter::once("unified_server")
            .chain(items.iter().copied())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn help_and_version_are_answered_only_as_the_sole_argument() {
        let help = informational(&argv(&["--help"])).expect("--help");
        assert!(help.contains("--serve-queries"));
        assert_eq!(informational(&argv(&["-h"])), Some(USAGE_V1.to_owned()));
        let version = informational(&argv(&["--version"])).expect("--version");
        assert!(version.starts_with("unified_server "));
        assert!(version.contains(" git_rev=") && version.contains(" binary_sha256="));
        assert_eq!(
            informational(&argv(&["-V"])),
            Some(version_line_v1("unified_server"))
        );
        assert_eq!(informational(&argv(&[])), None);
        assert_eq!(informational(&argv(&["--port", "8091"])), None);
        assert_eq!(informational(&argv(&["--help", "--port"])), None);
    }
}

mod scan_batch_tests {
    //! Concurrent DPF queries on one table share a scan; each must still get
    //! exactly the results of evaluating its own keys alone.
    use crate::scan_batch::ScanBatcher;
    use libdpf::{Dpf, DpfKey};
    use runtime::eval::process_table_group;
    use runtime::table::MappedSubTable;
    use std::sync::Arc;
    use std::time::Duration;

    fn table(bins: usize) -> MappedSubTable {
        let params = pir_core::params::TableParams {
            k: 3,
            ..pir_core::params::CHUNK_PARAMS
        };
        let len = params.k * params.table_byte_size(bins);
        let mut map = memmap2::MmapMut::map_anon(len).unwrap();
        for (i, b) in map.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        MappedSubTable {
            mmap: Arc::new(map.make_read_only().unwrap()),
            table_byte_size: params.table_byte_size(bins),
            params,
            schema_version: 2,
            bins_per_table: bins,
            data_offset: 0,
            tag_seed: 0,
            master_seed: 0,
            anchor: None,
        }
    }

    /// `results[q]` is what evaluating `queries[q]` alone gives.
    fn assert_solo(
        table: &MappedSubTable,
        queries: &[Vec<Vec<DpfKey>>],
        results: &[Vec<Vec<Vec<u8>>>],
    ) {
        assert_eq!(results.len(), queries.len());
        for (keys, groups) in queries.iter().zip(results) {
            assert_eq!(groups.len(), keys.len());
            for (g, (group_keys, accs)) in keys.iter().zip(groups).enumerate() {
                let refs: Vec<&DpfKey> = group_keys.iter().collect();
                let solo = process_table_group(
                    &refs,
                    table.group_bytes(g),
                    table.bins_per_table,
                    table.params.bin_size(),
                )
                .0;
                assert_eq!(accs, &solo);
            }
        }
    }

    #[test]
    fn concurrent_scans_match_solo_evaluation() {
        let table = table(256);
        let batcher = ScanBatcher::default();
        let dpf = Dpf::with_default_key();
        // Queries differ in key count and group count, like real INDEX,
        // CHUNK and sibling batches.
        let queries: Vec<Vec<Vec<DpfKey>>> = (0..6u64)
            .map(|q| {
                (0..(1 + q as usize % 3))
                    .map(|g| {
                        (0..(1 + q % 2))
                            .map(|i| dpf.gen((q * 31 + g as u64 * 7 + i) % 256, 8).0)
                            .collect()
                    })
                    .collect()
            })
            .collect();
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = queries
                .iter()
                .map(|keys| {
                    let (table, batcher) = (&table, &batcher);
                    s.spawn(move || batcher.scan(table, None, keys.clone()).groups)
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_solo(&table, &queries, &results);
    }

    /// Free-lane queries that arrive while a scan of their table is spread
    /// over both threads of the lane's pool. When whole requests ran on that
    /// pool, the thread waiting for the other's part of the scan took the
    /// next request and blocked in it, waiting for the scan underneath.
    #[test]
    fn free_lane_queries_arriving_during_a_scan_all_finish() {
        const BINS: usize = 1 << 16;
        let table = Arc::new(table(BINS));
        let batcher = Arc::new(ScanBatcher::default());
        let pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .unwrap(),
        );
        let dpf = Dpf::with_default_key();
        let key = |i: u64| dpf.gen(i % BINS as u64, 16).0;
        // The first query's groups differ widely in key count, so one pool
        // thread finishes its part of the scan long before the other.
        let mut queries: Vec<Vec<Vec<DpfKey>>> = vec![vec![
            (0..64).map(key).collect(),
            vec![key(1)],
            (0..512).map(key).collect(),
        ]];
        queries.extend((1..16).map(|q| (0..3).map(|g| vec![key(q * 31 + g)]).collect()));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let handles: Vec<_> = queries
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, keys)| {
                let (table, batcher, pool) = (table.clone(), batcher.clone(), pool.clone());
                let handle =
                    rt.spawn_blocking(move || batcher.scan(&table, Some(&pool), keys).groups);
                if i == 0 {
                    // The others arrive once the first scan is under way.
                    std::thread::sleep(Duration::from_millis(30));
                }
                handle
            })
            .collect();
        let results = rt.block_on(async {
            let all = async {
                let mut results = Vec::new();
                for handle in handles {
                    results.push(handle.await.unwrap());
                }
                results
            };
            tokio::time::timeout(Duration::from_secs(60), all).await
        });
        // Dropping the runtime would wait for a deadlocked scan forever.
        rt.shutdown_background();
        assert_solo(
            &table,
            &queries,
            &results.expect("free-lane scans deadlocked"),
        );
    }
}

#[cfg(test)]
mod onion_schema_tests {
    use super::*;
    use pir_core::cuckoo::HeaderAnchor;
    use pir_core::params::{CHUNK_PARAMS, INDEX_PARAMS, INDEX_PARAMS_V3};
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
    use runtime::table::MappedSubTable;

    const ANCHOR: ChainAnchor = ChainAnchor {
        block_hash: [7; 32],
        block_height: 900_000,
    };

    fn seeds(v3: bool) -> SnapshotSeeds {
        if v3 {
            SnapshotSeeds::derive_v3(&ANCHOR)
        } else {
            SnapshotSeeds::derive(&ANCHOR)
        }
    }

    /// The DPF tables of a snapshot database of the given schema.
    fn db_tables(v3: bool) -> (MappedSubTable, MappedSubTable) {
        let seeds = seeds(v3);
        let anchor = HeaderAnchor::Snapshot(ANCHOR);
        let (index_params, schema) = if v3 {
            (INDEX_PARAMS_V3, 3)
        } else {
            (INDEX_PARAMS, 2)
        };
        (
            MappedSubTable::metadata_only_with_schema(
                index_params,
                16,
                seeds.index_master,
                seeds.index_tag,
                anchor,
                schema,
            ),
            MappedSubTable::metadata_only_with_schema(
                CHUNK_PARAMS,
                16,
                seeds.chunk_master,
                0,
                anchor,
                schema,
            ),
        )
    }

    /// Snapshot Onion headers as `gen_2_onion` / `gen_3_onion` write them,
    /// with the magic of one schema and the seeds of one seed domain.
    fn onion_headers(v3_magic: bool, v3_seeds: bool) -> (OnionChunkHeader, OnionIndexMeta) {
        let seeds = seeds(v3_seeds);
        let (marker, slot_size) = if v3_magic {
            (ONION_MAGIC_V3_SNAPSHOT_XOR, 23u32)
        } else {
            (ONION_MAGIC_SNAPSHOT_XOR, 15u32)
        };
        let mut chunk = (ONION_CHUNK_MAGIC ^ marker).to_le_bytes().to_vec();
        for word in [80u32, 6, 16] {
            chunk.extend_from_slice(&word.to_le_bytes()); // k, cuckoo hashes, bins
        }
        chunk.extend_from_slice(&seeds.chunk_master.to_le_bytes());
        chunk.extend_from_slice(&100u32.to_le_bytes()); // packed entries
        assert_eq!(chunk.len(), 32);

        let mut meta = (ONION_INDEX_META_MAGIC ^ marker).to_le_bytes().to_vec();
        for word in [75u32, 2, 3328 / slot_size, 16] {
            meta.extend_from_slice(&word.to_le_bytes()); // k, cuckoo hashes, slots, bins
        }
        meta.extend_from_slice(&seeds.index_master.to_le_bytes());
        meta.extend_from_slice(&seeds.index_tag.to_le_bytes());
        meta.extend_from_slice(&slot_size.to_le_bytes());
        (
            read_onion_chunk_header(&chunk),
            read_onion_index_meta(&meta),
        )
    }

    #[test]
    fn onion_tables_of_the_database_schema_and_seeds_are_accepted() {
        for v3 in [false, true] {
            let (index, chunk) = db_tables(v3);
            let (ch, im) = onion_headers(v3, v3);
            assert_eq!(
                (ch.schema_version, im.schema_version),
                (index.schema_version, index.schema_version)
            );
            assert_onion_matches_db("db", &index, &chunk, &ch, &im);
        }
    }

    /// What a `--schema-v3` build produced while `gen_2_onion` had no schema
    /// switch: V2 magic and `seed/v1` seeds under a V3 database.
    #[test]
    #[should_panic(expected = "another DB schema")]
    fn v2_onion_tables_under_a_v3_database_are_refused() {
        let (index, chunk) = db_tables(true);
        let (ch, im) = onion_headers(false, false);
        assert_onion_matches_db("db", &index, &chunk, &ch, &im);
    }

    #[test]
    #[should_panic(expected = "another DB schema")]
    fn v3_onion_tables_under_a_v2_database_are_refused() {
        let (index, chunk) = db_tables(false);
        let (ch, im) = onion_headers(true, true);
        assert_onion_matches_db("db", &index, &chunk, &ch, &im);
    }

    #[test]
    #[should_panic(expected = "Onion INDEX seeds differ")]
    fn onion_tables_seeded_from_the_other_domain_are_refused() {
        let (index, chunk) = db_tables(true);
        let (ch, im) = onion_headers(true, false);
        assert_onion_matches_db("db", &index, &chunk, &ch, &im);
    }
}

mod onion_merkle_info_tests {
    //! What the info JSON says about a database's OnionPIR Merkle trees, and
    //! what a sibling request gets from a database without sibling tables.
    use super::*;
    use crate::onion::{validate_onion_batch_query_count, OnionPirMerkleInfo};

    fn info(in_bin_levels: usize) -> OnionPirMerkleInfo {
        OnionPirMerkleInfo {
            arity: if in_bin_levels > 0 { 2 } else { 240 },
            in_bin_levels,
            super_root_hex: "ab".repeat(32),
            tree_tops: vec![1, 2, 3],
            index_k: 75,
            index_num_pt: if in_bin_levels > 0 { 0 } else { 19 },
            data_k: if in_bin_levels > 0 { 1 } else { 80 },
            data_num_pt: if in_bin_levels > 0 { 0 } else { 69 },
        }
    }

    #[test]
    fn a_db_v3_database_advertises_in_bin_levels_and_tree_counts() {
        let mut json = String::new();
        UnifiedServerData::append_onionpir_merkle_json(&mut json, "", &info(8));
        assert!(
            json.starts_with(r#"{"arity":2,"super_root":"abab"#),
            "{json}"
        );
        assert!(
            json.ends_with(
                r#""tree_tops_size":3,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}}"#
            ),
            "{json}"
        );

        let mut json = String::new();
        UnifiedServerData::append_onionpir_merkle_json(&mut json, "", &info(0));
        assert!(
            json.ends_with(
                r#""tree_tops_size":3,"index":{"k":75,"num_pt":19},"data":{"k":80,"num_pt":69}}"#
            ),
            "{json}"
        );
        assert!(!json.contains("in_bin_levels"));
    }

    /// A DB V3 worker has no sibling servers: `0x53` / `0x55` get an error.
    #[test]
    fn sibling_queries_are_refused_without_sibling_tables() {
        for level in [10u8, 11] {
            let err = validate_onion_batch_query_count(level, 75, 75, 80, 0, 0).unwrap_err();
            assert!(err.contains("not available"), "{err}");
        }
        assert_eq!(
            validate_onion_batch_query_count(0, 150, 75, 80, 0, 0),
            Ok("index")
        );
        assert_eq!(
            validate_onion_batch_query_count(1, 80, 75, 80, 0, 0),
            Ok("chunk")
        );
    }
}
