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
    use pir_core::params::{CHUNK_PARAMS, INDEX_PARAMS};
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
    use runtime::table::MappedSubTable;

    const ANCHOR: ChainAnchor = ChainAnchor {
        block_hash: [7; 32],
        block_height: 900_000,
    };

    /// Another block at the same height: other seeds.
    const OTHER_ANCHOR: ChainAnchor = ChainAnchor {
        block_hash: [8; 32],
        block_height: 900_000,
    };

    /// The DPF tables of a snapshot database.
    fn db_tables() -> (MappedSubTable, MappedSubTable) {
        let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
        let anchor = HeaderAnchor::Snapshot(ANCHOR);
        (
            MappedSubTable::metadata_only(
                INDEX_PARAMS,
                16,
                seeds.index_master,
                seeds.index_tag,
                anchor,
            ),
            MappedSubTable::metadata_only(CHUNK_PARAMS, 16, seeds.chunk_master, 0, anchor),
        )
    }

    /// Snapshot Onion header bytes as `gen_3_onion` writes them, with the
    /// magic marker `marker` (3 for a DB V3 snapshot) and the seeds of
    /// `anchor`: the CHUNK cuckoo header and the INDEX meta.
    fn onion_header_bytes(marker: u64, anchor: &ChainAnchor) -> (Vec<u8>, Vec<u8>) {
        let seeds = SnapshotSeeds::derive_v3(anchor);
        let marker = marker << 32;
        let mut chunk = (ONION_CHUNK_MAGIC ^ marker).to_le_bytes().to_vec();
        for word in [80u32, 6, 16] {
            chunk.extend_from_slice(&word.to_le_bytes()); // k, cuckoo hashes, bins
        }
        chunk.extend_from_slice(&seeds.chunk_master.to_le_bytes());
        chunk.extend_from_slice(&100u32.to_le_bytes()); // packed entries
        assert_eq!(chunk.len(), 32);

        let slot_size = 15u32;
        let mut meta = (ONION_INDEX_META_MAGIC ^ marker).to_le_bytes().to_vec();
        for word in [75u32, 2, 3328 / slot_size, 16] {
            meta.extend_from_slice(&word.to_le_bytes()); // k, cuckoo hashes, slots, bins
        }
        meta.extend_from_slice(&seeds.index_master.to_le_bytes());
        meta.extend_from_slice(&seeds.index_tag.to_le_bytes());
        meta.extend_from_slice(&slot_size.to_le_bytes());
        (chunk, meta)
    }

    fn onion_headers(anchor: &ChainAnchor) -> (OnionChunkHeader, OnionIndexMeta) {
        let (chunk, meta) = onion_header_bytes(3, anchor);
        (
            read_onion_chunk_header(&chunk, "db").unwrap(),
            read_onion_index_meta(&meta, "db").unwrap(),
        )
    }

    #[test]
    fn onion_tables_with_the_database_seeds_are_accepted() {
        assert_eq!(ONION_MAGIC_V3_SNAPSHOT_XOR, 3 << 32);
        assert_eq!(ONION_MAGIC_V3_DELTA_XOR, 4 << 32);
        let (index, chunk) = db_tables();
        let (ch, im) = onion_headers(&ANCHOR);
        assert_eq!(
            (ch.k_chunk, ch.bins_per_table, ch.num_packed_entries),
            (80, 16, 100)
        );
        // The tables start after the 36-byte header and the 36-byte anchor.
        assert_eq!(ch.data_offset, 36 + 36);
        assert_eq!(
            (im.k, im.bins_per_table, im.slots_per_bin, im.slot_size),
            (75, 16, 221, 15)
        );
        check_onion_matches_db("db", &index, &chunk, &ch, &im).unwrap();

        // A delta header carries a 72-byte anchor.
        let (mut delta, _) = onion_header_bytes(4, &ANCHOR);
        delta.resize(36 + 72, 0);
        assert_eq!(
            read_onion_chunk_header(&delta, "db").unwrap().data_offset,
            36 + 72
        );
    }

    /// Onion tables with the snapshot marker of the schema with 20-byte
    /// script keys.
    #[test]
    fn an_onion_chunk_table_of_another_schema_is_refused() {
        let error = read_onion_chunk_header(&onion_header_bytes(1, &ANCHOR).0, "main")
            .err()
            .unwrap();
        assert!(
            error.starts_with("[OnionPIR:main] Bad onion chunk cuckoo magic: not a DB V3 table"),
            "{error}"
        );
    }

    #[test]
    fn an_onion_index_meta_of_another_schema_is_refused() {
        let error = read_onion_index_meta(&onion_header_bytes(2, &ANCHOR).1, "main")
            .err()
            .unwrap();
        assert!(
            error.starts_with("[OnionPIR:main] Bad onion index meta magic: not a DB V3 table"),
            "{error}"
        );
    }

    #[test]
    fn truncated_onion_headers_are_refused() {
        let (chunk, meta) = onion_header_bytes(3, &ANCHOR);
        let error = read_onion_chunk_header(&chunk[..31], "main").err().unwrap();
        assert_eq!(
            error,
            "[OnionPIR:main] onion chunk cuckoo is 31 bytes, too short for its header"
        );
        let error = read_onion_index_meta(&meta[..43], "main").err().unwrap();
        assert_eq!(
            error,
            "[OnionPIR:main] onion index meta is 43 bytes, too short for its header"
        );
    }

    /// A header without a chain-anchor marker.
    #[test]
    fn an_onion_table_without_an_anchor_marker_is_refused() {
        let error = read_onion_chunk_header(&onion_header_bytes(0, &ANCHOR).0, "main")
            .err()
            .unwrap();
        assert!(
            error.starts_with("[OnionPIR:main] Bad onion chunk cuckoo magic: not a DB V3 table"),
            "{error}"
        );
    }

    #[test]
    fn an_onion_index_all_file_of_another_schema_is_refused() {
        let error = onion_anchor_len(
            ONION_INDEX_ALL_MAGIC ^ (1 << 32),
            ONION_INDEX_ALL_MAGIC,
            "main",
            "onion index-all master",
        )
        .unwrap_err();
        assert!(
            error
                .starts_with("[OnionPIR:main] Bad onion index-all master magic: not a DB V3 table"),
            "{error}"
        );
    }

    #[test]
    fn onion_tables_seeded_from_another_anchor_are_refused() {
        let (index, chunk) = db_tables();
        let (ch, im) = onion_headers(&OTHER_ANCHOR);
        let error = check_onion_matches_db("db", &index, &chunk, &ch, &im).unwrap_err();
        assert_eq!(
            error,
            "[OnionPIR:db] Onion INDEX seeds differ from the database's INDEX seeds"
        );
    }

    #[test]
    fn an_onion_chunk_table_seeded_from_another_anchor_is_refused() {
        let (index, chunk) = db_tables();
        let (_, im) = onion_headers(&ANCHOR);
        let (ch, _) = onion_headers(&OTHER_ANCHOR);
        let error = check_onion_matches_db("db", &index, &chunk, &ch, &im).unwrap_err();
        assert_eq!(
            error,
            "[OnionPIR:db] Onion CHUNK seed differs from the database's CHUNK seed"
        );
    }
}

mod onion_merkle_info_tests {
    //! What the info JSON says about a database's OnionPIR Merkle trees.
    use super::*;
    use crate::onion::OnionPirMerkleInfo;

    #[test]
    fn a_database_advertises_in_bin_levels_and_tree_counts() {
        let info = OnionPirMerkleInfo {
            arity: 2,
            in_bin_levels: 8,
            super_root_hex: "ab".repeat(32),
            tree_tops: vec![1, 2, 3],
            index_k: 75,
            data_k: 1,
        };
        let mut json = String::new();
        UnifiedServerData::append_onionpir_merkle_json(&mut json, "", &info);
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
        assert!(!json.contains("num_pt"));
    }
}

mod db_v3_info_json_pin {
    //! The info JSON `unified_server` answers for a DB V3 database with
    //! OnionPIR and both Merkle schemes, as one literal.
    use super::*;
    use crate::onion::{OnionPirInfo, OnionPirMerkleInfo};
    use pir_core::cuckoo::{write_header_with_anchor_v3, HeaderAnchor};
    use pir_core::params::TableParams;
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};

    const ANCHOR: ChainAnchor = ChainAnchor {
        block_hash: [0x5A; 32],
        block_height: 976_083,
    };

    /// A DB V3 snapshot database directory: INDEX and CHUNK tables of a few
    /// bins, one CHUNK bucket-Merkle sibling level, tree tops and roots.
    fn write_database(dir: &std::path::Path) {
        let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
        let anchor = HeaderAnchor::Snapshot(ANCHOR);
        let table = |name: &str, params: &TableParams, bins: usize, tag_seed: u64| {
            let mut bytes = write_header_with_anchor_v3(params, bins, tag_seed, &anchor);
            bytes.resize(bytes.len() + params.k * params.table_byte_size(bins), 0x11);
            std::fs::write(dir.join(name), bytes).unwrap();
        };
        table(
            "batch_pir_cuckoo.bin",
            &INDEX_PARAMS.with_master_seed(seeds.index_master),
            8,
            seeds.index_tag,
        );
        table(
            "chunk_pir_cuckoo.bin",
            &CHUNK_PARAMS.with_master_seed(seeds.chunk_master),
            16,
            0,
        );
        // [magic][k][slots_per_bin = 1][rows][num_hashes = 0][seed = 0],
        // then `k` tables of `rows` 256-byte rows.
        let mut sibling = (0xBA7C_B000_0000_0000u64 | (1u64 << 40))
            .to_le_bytes()
            .to_vec();
        for word in [CHUNK_PARAMS.k as u32, 1, 2, 0] {
            sibling.extend(word.to_le_bytes());
        }
        sibling.resize(32 + CHUNK_PARAMS.k * 2 * 256, 0x22);
        std::fs::write(dir.join("merkle_bucket_chunk_sib_L0.bin"), sibling).unwrap();
        let groups = INDEX_PARAMS.k + CHUNK_PARAMS.k;
        let roots: Vec<u8> = (0..groups * 32).map(|i| (i / 32) as u8).collect();
        std::fs::write(dir.join("merkle_bucket_tree_tops.bin"), [0x77u8; 640]).unwrap();
        std::fs::write(dir.join("merkle_bucket_roots.bin"), roots).unwrap();
        std::fs::write(dir.join("merkle_bucket_root.bin"), [0x99u8; 32]).unwrap();
    }

    /// The OnionPIR tables of the production DB V3 snapshot 976083.
    fn onion() -> (OnionPirInfo, OnionPirMerkleInfo) {
        let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
        (
            OnionPirInfo {
                total_packed_entries: 1_736_981,
                index_bins_per_table: 9_728,
                chunk_bins_per_table: 37_000,
                index_k: 75,
                chunk_k: 80,
                tag_seed: seeds.index_tag,
                index_slots_per_bin: 494,
                index_slot_size: 15,
                chunk_slot_size: 7_680,
                index_master_seed: seeds.index_master,
                chunk_master_seed: seeds.chunk_master,
                index_ntt_bytes: 11_206_659_668,
                chunk_ntt_bytes: 13_340_016_640,
            },
            OnionPirMerkleInfo {
                arity: 2,
                in_bin_levels: 8,
                super_root_hex: "ab".repeat(32),
                tree_tops: vec![1, 2, 3],
                index_k: 75,
                data_k: 1,
            },
        )
    }

    async fn server() -> UnifiedServerData {
        let dir = tempfile::tempdir().unwrap();
        write_database(dir.path());
        pir_runtime_core::manifest::DbManifest::write_for_dir(dir.path(), "2026-01-01T00:00:00Z")
            .unwrap();
        let db = MappedDatabase::try_load(
            dir.path(),
            DatabaseDescriptor {
                name: "main".into(),
                db_type: DatabaseType::Full,
                base_height: 0,
                height: 976_083,
                index_params: INDEX_PARAMS,
                chunk_params: CHUNK_PARAMS,
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let args = parse_args_from(vec!["unified_server".into()]);
        let keypair = pir_runtime_core::channel::ChannelKeypair::generate();
        let (state, identity) =
            front::build_server_state(&args, vec![db], keypair.public_bytes(), false);
        let (info, merkle) = onion();
        let mut front = front::Front::new(
            &args,
            state,
            identity,
            keypair,
            &[Some(info.geometry())],
            &BTreeMap::new(),
            false,
        )
        .await;
        front.started_at_unix = 1_700_000_000;
        UnifiedServerData {
            front,
            onionpir_txs: vec![None],
            onionpir_infos: vec![Some(info)],
            onionpir_merkle: vec![Some(merkle)],
            dpf_scans: Default::default(),
        }
    }

    #[tokio::test]
    async fn the_info_json_of_a_db_v3_database() {
        let json = server().await.server_info_json();
        let roots: String = (0..155)
            .map(|g| format!("\"{}\"", format!("{g:02x}").repeat(32)))
            .collect::<Vec<_>>()
            .join(",");
        let (index_roots, chunk_roots) = roots.split_at(75 * 67 - 1);
        let expected = EXPECTED
            .replace("@INDEX_ROOTS@", index_roots)
            .replace("@CHUNK_ROOTS@", &chunk_roots[1..]);
        assert_eq!(json, expected);
    }

    /// `@INDEX_ROOTS@` / `@CHUNK_ROOTS@` stand for the 75 and 80 quoted
    /// per-group roots (root `g` is 32 bytes of `g`).
    const EXPECTED: &str = r#"{"index_bins_per_table":8,"chunk_bins_per_table":16,"index_k":75,"chunk_k":80,"tag_seed":"0x44b9646a0dc68049","index_dpf_n":3,"chunk_dpf_n":4,"index_slots_per_bin":4,"index_slot_size":13,"chunk_slots_per_bin":3,"chunk_slot_size":44,"role":"primary","schema_version":3,"script_hash_len":32,"tag_size":8,"onionpir":{"total_packed_entries":1736981,"index_bins_per_table":9728,"chunk_bins_per_table":37000,"tag_seed":"0x44b9646a0dc68049","index_master_seed":"0x4db844a8899d075b","chunk_master_seed":"0x50351c017677d181","index_k":75,"chunk_k":80,"index_slots_per_bin":494,"index_slot_size":15,"chunk_slots_per_bin":1,"chunk_slot_size":7680},"onionpir_merkle":{"arity":2,"super_root":"abababababababababababababababababababababababababababababababab","tree_tops_hash":"039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81","tree_tops_size":3,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}},"merkle_bucket":{"arity":8,"index_levels":[],"chunk_levels":[{"dpf_n":1,"bins_per_table":2}],"index_roots":[@INDEX_ROOTS@],"chunk_roots":[@CHUNK_ROOTS@],"super_root":"9999999999999999999999999999999999999999999999999999999999999999","tree_tops_hash":"9d7aebb2cb7b9f38b45b04923c9f7caa9f3f22719015fade69a181235982e784","tree_tops_size":640},"databases":[{"db_id":0,"has_bucket_merkle":true,"has_onionpir":false,"has_onionpir_merkle":true,"schema_version":3,"script_hash_len":32,"tag_size":8,"index_slot_size":13,"onionpir":{"total_packed_entries":1736981,"index_bins_per_table":9728,"chunk_bins_per_table":37000,"tag_seed":"0x44b9646a0dc68049","index_k":75,"chunk_k":80,"index_slots_per_bin":494,"index_slot_size":15,"chunk_slots_per_bin":1,"chunk_slot_size":7680},"merkle_bucket":{"arity":8,"index_levels":[],"chunk_levels":[{"dpf_n":1,"bins_per_table":2}],"index_roots":[@INDEX_ROOTS@],"chunk_roots":[@CHUNK_ROOTS@],"super_root":"9999999999999999999999999999999999999999999999999999999999999999","tree_tops_hash":"9d7aebb2cb7b9f38b45b04923c9f7caa9f3f22719015fade69a181235982e784","tree_tops_size":640},"onionpir_merkle":{"arity":2,"super_root":"abababababababababababababababababababababababababababababababab","tree_tops_hash":"039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81","tree_tops_size":3,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}}}],"gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"dpf_index_round":0,"dpf_chunk_round":0,"dpf_index_sibling_pass":[],"dpf_chunk_sibling_pass":[0],"tree_tops":5,"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774}}},"credits":{"enabled":false,"required":false,"access":{"dpf":{"mode":"free"},"onion":{"mode":"free"},"oram":{"mode":"free"}},"free_queue_wait_ms":10000},"started_at_unix":1700000000}"#;
}

mod removed_request_tests {
    //! The requests of databases with 20-byte script keys and the OnionPIR
    //! Merkle sibling queries are not requests: the server answers them as
    //! it answers any variant byte no request has.
    use super::*;
    use pir_core::cuckoo::HeaderAnchor;
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
    use pir_server_common::front::{handle_shared, Engines, Frame};
    use runtime::onionpir::OnionPirBatchQuery;
    use runtime::table::MappedSubTable;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio_tungstenite::tungstenite::{Error as WsError, Message};

    /// Collects the WebSocket messages a handler writes.
    #[derive(Default)]
    struct Outbox(Vec<Vec<u8>>);

    impl futures_util::Sink<Message> for Outbox {
        type Error = WsError;

        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), WsError> {
            self.0.push(item.into_data());
            Ok(())
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A server with one database that holds no bins and one (unused)
    /// OnionPIR worker channel, so that the OnionPIR arms are reachable.
    async fn server() -> Arc<UnifiedServerData> {
        let anchor = ChainAnchor {
            block_hash: [7; 32],
            block_height: 976_083,
        };
        let seeds = SnapshotSeeds::derive_v3(&anchor);
        let anchor = HeaderAnchor::Snapshot(anchor);
        let db = MappedDatabase {
            descriptor: DatabaseDescriptor {
                name: "main".into(),
                db_type: DatabaseType::Full,
                base_height: 0,
                height: 976_083,
                index_params: INDEX_PARAMS,
                chunk_params: CHUNK_PARAMS,
            },
            index: MappedSubTable::metadata_only(
                INDEX_PARAMS,
                16,
                seeds.index_master,
                seeds.index_tag,
                anchor,
            ),
            chunk: MappedSubTable::metadata_only(CHUNK_PARAMS, 16, seeds.chunk_master, 0, anchor),
            bucket_merkle_index_siblings: Vec::new(),
            bucket_merkle_chunk_siblings: Vec::new(),
            bucket_merkle_tree_tops: None,
            bucket_merkle_roots: None,
            bucket_merkle_root: None,
            manifest_root: None,
            manifest: None,
            db_proof_v2: None,
        };
        let args = parse_args_from(vec!["unified_server".into(), "--serve-queries".into()]);
        let keypair = pir_runtime_core::channel::ChannelKeypair::generate();
        let (state, identity) =
            front::build_server_state(&args, vec![db], keypair.public_bytes(), false);
        let front = front::Front::new(
            &args,
            state,
            identity,
            keypair,
            &[None],
            &BTreeMap::new(),
            false,
        )
        .await;
        let (onion_tx, _onion_rx) = tokio::sync::mpsc::channel(1);
        Arc::new(UnifiedServerData {
            front,
            onionpir_txs: vec![Some(Arc::new(onion_tx))],
            onionpir_infos: vec![None],
            onionpir_merkle: vec![None],
            dpf_scans: Default::default(),
        })
    }

    /// What the server writes for `request`: the shared front first, then
    /// the engines, as the connection loop runs them.
    async fn answer(server: &Arc<UnifiedServerData>, request: &[u8]) -> Response {
        let mut outbox = Outbox::default();
        let mut session = None;
        let mut gas = credit_gate::GasBalanceV1::new();
        let frame = Frame {
            payload: request,
            sink: &mut outbox,
            channel_session: &mut session,
            request_was_encrypted: false,
            role_name: "primary",
            client_id: 1,
            peer: "127.0.0.1:1".parse().unwrap(),
            gas_balance: &mut gas,
            client_supports_chunks: false,
            free_pool: None,
        };
        if let Some(frame) = handle_shared(server, frame).await {
            Arc::clone(server).handle(frame).await;
        }
        assert_eq!(outbox.0.len(), 1, "one response message");
        Response::decode(&outbox.0[0][4..]).unwrap()
    }

    fn unsupported(variant: u8) -> String {
        format!("unsupported request 0x{variant:02x} for primary role")
    }

    #[tokio::test]
    async fn removed_requests_get_the_unknown_request_error() {
        let server = server().await;
        assert!(server.has_any_onionpir());

        // A variant byte no request has ever had.
        match answer(&server, &[0x99]).await {
            Response::Error(message) => assert_eq!(message, unsupported(0x99)),
            other => panic!("unexpected {other:?}"),
        }

        // The body of an OnionPIR query of one group, as a sibling query
        // was framed.
        let onion_query = OnionPirBatchQuery {
            round_id: 0,
            queries: vec![vec![1, 2, 3]],
            db_id: 0,
        }
        .encode(0x53)[5..]
            .to_vec();
        // A Direct ORAM lookup of one 20-byte script key.
        let mut oram_lookup = vec![0u8, 1, 0];
        oram_lookup.extend_from_slice(&[7u8; 20]);
        let cases: [(u8, &[u8]); 17] = [
            (0x02, &[]),  // catalog
            (0x0a, &[0]), // proof bundle version 1 of database 0
            (0x0a, &[]),  // the same, malformed
            (0x40, &[]),  // retired HarmonyPIR opcodes
            (0x41, &[]),
            (0x42, &[]),
            (0x43, &[]),
            (0x44, &[]),
            (0x46, &[]),
            (0x47, &[]),
            (0x48, &[]),
            (0x49, &[]),
            (0x53, &onion_query), // OnionPIR INDEX Merkle sibling query
            (0x55, &onion_query), // OnionPIR DATA Merkle sibling query
            (0x53, &[]),
            (0x60, &oram_lookup), // Direct ORAM lookup
            (0x60, &[]),
        ];
        for (variant, body) in cases {
            let mut request = vec![variant];
            request.extend_from_slice(body);
            assert!(!serve::is_query_bearing_variant(variant));
            assert_eq!(credit_meter::metered_op_for_frame(variant, &request), None);
            match answer(&server, &request).await {
                Response::Error(message) => assert_eq!(message, unsupported(variant)),
                other => panic!("0x{variant:02x}: unexpected {other:?}"),
            }
        }

        // Their DB V3 counterparts are answered.
        assert!(matches!(
            answer(&server, &[0x16]).await,
            Response::DbCatalogV2(catalog) if catalog.databases.len() == 1
        ));
        match answer(&server, &[0x0c, 0]).await {
            Response::Error(message) => {
                assert_eq!(message, "db proof v2 not configured for db_id 0")
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
