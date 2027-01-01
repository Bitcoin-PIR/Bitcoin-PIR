#![cfg(test)]
use super::*;
use runtime::protocol::*;

mod announce_dispatch_tests {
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
        let bundle = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let wire = build_announce_response(&Some(bundle.clone())).encode();
        match Response::decode(&wire[4..]).expect("decode RESP_ANNOUNCE") {
            Response::Announce(b) => assert_eq!(b, bundle),
            other => panic!("expected Announce after round-trip, got {:?}", other),
        }
    }

    #[test]
    fn announce_response_unconfigured_returns_error() {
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
        assert!(help.contains("prepare-onion"));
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

    #[test]
    fn prepare_onion_args_are_parsed_strictly() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_prepare_onion_args(&s(&["--help"])).unwrap(),
            PrepareOnionCommand::Help
        );
        assert_eq!(
            parse_prepare_onion_args(&s(&["/tmp/db"])).unwrap(),
            PrepareOnionCommand::Run {
                db_dir: PathBuf::from("/tmp/db"),
                derived_dir: PathBuf::from("/tmp/db.onion-derived"),
                check: false,
                verify: true,
                threads: None,
            }
        );
        assert_eq!(
            parse_prepare_onion_args(&s(&[
                "/tmp/db",
                "/tmp/out",
                "--check",
                "--no-verify",
                "--threads",
                "4",
            ]))
            .unwrap(),
            PrepareOnionCommand::Run {
                db_dir: PathBuf::from("/tmp/db"),
                derived_dir: PathBuf::from("/tmp/out"),
                check: true,
                verify: false,
                threads: Some(4),
            }
        );
        assert!(parse_prepare_onion_args(&s(&[])).is_err());
        assert!(parse_prepare_onion_args(&s(&["/tmp/db", "--threads", "0"])).is_err());
        assert!(parse_prepare_onion_args(&s(&["/tmp/db", "--unknown"])).is_err());
    }
}

#[cfg(test)]
mod onion_schema_tests {
    use super::*;
    use pir_core::cuckoo::HeaderAnchor;
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
    use pir_runtime_core::table::{
        ONION_CHUNK_CUCKOO_FILE, ONION_CHUNK_HEADER_BYTES, ONION_CHUNK_MAGIC,
        ONION_INDEX_META_FILE, ONION_INDEX_META_MAGIC,
    };

    const ANCHOR: ChainAnchor = ChainAnchor {
        block_hash: [7; 32],
        block_height: 900_000,
    };

    const OTHER_ANCHOR: ChainAnchor = ChainAnchor {
        block_hash: [8; 32],
        block_height: 900_000,
    };

    fn db_metadata() -> MappedDatabase {
        let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
        MappedDatabase {
            descriptor: DatabaseDescriptor {
                name: "db".into(),
                db_type: DatabaseType::Full,
                base_height: 0,
                height: 900_000,
            },
            index_bins_per_table: 16,
            chunk_bins_per_table: 16,
            total_packed_entries: 100,
            index_k: 75,
            chunk_k: 80,
            tag_seed: seeds.index_tag,
            index_master_seed: seeds.index_master,
            chunk_master_seed: seeds.chunk_master,
            anchor: Some(HeaderAnchor::Snapshot(ANCHOR)),
            manifest_root: None,
            manifest: None,
            db_proof_v2: None,
        }
    }

    fn onion_header_bytes(marker: u64, anchor: &ChainAnchor) -> (Vec<u8>, Vec<u8>) {
        let seeds = SnapshotSeeds::derive_v3(anchor);
        let marker = marker << 32;
        let mut chunk = (ONION_CHUNK_MAGIC ^ marker).to_le_bytes().to_vec();
        for word in [80u32, 6, 16] {
            chunk.extend_from_slice(&word.to_le_bytes());
        }
        chunk.extend_from_slice(&seeds.chunk_master.to_le_bytes());
        chunk.extend_from_slice(&100u32.to_le_bytes());
        assert_eq!(chunk.len(), 32);

        let slot_size = 15u32;
        let mut meta = (ONION_INDEX_META_MAGIC ^ marker).to_le_bytes().to_vec();
        for word in [75u32, 2, 3328 / slot_size, 16] {
            meta.extend_from_slice(&word.to_le_bytes());
        }
        meta.extend_from_slice(&seeds.index_master.to_le_bytes());
        meta.extend_from_slice(&seeds.index_tag.to_le_bytes());
        meta.extend_from_slice(&slot_size.to_le_bytes());
        (chunk, meta)
    }

    fn onion_headers(anchor: &ChainAnchor) -> (OnionChunkHeader, OnionIndexMeta) {
        let (chunk, meta) = onion_header_bytes(5, anchor);
        (
            read_onion_chunk_header(&chunk, "db").unwrap(),
            read_onion_index_meta(&meta, "db").unwrap(),
        )
    }

    #[test]
    fn onion_tables_with_the_database_seeds_are_accepted() {
        assert_eq!(pir_core::cuckoo::ANCHOR_MAGIC_V4_SNAPSHOT_XOR, 5 << 32);
        assert_eq!(pir_core::cuckoo::ANCHOR_MAGIC_V4_DELTA_XOR, 6 << 32);
        let _ = (ONION_CHUNK_CUCKOO_FILE, ONION_INDEX_META_FILE);
        let db = db_metadata();
        let (ch, im) = onion_headers(&ANCHOR);
        assert_eq!(
            (ch.k_chunk, ch.bins_per_table, ch.num_packed_entries),
            (80, 16, 100)
        );
        assert_eq!(ch.data_offset, ONION_CHUNK_HEADER_BYTES + 36);
        assert_eq!(
            (im.k, im.bins_per_table, im.slots_per_bin, im.slot_size),
            (75, 16, 221, 15)
        );
        check_onion_matches_db("db", &db, &ch, &im).unwrap();

        let (mut delta, _) = onion_header_bytes(6, &ANCHOR);
        delta.resize(ONION_CHUNK_HEADER_BYTES + 72, 0);
        assert_eq!(
            read_onion_chunk_header(&delta, "db").unwrap().data_offset,
            ONION_CHUNK_HEADER_BYTES + 72
        );
    }

    #[test]
    fn an_onion_chunk_table_of_another_schema_is_refused() {
        for marker in [0u64, 1, 2, 3, 4] {
            let error = read_onion_chunk_header(&onion_header_bytes(marker, &ANCHOR).0, "main")
                .err()
                .unwrap();
            assert!(
                error
                    .starts_with("[OnionPIR:main] Bad onion chunk cuckoo magic: not a DB V4 table"),
                "marker {marker}: {error}"
            );
        }
    }

    #[test]
    fn an_onion_index_meta_of_another_schema_is_refused() {
        for marker in [2u64, 3, 4] {
            let error = read_onion_index_meta(&onion_header_bytes(marker, &ANCHOR).1, "main")
                .err()
                .unwrap();
            assert!(
                error.starts_with("[OnionPIR:main] Bad onion index meta magic: not a DB V4 table"),
                "marker {marker}: {error}"
            );
        }
    }

    #[test]
    fn truncated_onion_headers_are_refused() {
        let (chunk, meta) = onion_header_bytes(5, &ANCHOR);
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

    #[test]
    fn an_onion_index_all_file_of_another_schema_is_refused() {
        for marker in [1u64, 3] {
            let error = onion_anchor_len(
                ONION_INDEX_ALL_MAGIC ^ (marker << 32),
                ONION_INDEX_ALL_MAGIC,
                "main",
                "onion index-all master",
            )
            .unwrap_err();
            assert!(
                error.starts_with(
                    "[OnionPIR:main] Bad onion index-all master magic: not a DB V4 table"
                ),
                "marker {marker}: {error}"
            );
        }
    }

    #[test]
    fn onion_tables_seeded_from_another_anchor_are_refused() {
        let db = db_metadata();
        let (ch, im) = onion_headers(&OTHER_ANCHOR);
        let error = check_onion_matches_db("db", &db, &ch, &im).unwrap_err();
        assert_eq!(
            error,
            "[OnionPIR:db] Onion INDEX seeds differ from the database's INDEX seeds"
        );
    }

    #[test]
    fn an_onion_chunk_table_seeded_from_another_anchor_is_refused() {
        let db = db_metadata();
        let (_, im) = onion_headers(&ANCHOR);
        let (ch, _) = onion_headers(&OTHER_ANCHOR);
        let error = check_onion_matches_db("db", &db, &ch, &im).unwrap_err();
        assert_eq!(
            error,
            "[OnionPIR:db] Onion CHUNK seed differs from the database's CHUNK seed"
        );
    }
}

mod onion_merkle_info_tests {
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

mod db_v4_info_json_pin {
    use super::*;
    use crate::onion::{OnionPirInfo, OnionPirMerkleInfo};
    use pir_core::cuckoo::ANCHOR_MAGIC_V4_SNAPSHOT_XOR;
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
    use pir_runtime_core::table::{
        ONION_CHUNK_CUCKOO_FILE, ONION_CHUNK_MAGIC, ONION_INDEX_META_FILE, ONION_INDEX_META_MAGIC,
    };

    const ANCHOR: ChainAnchor = ChainAnchor {
        block_hash: [0x5A; 32],
        block_height: 976_083,
    };

    fn write_database(dir: &std::path::Path) {
        let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
        let mut meta = (ONION_INDEX_META_MAGIC ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR)
            .to_le_bytes()
            .to_vec();
        for word in [75u32, 2, 494, 8] {
            meta.extend_from_slice(&word.to_le_bytes());
        }
        meta.extend_from_slice(&seeds.index_master.to_le_bytes());
        meta.extend_from_slice(&seeds.index_tag.to_le_bytes());
        meta.extend_from_slice(&15u32.to_le_bytes());
        meta.extend_from_slice(&ANCHOR.to_bytes());
        std::fs::write(dir.join(ONION_INDEX_META_FILE), meta).unwrap();

        let mut chunk = (ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR)
            .to_le_bytes()
            .to_vec();
        for word in [80u32, 6, 16] {
            chunk.extend_from_slice(&word.to_le_bytes());
        }
        chunk.extend_from_slice(&seeds.chunk_master.to_le_bytes());
        chunk.extend_from_slice(&100u32.to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes());
        chunk.extend_from_slice(&ANCHOR.to_bytes());
        std::fs::write(dir.join(ONION_CHUNK_CUCKOO_FILE), chunk).unwrap();
    }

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
            onionpir_release_flags: vec![None],
            onionpir_infos: vec![Some(info)],
            onionpir_merkle: vec![Some(merkle)],
        }
    }

    #[tokio::test]
    async fn the_info_json_of_a_db_v4_database() {
        let json = server().await.server_info_json();
        assert_eq!(json, EXPECTED);
    }

    const EXPECTED: &str = r#"{"index_bins_per_table":8,"chunk_bins_per_table":16,"index_k":75,"chunk_k":80,"tag_seed":"0x44b9646a0dc68049","role":"primary","schema_version":4,"script_hash_len":32,"tag_size":8,"onionpir":{"total_packed_entries":1736981,"index_bins_per_table":9728,"chunk_bins_per_table":37000,"tag_seed":"0x44b9646a0dc68049","index_master_seed":"0x4db844a8899d075b","chunk_master_seed":"0x50351c017677d181","index_k":75,"chunk_k":80,"index_slots_per_bin":494,"index_slot_size":15,"chunk_slots_per_bin":1,"chunk_slot_size":7680},"onionpir_merkle":{"arity":2,"super_root":"abababababababababababababababababababababababababababababababab","tree_tops_hash":"039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81","tree_tops_size":3,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}},"databases":[{"db_id":0,"has_onionpir":false,"has_onionpir_merkle":true,"schema_version":4,"script_hash_len":32,"tag_size":8,"onionpir":{"total_packed_entries":1736981,"index_bins_per_table":9728,"chunk_bins_per_table":37000,"tag_seed":"0x44b9646a0dc68049","index_k":75,"chunk_k":80,"index_slots_per_bin":494,"index_slot_size":15,"chunk_slots_per_bin":1,"chunk_slot_size":7680},"onionpir_merkle":{"arity":2,"super_root":"abababababababababababababababababababababababababababababababab","tree_tops_hash":"039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81","tree_tops_size":3,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}}}],"gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"onion_tree_tops":5}}},"credits":{"enabled":false,"required":false,"access":{"onion":{"mode":"free"},"oram":{"mode":"free"}},"free_queue_wait_ms":10000},"started_at_unix":1700000000}"#;
}

mod removed_request_tests {
    use super::*;
    use pir_core::cuckoo::HeaderAnchor;
    use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
    use pir_server_common::front::{handle_shared, Engines, Frame};
    use runtime::onionpir::OnionPirBatchQuery;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio_tungstenite::tungstenite::{Error as WsError, Message};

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

    async fn server() -> Arc<UnifiedServerData> {
        let anchor = ChainAnchor {
            block_hash: [7; 32],
            block_height: 976_083,
        };
        let seeds = SnapshotSeeds::derive_v3(&anchor);
        let db = MappedDatabase {
            descriptor: DatabaseDescriptor {
                name: "main".into(),
                db_type: DatabaseType::Full,
                base_height: 0,
                height: 976_083,
            },
            index_bins_per_table: 16,
            chunk_bins_per_table: 16,
            total_packed_entries: 100,
            index_k: 75,
            chunk_k: 80,
            tag_seed: seeds.index_tag,
            index_master_seed: seeds.index_master,
            chunk_master_seed: seeds.chunk_master,
            anchor: Some(HeaderAnchor::Snapshot(anchor)),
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
            onionpir_release_flags: vec![None],
            onionpir_infos: vec![None],
            onionpir_merkle: vec![None],
        })
    }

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

        match answer(&server, &[0x99]).await {
            Response::Error(message) => assert_eq!(message, unsupported(0x99)),
            other => panic!("unexpected {other:?}"),
        }

        let onion_query = OnionPirBatchQuery {
            round_id: 0,
            queries: vec![vec![1, 2, 3]],
            db_id: 0,
        }
        .encode(0x53)[5..]
            .to_vec();
        let mut oram_lookup = vec![0u8, 1, 0];
        oram_lookup.extend_from_slice(&[7u8; 20]);
        let cases: [(u8, &[u8]); 21] = [
            (0x02, &[]),
            (0x0a, &[0]),
            (0x0a, &[]),
            (0x11, &[]), // retired DPF batch opcodes
            (0x21, &[]),
            (0x33, &[]),
            (0x34, &[]),
            (0x40, &[]), // retired HarmonyPIR opcodes
            (0x41, &[]),
            (0x42, &[]),
            (0x43, &[]),
            (0x44, &[]),
            (0x46, &[]),
            (0x47, &[]),
            (0x48, &[]),
            (0x49, &[]),
            (0x53, &onion_query),
            (0x55, &onion_query),
            (0x53, &[]),
            (0x60, &oram_lookup),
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

    #[test]
    fn usage_lists_yield_on_memory_pressure() {
        assert!(crate::USAGE_V1.contains("--yield-on-memory-pressure"));
    }
}
