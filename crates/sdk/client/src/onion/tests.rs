#[allow(unused_imports)]
use super::helpers::*;
use super::*;
use pir_sdk::DatabaseKind;

fn proof_test_db(index_bins: u32, chunk_bins: u32, height: u32) -> DatabaseInfo {
    DatabaseInfo {
        db_id: 0,
        kind: DatabaseKind::Full,
        name: "main".into(),
        height,
        index_bins,
        chunk_bins,
        index_k: 75,
        chunk_k: 80,
        tag_seed: 7,
        dpf_n_index: pir_core::params::compute_dpf_n(index_bins as usize),
        dpf_n_chunk: pir_core::params::compute_dpf_n(chunk_bins as usize),
        has_bucket_merkle: true,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema: pir_sdk::DbSchema::V2,
    }
}

fn framed_response(payload: Vec<u8>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn onion_info_response(index_bins: u32, chunk_bins: u32) -> Vec<u8> {
    let index_num_pt = index_bins.div_ceil(104);
    let chunk_num_pt = chunk_bins.div_ceil(104);
    let json = format!(
        r#"{{"index_bins_per_table":{index_bins},"chunk_bins_per_table":{chunk_bins},"index_k":75,"chunk_k":80,"tag_seed":7,"onionpir":{{"total_packed_entries":1000,"index_bins_per_table":{index_bins},"chunk_bins_per_table":{chunk_bins},"index_k":75,"chunk_k":80,"tag_seed":7,"index_slots_per_bin":221,"index_slot_size":15}},"onionpir_merkle":{{"arity":104,"super_root":"{root}","tree_tops_hash":"{tops}","tree_tops_size":1,"index":{{"k":75,"num_pt":{index_num_pt}}},"data":{{"k":80,"num_pt":{chunk_num_pt}}}}}}}"#,
        root = "00".repeat(32),
        tops = "11".repeat(32),
    );
    let mut payload = Vec::with_capacity(1 + json.len());
    payload.push(RESP_GET_INFO_JSON);
    payload.extend_from_slice(json.as_bytes());
    framed_response(payload)
}

fn standard_catalog_response(db: &DatabaseInfo) -> Vec<u8> {
    let mut payload = vec![
        crate::protocol::RESP_DB_CATALOG_V2,
        1,
        db.db_id,
        0,
        db.name.len() as u8,
    ];
    payload.extend_from_slice(db.name.as_bytes());
    payload.extend_from_slice(&db.base_height().to_le_bytes());
    payload.extend_from_slice(&db.height.to_le_bytes());
    payload.extend_from_slice(&db.index_bins.to_le_bytes());
    payload.extend_from_slice(&db.chunk_bins.to_le_bytes());
    payload.push(db.index_k);
    payload.push(db.chunk_k);
    payload.extend_from_slice(&db.tag_seed.to_le_bytes());
    payload.push(db.dpf_n_index);
    payload.push(db.dpf_n_chunk);
    payload.push(u8::from(db.has_bucket_merkle));
    framed_response(payload)
}

fn proof_test_roots(height: u32) -> VerifiedDatabaseRoots {
    VerifiedDatabaseRoots {
        db_id: 0,
        manifest_root: [0; 32],
        build_kind: pir_db_attest::BuildKind::Snapshot,
        from_height: 0,
        from_block_hash: [0; 32],
        height,
        block_hash: [1; 32],
        muhash: [2; 32],
        bucket_super_root: [3; 32],
        onion_super_root: [4; 32],
        onion_entry_size: 3328,
        onion_layout_v2: Some(pir_db_attest::OnionQueryLayoutV2::current(
            1_000, 10_273, 20_547, 3_328,
        )),
        params_hash: [5; 32],
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        builder_binary_sha256: [6; 32],
        builder_git_commit: "test".into(),
    }
}

/// A DB V3 proof installs only over Merkle metadata that describes in-bin
/// siblings: binary trees, 75 INDEX trees and one CHUNK tree, no sibling DB.
#[cfg(feature = "onion")]
#[test]
fn db_v3_roots_install_only_over_in_bin_merkle_metadata() {
    let mut db = proof_test_db(10_273, 20_547, 948_454);
    db.schema = pir_sdk::DbSchema::V3;
    let mut roots = proof_test_roots(db.height);
    roots.onion_entry_size = 7_680;
    roots.onion_layout_v2 = Some(pir_db_attest::OnionQueryLayoutV2::v3(
        1_000, 10_273, 20_547, 7_680,
    ));
    let merkle_json = |shape: &str| {
        format!(
            r#"{{"onionpir_merkle":{{"super_root":"{}","tree_tops_hash":"{}","tree_tops_size":1,{shape}}}}}"#,
            "00".repeat(32),
            "11".repeat(32),
        )
    };
    let install = |shape: &str| {
        let mut client = OnionClient::new("wss://mock-onion");
        let catalog = DatabaseCatalog {
            databases: vec![db.clone()],
        };
        client.catalog = Some(catalog.clone());
        client.proof_catalog = Some(catalog);
        client.onion_merkle = parse_onion_merkle_per_db(&merkle_json(shape));
        assert_eq!(client.onion_merkle.len(), 1, "{shape}");
        client
            .install_verified_database_roots(roots.clone())
            .map(|()| client.onion_params[&db.db_id].index_slots_per_bin)
    };

    // 7,424 payload bytes of 15-byte slots.
    assert_eq!(
        install(r#""arity":2,"in_bin_levels":8,"index":{"k":75},"data":{"k":1}"#).unwrap(),
        494
    );
    // The DB V2 shape for the same bins: arity-240 trees with sibling DBs.
    for shape in [
        r#""arity":240,"index":{"k":75,"num_pt":43},"data":{"k":80,"num_pt":86}"#,
        r#""arity":2,"index":{"k":75,"num_pt":43},"data":{"k":1,"num_pt":86}"#,
        r#""arity":2,"in_bin_levels":8,"index":{"k":74},"data":{"k":1}"#,
    ] {
        let err = install(shape).unwrap_err();
        assert!(
            err.to_string().contains("Merkle geometry disagrees"),
            "{shape}: {err}"
        );
    }
}

fn seed_test_session_bindings(client: &mut OnionClient, db: &DatabaseInfo) {
    let catalog = DatabaseCatalog {
        databases: vec![db.clone()],
    };
    client.catalog = Some(catalog.clone());
    client.proof_catalog = Some(catalog);
    client.onion_params.insert(
        db.db_id,
        OnionDbParams {
            total_packed: 1000,
            index_slots_per_bin: 221,
            index_slot_size: 15,
        },
    );
    client.info_json = Some("{\"session\":\"old\"}".into());
    #[cfg(feature = "onion")]
    {
        let merkle_json = r#"{
            "onionpir_merkle": {
                "arity": 104,
                "super_root": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                "tree_tops_hash": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
                "tree_tops_size": 1245184,
                "index": {"k": 75, "num_pt": 99},
                "data": {"k": 80, "num_pt": 198}
            }
        }"#;
        client.onion_merkle = parse_onion_merkle_per_db(merkle_json);
    }
    client
        .install_verified_database_roots(proof_test_roots(db.height))
        .unwrap();
    client.verified_tree_tops.insert(db.db_id);

    #[cfg(feature = "onion")]
    {
        let merkle_json = r#"{
            "onionpir_merkle": {
                "arity": 104,
                "super_root": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                "tree_tops_hash": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
                "tree_tops_size": 1245184,
                "index": {"k": 75, "num_pt": 99},
                "data": {"k": 80, "num_pt": 198}
            }
        }"#;
        client.onion_merkle = parse_onion_merkle_per_db(merkle_json);
        client.fhe = Some(FheState {
            client_id: 7,
            secret_key: vec![1],
            galois_keys: vec![2],
            gsw_keys: vec![3],
            level_clients: HashMap::new(),
            registered: [db.db_id].into_iter().collect(),
        });
    }
}

#[test]
fn test_encode_request_simple() {
    let buf = encode_request(0x03, &[]);
    assert_eq!(buf, vec![1, 0, 0, 0, 0x03]);
}

#[test]
fn test_json_u64_decimal() {
    assert_eq!(json_u64(r#"{"k":42,"x":0}"#, "k"), Some(42));
    assert_eq!(json_u64(r#"{"foo":null,"k":7}"#, "k"), Some(7));
}

#[test]
fn test_json_u64_hex() {
    assert_eq!(
        json_u64(r#"{"tag_seed":"0x71a2ef38b4c90d15"}"#, "tag_seed"),
        Some(0x71a2ef38b4c90d15),
    );
}

#[test]
fn test_extract_json_object_nested() {
    let j = r#"{"outer":{"inner":{"a":1}},"x":2}"#;
    assert_eq!(
        extract_json_object(j, "outer"),
        Some(r#"{"inner":{"a":1}}"#)
    );
    assert_eq!(extract_json_object(j, "inner"), Some(r#"{"a":1}"#));
}

#[test]
fn test_parse_onion_params_main_only() {
    let j = r#"{"onionpir":{"total_packed_entries":1000,"index_bins_per_table":100,"chunk_bins_per_table":200,"tag_seed":"0x1","index_k":75,"chunk_k":80,"index_slots_per_bin":256,"index_slot_size":15,"chunk_slots_per_bin":1,"chunk_slot_size":3840}}"#;
    let params = parse_onion_params_per_db(j);
    assert_eq!(params.len(), 1);
    let p = params.get(&0).unwrap();
    assert_eq!(p.total_packed, 1000);
    assert_eq!(p.index_slots_per_bin, 256);
    assert_eq!(p.index_slot_size, 15);
}

#[test]
fn test_parse_onion_params_multi_db() {
    let j = r#"{"onionpir":{"total_packed_entries":1000,"index_slots_per_bin":256,"index_slot_size":15},"databases":[{"db_id":0,"onionpir":{"total_packed_entries":1000,"index_slots_per_bin":256,"index_slot_size":15}},{"db_id":1,"onionpir":{"total_packed_entries":50,"index_slots_per_bin":128,"index_slot_size":15}}]}"#;
    let params = parse_onion_params_per_db(j);
    assert_eq!(params.len(), 2);
    assert_eq!(params.get(&0).unwrap().total_packed, 1000);
    assert_eq!(params.get(&1).unwrap().total_packed, 50);
    assert_eq!(params.get(&1).unwrap().index_slots_per_bin, 128);
}

#[test]
fn test_parse_onion_params_no_onionpir() {
    let j = r#"{"index_bins_per_table":100,"chunk_bins_per_table":200}"#;
    assert!(parse_onion_params_per_db(j).is_empty());
}

#[test]
fn test_build_catalog_takes_onion_geometry_from_json() {
    let j = r#"{"onionpir":{"total_packed_entries":1000,"index_bins_per_table":100,"chunk_bins_per_table":200,"tag_seed":"0xdeadbeef","index_k":75,"chunk_k":80,"index_slots_per_bin":256,"index_slot_size":15,"chunk_slots_per_bin":1,"chunk_slot_size":3840}}"#;
    let params = parse_onion_params_per_db(j);
    let standard = DatabaseCatalog {
        databases: vec![proof_test_db(1, 2, 948_454)],
    };
    let catalog = build_catalog(j, &params, &standard);
    assert_eq!(catalog.databases.len(), 1);
    let db = &catalog.databases[0];
    assert_eq!(db.db_id, 0);
    assert_eq!(db.index_bins, 100);
    assert_eq!(db.chunk_bins, 200);
    assert_eq!(db.tag_seed, 0xdeadbeef);
    assert!(matches!(db.kind, DatabaseKind::Full));
}

#[test]
fn test_build_catalog_takes_onion_master_seeds() {
    // The main database's `onionpir` object carries the seeds the
    // OnionPIR tables were built with; a delta's entry does not, so it
    // keeps the catalog's chain-derived seeds. Zero means absent.
    let j = r#"{"onionpir":{"total_packed_entries":1000,"index_bins_per_table":100,"chunk_bins_per_table":200,"tag_seed":"0x1","index_master_seed":"0x00000000000000aa","chunk_master_seed":"0x00000000000000bb","index_k":75,"chunk_k":80,"index_slots_per_bin":256,"index_slot_size":15,"chunk_slots_per_bin":1,"chunk_slot_size":3840},"databases":[{"db_id":0,"onionpir":{"total_packed_entries":1000,"index_bins_per_table":100,"chunk_bins_per_table":200,"tag_seed":"0x1","index_k":75,"chunk_k":80,"index_slots_per_bin":256,"index_slot_size":15}},{"db_id":1,"onionpir":{"total_packed_entries":50,"index_bins_per_table":10,"chunk_bins_per_table":20,"tag_seed":"0x2","index_k":75,"chunk_k":80,"index_slots_per_bin":128,"index_slot_size":15}}]}"#;
    let params = parse_onion_params_per_db(j);
    let mut main = proof_test_db(1, 2, 948_454);
    main.index_master_seed = 0x11;
    main.chunk_master_seed = 0x22;
    let mut delta = proof_test_db(1, 2, 948_454);
    delta.db_id = 1;
    delta.kind = DatabaseKind::Delta {
        base_height: 940_611,
    };
    delta.index_master_seed = 0x33;
    delta.chunk_master_seed = 0x44;
    let catalog = build_catalog(
        j,
        &params,
        &DatabaseCatalog {
            databases: vec![main, delta],
        },
    );
    let seeds: Vec<(u64, u64)> = catalog
        .databases
        .iter()
        .map(|d| (d.index_master_seed, d.chunk_master_seed))
        .collect();
    assert_eq!(seeds, vec![(0xaa, 0xbb), (0x33, 0x44)]);

    let zero = j.replace("0x00000000000000aa", "0x0000000000000000");
    let catalog = build_catalog(
        &zero,
        &params,
        &DatabaseCatalog {
            databases: vec![{
                let mut d = proof_test_db(1, 2, 948_454);
                d.index_master_seed = 0x11;
                d
            }],
        },
    );
    assert_eq!(catalog.databases[0].index_master_seed, 0x11);
    assert_eq!(catalog.databases[0].chunk_master_seed, 0xbb);
}

#[tokio::test]
async fn proof_verification_uses_standard_catalog_not_onion_query_geometry() {
    use crate::transport::mock::MockTransport;

    let proof_db = proof_test_db(567_558, 1_135_116, 948_454);
    let mut mock = MockTransport::new("wss://mock-onion");
    mock.enqueue_response(onion_info_response(10_273, 20_547));
    mock.enqueue_response(standard_catalog_response(&proof_db));

    let mut client = OnionClient::new("wss://mock-onion");
    client.connect_with_transport(Box::new(mock));
    let query_catalog = client.fetch_catalog().await.unwrap();

    let query_db = query_catalog.get(0).unwrap();
    assert_eq!(query_db.index_bins, 10_273);
    assert_eq!(query_db.chunk_bins, 20_547);
    assert_eq!(query_db.height, proof_db.height);

    let selected_for_proof = client.proof_database_info(0).unwrap();
    assert_eq!(selected_for_proof.index_bins, proof_db.index_bins);
    assert_eq!(selected_for_proof.chunk_bins, proof_db.chunk_bins);
    assert_ne!(selected_for_proof.index_bins, query_db.index_bins);
}

/// The Onion info JSON can deliver cuckoo seeds of its own. A typed proof is
/// only installed when the seeds queries will use are the proof catalog's.
#[test]
fn typed_roots_require_the_proof_catalog_cuckoo_seeds() {
    let proof_db = proof_test_db(10_273, 20_547, 948_454);
    let tampered: [fn(&mut DatabaseInfo); 2] = [
        |db| db.index_master_seed ^= 1,
        |db| db.chunk_master_seed ^= 1,
    ];
    for tamper in tampered {
        let mut client = OnionClient::new("wss://mock-onion");
        seed_test_session_bindings(&mut client, &proof_db);
        client.clear_verified_database_roots();
        let mut query_db = proof_db.clone();
        tamper(&mut query_db);
        client.catalog = Some(DatabaseCatalog {
            databases: vec![query_db],
        });
        let err = client
            .install_verified_database_roots(proof_test_roots(proof_db.height))
            .unwrap_err();
        assert!(
            matches!(err, PirError::VerificationFailed(ref m) if m.contains("geometry disagrees")),
            "{err}"
        );
        assert!(client.verified_database_roots(0).is_none());
    }
}

/// The FHE itself, with the linked parameter set. A server answers from a
/// table of its own (as for INDEX and sibling tables) and from a shared
/// store behind an index table (as for CHUNK tables, on the batch path the
/// server uses), and the client's decryption unpacks to the stored bins.
/// Nothing else in this workspace runs a query through OnionPIR without a
/// live server, so a library that is broken for the CPU it was built on
/// shows here.
#[cfg(feature = "onion")]
#[test]
fn linked_parameter_set_answers_and_decrypts() {
    use pir_core::onion_unpack::{pack_bytes_into_coefficients, unpack_onion_plaintext};

    let bins = 300usize;
    let info = onionpir::params_info(bins as u64);
    let (n, num_pt) = (info.poly_degree as usize, info.num_plaintexts as usize);
    let entry_size = packed_entry_size();
    assert!(num_pt >= bins);
    let bin = |i: usize| -> Vec<u8> {
        (0..entry_size)
            .map(|j| (i * 31 + j * 7 + (j >> 8)) as u8)
            .collect()
    };
    let coefficients = |i: usize| pack_bytes_into_coefficients(&bin(i), entry_size, n);

    // A table of its own: bin i at plaintext i, zero padding after the bins.
    let mut direct = onionpir::Server::new(bins as u64);
    let mut all = Vec::with_capacity(num_pt * n);
    for i in 0..num_pt {
        if i < bins {
            all.extend_from_slice(&coefficients(i));
        } else {
            all.resize(all.len() + n, 0);
        }
    }
    assert!(direct.push_plaintexts(&all, num_pt as u64, 0, &[]));

    // A shared store of the bins and one zero entry, read through a
    // permutation; padding reads the zero entry.
    let levels = info.coeff_val_cnt as usize;
    let mut store = vec![0u64; levels * (bins + 1)];
    assert!(onionpir::ntt_into_shared_store(
        &mut store,
        bins as u64 + 1,
        &all[..bins * n],
        bins as u64,
        0
    ));
    let entry_of = |pt: usize| if pt < bins { (pt * 7 + 3) % bins } else { bins };
    let table: Vec<u32> = (0..num_pt).map(|pt| entry_of(pt) as u32).collect();
    let mut shared = vec![onionpir::Server::new(bins as u64)];
    // SAFETY: `store` and `table` outlive `shared`.
    assert!(unsafe { shared[0].set_shared_database(&store, bins as u64 + 1, &table) });

    let client = onionpir::Client::new(bins as u64);
    let id = client.id();
    let (galois, gsw) = (client.galois_keys(), client.gsw_key());
    let sizes = onionpir::wire_sizes();
    assert_eq!(galois.len() as u64, sizes.galois_keys_bytes);
    assert_eq!(gsw.len() as u64, sizes.gsw_key_bytes);
    // A blob of another length is refused, as the server relies on.
    assert!(!direct.set_galois_keys(id, &galois[..galois.len() - 1]));
    for server in shared.iter_mut().chain(std::iter::once(&mut direct)) {
        assert!(server.set_galois_keys(id, &galois));
        assert!(server.set_gsw_key(id, &gsw));
    }

    let decode = |response: &[u8]| -> Vec<u8> {
        assert_eq!(response.len() as u64, sizes.response_bytes);
        unpack_onion_plaintext(&client.decrypt_response(response), n, entry_size)
            .expect("the decryption unpacks")
    };
    for pt in [0usize, 129, bins - 1, num_pt - 1] {
        let query = client.generate_query(pt as u64);
        assert_eq!(query.len() as u64, sizes.query_bytes);

        let stored = if pt < bins {
            bin(pt)
        } else {
            vec![0u8; entry_size]
        };
        assert_eq!(
            decode(&direct.answer_query(id, &query)),
            stored,
            "table, plaintext {pt}"
        );

        let prepared = vec![shared[0].prepare_query(id, &query).expect("prepare_query")];
        assert!(onionpir::shared_first_dim(&mut shared, &prepared, 2));
        let stored = if pt < bins {
            bin(entry_of(pt))
        } else {
            vec![0u8; entry_size]
        };
        assert_eq!(
            decode(&shared[0].finish_query(&prepared[0])),
            stored,
            "shared store, plaintext {pt}"
        );
    }
}

/// A proof of another entry size installs (historical proofs stay
/// verifiable), but its database is not queried with the linked parameters.
#[cfg(feature = "onion")]
#[test]
fn a_database_proven_with_another_entry_size_is_not_queried() {
    let db = proof_test_db(10_273, 20_547, 948_454);
    let mut client = OnionClient::new("wss://mock-onion");
    seed_test_session_bindings(&mut client, &db);
    let proven = client
        .verified_database_roots(db.db_id)
        .unwrap()
        .onion_entry_size as usize;
    assert_eq!(proven, 3328);

    let result = client.require_local_entry_size(db.db_id);
    if packed_entry_size() == proven {
        result.unwrap();
    } else {
        let err = result.unwrap_err();
        assert!(
            matches!(err, PirError::VerificationFailed(ref m) if m.contains("entry size")),
            "{err}"
        );
    }
    // No typed proof installed: nothing to compare against.
    client.clear_verified_database_roots();
    client.require_local_entry_size(db.db_id).unwrap();
}

#[test]
fn v1_roots_remain_installable_during_staged_v2_migration() {
    let db = proof_test_db(10_273, 20_547, 948_454);
    let mut client = OnionClient::new("wss://mock-onion");
    client.catalog = Some(DatabaseCatalog {
        databases: vec![db.clone()],
    });
    client.proof_catalog = client.catalog.clone();
    client.onion_params.insert(
        db.db_id,
        OnionDbParams {
            total_packed: 777,
            index_slots_per_bin: 221,
            index_slot_size: 15,
        },
    );
    let mut roots = proof_test_roots(db.height);
    roots.onion_layout_v2 = None;

    client.install_verified_database_roots(roots).unwrap();

    assert!(client.verified_database_roots(db.db_id).is_some());
    assert_eq!(
        client.onion_params.get(&db.db_id).unwrap().total_packed,
        777
    );
}

#[tokio::test]
async fn onion_query_catalog_rotation_invalidates_installed_roots() {
    use crate::transport::mock::MockTransport;

    let proof_db = proof_test_db(567_558, 1_135_116, 948_454);
    let mut mock = MockTransport::new("wss://mock-onion");
    mock.enqueue_response(onion_info_response(10_273, 20_547));
    mock.enqueue_response(standard_catalog_response(&proof_db));
    mock.enqueue_response(onion_info_response(10_274, 20_547));
    mock.enqueue_response(standard_catalog_response(&proof_db));

    let mut client = OnionClient::new("wss://mock-onion");
    client.connect_with_transport(Box::new(mock));
    client.fetch_catalog().await.unwrap();
    let err = client
        .install_verified_database_roots(proof_test_roots(proof_db.height + 1))
        .unwrap_err();
    assert!(matches!(err, PirError::VerificationFailed(_)));
    assert!(client.verified_database_roots(0).is_none());
    client
        .install_verified_database_roots(proof_test_roots(proof_db.height))
        .unwrap();
    assert!(client.verified_database_roots(0).is_some());

    let rotated_query_catalog = client.fetch_catalog().await.unwrap();
    assert_eq!(rotated_query_catalog.get(0).unwrap().index_bins, 10_274);
    assert_eq!(
        client.proof_database_info(0).unwrap().index_bins,
        proof_db.index_bins
    );
    assert!(
        client.verified_database_roots(0).is_none(),
        "Onion query-catalog rotation must clear roots bound to the old session geometry"
    );
}

#[test]
fn test_onion_client_new_uninitialised() {
    let c = OnionClient::new("ws://localhost:8091");
    assert_eq!(c.backend_type(), PirBackendType::Onion);
    assert!(!c.is_connected());
    assert!(c.cached_catalog().is_none());
}

#[cfg(feature = "onion")]
#[tokio::test]
async fn empty_execute_step_skips_onion_backend_work() {
    let db = proof_test_db(10_273, 20_547, 948_454);
    let step = SyncStep::from_db_info(&db);
    let mut client = OnionClient::new("wss://mock-onion");

    // No transport, query parameters, FHE state, or registered keys are
    // present. The outer empty-input guard must avoid every Onion backend
    // side effect after strict sync preflight has succeeded.
    let results = client.execute_step(&[], &step, &db).await.unwrap();
    assert!(results.is_empty());
    assert!(!client.is_connected());
}

#[cfg(not(feature = "onion"))]
#[tokio::test]
async fn empty_execute_step_fails_closed_without_onion_feature() {
    let db = proof_test_db(10_273, 20_547, 948_454);
    let step = SyncStep::from_db_info(&db);
    let mut client = OnionClient::new("wss://mock-onion");

    let error = client.execute_step(&[], &step, &db).await.unwrap_err();
    assert!(matches!(error, PirError::BackendState(_)));
    assert!(error.to_string().contains("not compiled in"));
}

#[cfg(feature = "onion")]
#[tokio::test]
async fn empty_onion_sync_succeeds_after_verified_preflight_without_fhe_or_network() {
    use crate::transport::mock::MockTransport;

    let db = proof_test_db(10_273, 20_547, 948_454);
    let mut client = OnionClient::new("wss://mock-onion");
    client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));
    seed_test_session_bindings(&mut client, &db);
    client.fhe = None;
    client.verified_tree_tops.remove(&db.db_id);

    let preflight_error = client.sync(&[], None).await.unwrap_err();
    assert!(
        preflight_error
            .to_string()
            .contains("mock: no enqueued response"),
        "installed roots must not let empty Onion sync bypass tree-top preflight: \
         {preflight_error}"
    );
    client.verified_tree_tops.insert(db.db_id);

    // The trusted tree-top marker is already bound to the verified roots,
    // so no response is queued. Success proves empty sync reaches strict
    // preflight but does not initialise FHE, register keys, or query.
    let result = client.sync(&[], None).await.unwrap();
    assert!(result.results.is_empty());
    assert_eq!(result.synced_height, db.height);
    assert!(result.was_fresh_sync);
    assert!(client.fhe.is_none());
}

#[cfg(not(feature = "onion"))]
#[tokio::test]
async fn query_fails_without_onion_feature_with_or_without_roots() {
    use crate::transport::mock::MockTransport;

    let db = proof_test_db(10_273, 20_547, 948_454);
    let script_hashes = [[0u8; 20]];

    for with_roots in [false, true] {
        let mut client = OnionClient::new("wss://mock-onion");
        client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));
        client.catalog = Some(DatabaseCatalog {
            databases: vec![db.clone()],
        });
        client.proof_catalog = client.catalog.clone();
        if with_roots {
            client
                .install_verified_database_roots(proof_test_roots(db.height))
                .unwrap();
        }

        let query_err = client
            .query_batch(&script_hashes, db.db_id)
            .await
            .unwrap_err();
        assert!(matches!(query_err, PirError::BackendState(_)));
        assert!(query_err.to_string().contains("not compiled in"));

        let step = SyncStep::from_db_info(&db);
        let execute_err = client
            .execute_step(&script_hashes, &step, &db)
            .await
            .unwrap_err();
        assert!(matches!(execute_err, PirError::BackendState(_)));
        assert!(execute_err.to_string().contains("not compiled in"));
    }
}

/// `batch_looks_evicted` must fire on an all-empty batch of ≥1 slot,
/// which is the server's signal that our `client_id` has been
/// LRU-evicted from SEAL's `KeyStore`. A legit response has at
/// least one non-empty ciphertext, so the function must return
/// `false` in that case.
#[test]
fn test_batch_looks_evicted_all_empty() {
    // All-empty batch of 3 slots: eviction.
    let batch = vec![Vec::<u8>::new(), Vec::<u8>::new(), Vec::<u8>::new()];
    assert!(batch_looks_evicted(&batch));
    // Single empty slot: eviction.
    let batch = vec![Vec::<u8>::new()];
    assert!(batch_looks_evicted(&batch));
}

#[test]
fn test_batch_looks_evicted_mixed_and_full() {
    // Mixed: at least one non-empty → NOT eviction.
    let batch = vec![Vec::<u8>::new(), vec![0x01, 0x02]];
    assert!(!batch_looks_evicted(&batch));
    // All non-empty: clearly not eviction.
    let batch = vec![vec![0xaa], vec![0xbb], vec![0xcc]];
    assert!(!batch_looks_evicted(&batch));
}

#[test]
fn test_batch_looks_evicted_zero_length() {
    // Zero-slot batch: NOT eviction — that would be a decode
    // error (num_groups=0 payload), handled upstream. This test
    // pins the contract so a future `.all(...)` simplification
    // (which returns true on an empty iterator) doesn't silently
    // start reporting "eviction" on decode bugs.
    let batch: Vec<Vec<u8>> = Vec::new();
    assert!(!batch_looks_evicted(&batch));
}

#[cfg(feature = "onion")]
#[test]
fn test_encode_register_keys_no_db_id() {
    let buf = encode_register_keys(&[1, 2, 3], &[9, 8], 0);
    // 4B len, variant, 4B galois_len=3, galois=[1,2,3], 4B gsw_len=2, gsw=[9,8]
    // payload_len = 1 + 4 + 3 + 4 + 2 = 14
    assert_eq!(&buf[0..4], &14u32.to_le_bytes());
    assert_eq!(buf[4], REQ_REGISTER_KEYS);
}

#[cfg(feature = "onion")]
#[test]
fn test_encode_register_keys_with_db_id() {
    let buf = encode_register_keys(&[1], &[2], 3);
    // payload_len = 1 + 4 + 1 + 4 + 1 + 1 = 12 (trailing db_id byte)
    assert_eq!(&buf[0..4], &12u32.to_le_bytes());
    assert_eq!(*buf.last().unwrap(), 3);
}

#[cfg(feature = "onion")]
#[test]
fn test_register_keys_ack_is_exact_and_errors_are_canonical() {
    assert!(decode_register_keys_ack(&[RESP_KEYS_ACK]).is_ok());
    assert!(matches!(
        decode_register_keys_ack(&[RESP_KEYS_ACK, 0]),
        Err(PirError::Decode(ref text)) if text.contains("trailing bytes")
    ));
    assert!(matches!(
        decode_register_keys_ack(&[0x91]),
        Err(PirError::UnexpectedResponse { .. })
    ));

    let message = b"authorization required";
    let mut error = vec![crate::protocol::RESP_ERROR];
    error.extend_from_slice(&(message.len() as u32).to_le_bytes());
    error.extend_from_slice(message);
    assert!(matches!(
        decode_register_keys_ack(&error),
        Err(PirError::ServerError(ref text)) if text.contains("authorization required")
    ));
}

#[cfg(feature = "onion")]
#[test]
fn test_encode_onionpir_batch_query() {
    let qs = vec![vec![0xaau8, 0xbb], vec![0xcc]];
    let buf = encode_onionpir_batch_query(REQ_ONIONPIR_INDEX_QUERY, 7, &qs, 0);
    // payload: variant(1) + round_id(2) + num_groups(1) + [len(4)+bytes]*
    let expected_payload_len = 1 + 2 + 1 + (4 + 2) + (4 + 1);
    assert_eq!(&buf[0..4], &(expected_payload_len as u32).to_le_bytes());
    assert_eq!(buf[4], REQ_ONIONPIR_INDEX_QUERY);
}

#[cfg(feature = "onion")]
#[test]
fn test_decode_onionpir_batch_result_roundtrip() {
    let qs = vec![vec![0x11, 0x22], vec![0x33]];
    let buf = encode_onionpir_batch_query(RESP_ONIONPIR_INDEX_RESULT, 7, &qs, 0);
    // Skip length prefix + variant byte.
    let decoded = decode_onionpir_batch_result(&buf[5..], 7, "test").unwrap();
    assert_eq!(decoded, qs);
}

#[cfg(feature = "onion")]
#[test]
fn test_decode_onionpir_batch_result_rejects_round_truncation_and_trailing() {
    let qs = vec![vec![0x11, 0x22], vec![0x33]];
    let buf = encode_onionpir_batch_query(RESP_ONIONPIR_INDEX_RESULT, 7, &qs, 0);
    assert!(matches!(
        decode_onionpir_batch_result(&buf[5..], 8, "test"),
        Err(PirError::Protocol(ref text)) if text.contains("round_id mismatch")
    ));

    let mut truncated = buf[5..].to_vec();
    truncated.pop();
    assert!(matches!(
        decode_onionpir_batch_result(&truncated, 7, "test"),
        Err(PirError::Decode(_))
    ));

    let mut trailing = buf[5..].to_vec();
    trailing.push(0xaa);
    assert!(matches!(
        decode_onionpir_batch_result(&trailing, 7, "test"),
        Err(PirError::Decode(ref text)) if text.contains("trailing bytes")
    ));

    let mut wrong_opcode = buf[4..].to_vec();
    wrong_opcode[0] = 0x91;
    assert!(matches!(
        decode_onionpir_batch_response(
            &wrong_opcode,
            RESP_ONIONPIR_INDEX_RESULT,
            7,
            2,
            "RESP_ONIONPIR_INDEX_RESULT",
        ),
        Err(PirError::UnexpectedResponse { .. })
    ));

    let message = b"authorization required";
    let mut error = vec![crate::protocol::RESP_ERROR];
    error.extend_from_slice(&(message.len() as u32).to_le_bytes());
    error.extend_from_slice(message);
    assert!(matches!(
        decode_onionpir_batch_response(
            &error,
            RESP_ONIONPIR_INDEX_RESULT,
            7,
            2,
            "RESP_ONIONPIR_INDEX_RESULT",
        ),
        Err(PirError::ServerError(ref text)) if text.contains("authorization required")
    ));

    assert!(matches!(
        decode_onionpir_batch_response(
            &buf[4..],
            RESP_ONIONPIR_INDEX_RESULT,
            7,
            1,
            "RESP_ONIONPIR_INDEX_RESULT",
        ),
        Err(PirError::Protocol(ref text)) if text.contains("result count mismatch")
    ));
}

#[cfg(feature = "onion")]
#[test]
fn test_scan_index_bin_hit() {
    // Single slot: tag=0x42, entry_id=7, byte_offset=100, num_entries=3
    let mut entry = vec![0u8; 15];
    entry[0..8].copy_from_slice(&0x42u64.to_le_bytes());
    entry[8..12].copy_from_slice(&7u32.to_le_bytes());
    entry[12..14].copy_from_slice(&100u16.to_le_bytes());
    entry[14] = 3;
    let ir = scan_index_bin(&entry, 0x42, 1, 15)
        .unwrap()
        .expect("should find");
    assert_eq!(ir.entry_id, 7);
    assert_eq!(ir.byte_offset, 100);
    assert_eq!(ir.num_entries, 3);
}

/// The builder marks a whale with `num_entries = 0x40`; the client must
/// read it as a whale, not as 64 packed entries starting at entry 0.
#[cfg(feature = "onion")]
#[test]
fn test_scan_index_bin_whale_flag() {
    let mut entry = vec![0u8; 15];
    entry[0..8].copy_from_slice(&0x42u64.to_le_bytes());
    entry[14] = 0x40;
    let ir = scan_index_bin(&entry, 0x42, 1, 15)
        .unwrap()
        .expect("should find");
    assert_eq!(ir.entry_id, 0);
    assert_eq!(ir.num_entries, 0);
}

#[cfg(feature = "onion")]
#[test]
fn test_scan_index_bin_miss() {
    let entry = vec![0u8; 15];
    assert!(scan_index_bin(&entry, 0x42, 1, 15).unwrap().is_none());
}

#[cfg(feature = "onion")]
#[test]
fn test_scan_index_bin_refuses_other_widths() {
    let wide = [0x42u8; 16];
    let tag = &wide[..8];
    let mut entry = vec![0u8; 15];
    entry[..8].copy_from_slice(tag);
    entry[8..12].copy_from_slice(&9u32.to_le_bytes());
    entry[12..14].copy_from_slice(&5000u16.to_le_bytes());
    entry[14] = 2;
    let ir = scan_index_bin_with_layout(&entry, tag, 1, 15)
        .unwrap()
        .expect("hit");
    assert_eq!(ir.entry_id, 9);
    assert_eq!(ir.byte_offset, 5000);
    assert_eq!(ir.num_entries, 2);
    // A second slot with the tag and another entry is ambiguous; the same
    // slot seen twice is not.
    let mut two = entry.repeat(3);
    two[15..23].fill(0x17);
    assert_eq!(
        scan_index_bin_with_layout(&two, tag, 3, 15)
            .unwrap()
            .unwrap()
            .entry_id,
        9
    );
    two[38..42].copy_from_slice(&10u32.to_le_bytes());
    assert!(matches!(
        scan_index_bin_with_layout(&two, tag, 3, 15),
        Err(PirError::VerificationFailed(ref message)) if message.contains("ambiguous")
    ));
    // A tag or a slot of another width is an error, not a miss.
    assert!(scan_index_bin_with_layout(&entry, &wide, 1, 15).is_err());
    assert!(scan_index_bin_with_layout(&entry, &wide, 1, 23).is_err());
    assert!(scan_index_bin_with_layout(&entry, tag, 1, 23).is_err());
}

/// The pre-chain-anchor CHUNK master seed.
#[cfg(feature = "onion")]
const LEGACY_CHUNK_SEED: u64 = 0xa3f7c2d918e4b065;

#[cfg(feature = "onion")]
#[test]
fn chunk_keys_follow_the_database_seed() {
    // An anchored build (generation 948454 and later) derives its CHUNK
    // cuckoo keys from the chain-derived master seed, exactly as the
    // builder and the web client do. Keys from the legacy constant
    // place entries in other bins, so the client fetched another
    // entry's chunk and decoded it as this address's UTXOs.
    let chain_seed = 0x5eed_0000_1234_abcd_u64;
    for group in [0usize, 7, 79] {
        let keys = chunk_derive_keys(chain_seed, group);
        for (h, key) in keys.iter().enumerate() {
            assert_eq!(
                *key,
                pir_core::hash::derive_cuckoo_key(chain_seed, group, h)
            );
        }
        assert_ne!(keys, chunk_derive_keys(LEGACY_CHUNK_SEED, group));
    }
    let (total, k_chunk, bins) = (200usize, 10usize, 256usize);
    let rev = build_chunk_reverse_index(total, k_chunk);
    let group = 3;
    let table = build_chunk_cuckoo_for_group(chain_seed, group, &rev, bins);
    let keys = chunk_derive_keys(chain_seed, group);
    for &eid in &rev[group] {
        let bin = find_in_chunk_cuckoo(&table, eid, &keys, bins).expect("placed");
        assert!(keys.iter().any(|&k| chunk_cuckoo_hash(eid, k, bins) == bin));
    }
}

#[cfg(feature = "onion")]
#[test]
fn test_chunk_cuckoo_roundtrip() {
    // Build a reverse index and cuckoo table, then verify every assigned
    // entry is findable. Load factor must be comfortably below 1.0 for
    // cuckoo to succeed — with total=200 and k_chunk=10 each group gets
    // ~60 entries (3 PBC hashes), so 256 bins gives ~23% load.
    let total = 200usize;
    let k_chunk = 10usize;
    let bins = 256usize;
    let rev = build_chunk_reverse_index(total, k_chunk);
    // Check all non-empty groups, not just the first — catches
    // regressions that only show up at higher loads.
    for (group, entries) in rev.iter().enumerate() {
        if entries.is_empty() {
            continue;
        }
        let table = build_chunk_cuckoo_for_group(LEGACY_CHUNK_SEED, group, &rev, bins);
        let keys = chunk_derive_keys(LEGACY_CHUNK_SEED, group);
        for &eid in entries {
            let bin = find_in_chunk_cuckoo(&table, eid, &keys, bins);
            assert!(
                bin.is_some(),
                "entry_id {} not found in group {} ({} entries, {} bins)",
                eid,
                group,
                entries.len(),
                bins
            );
        }
    }
}

/// Concurrency smoke test for the `unsafe impl Sync for SendClient`.
///
/// The Sync claim only covers the two `&self` methods on
/// `onionpir::Client`: `id` and `export_secret_key`. This test
/// exercises both from multiple threads sharing a single
/// `Arc<SendClient>`. If the `&self` FFI path touches any internal
/// mutable state that isn't protected by a lock (a
/// `mutable`-declared member, a non-thread-safe SEAL MemoryPool
/// operation, a static cache, etc.), we expect this to either
/// produce mismatched results, hang, or trip ASAN in CI.
///
/// The test is a smoke test, not a proof — data races in SEAL
/// could be demonic enough to only show up under load or with a
/// particular allocator state. CI runs under tsan would make this
/// considerably stronger, but the full SEAL stack is not tsan-clean
/// (OpenMP is already tsan-unfriendly), so the lightweight check is
/// the best we can do in-tree.
///
/// Gated behind `feature = "onion"` because it constructs a real
/// `onionpir::Client`, which requires the SEAL C++ toolchain.
#[cfg(feature = "onion")]
#[test]
fn test_send_client_sync_smoke() {
    use std::sync::Arc;
    use std::thread;

    // Tiny num_entries so this is cheap. We only call `&self` methods.
    let client = onionpir::Client::new(1 << 10);
    let expected_id = client.id();
    let expected_sk = client.export_secret_key();
    let shared = Arc::new(SendClient(client));

    let handles: Vec<_> = (0..8)
        .map(|t| {
            let s = Arc::clone(&shared);
            let exp_id = expected_id;
            let exp_sk = expected_sk.clone();
            thread::spawn(move || {
                // Alternate between `id` and `export_secret_key` across
                // threads so both `&self` FFI entry points are hit.
                for i in 0..50 {
                    if (t + i) % 2 == 0 {
                        assert_eq!(s.0.id(), exp_id, "id() disagrees across threads");
                    } else {
                        let sk = s.0.export_secret_key();
                        assert_eq!(sk, exp_sk, "export_secret_key() disagrees across threads");
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join()
            .expect("thread panicked — possible data race in &self FFI path");
    }
}

/// C2 (docs/history/CODE_REVIEW_2026-06.md): malformed varints in
/// server-controlled entry bytes must surface as `PirError::Decode`,
/// never a panic — mirrors the equivalent tests in `dpf.rs` /
/// `harmony.rs`.
#[cfg(feature = "onion")]
#[test]
fn test_decode_utxo_entries_malformed_varint_is_decode_error() {
    // Count varint runs past 64 bits (previously panicked).
    let err = decode_utxo_entries(&[0xFF; 16]).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    // Count varint never terminates before the data ends.
    let err = decode_utxo_entries(&[0x80]).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    // Valid count + txid, then a vout varint cut mid-stream.
    let mut data = Vec::new();
    pir_core::codec::write_varint(1, &mut data);
    data.extend_from_slice(&[0xAB; 32]);
    data.push(0x80); // dangling continuation bit
    let err = decode_utxo_entries(&data).unwrap_err();
    assert!(matches!(err, PirError::Decode(_)), "got {err:?}");

    // Honest data still decodes.
    let mut data = Vec::new();
    pir_core::codec::write_varint(1, &mut data);
    data.extend_from_slice(&[0x44; 32]);
    pir_core::codec::write_varint(2, &mut data); // vout
    pir_core::codec::write_varint(31_337, &mut data); // amount
    let entries = decode_utxo_entries(&data).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].vout, 2);
    assert_eq!(entries[0].amount_sats, 31_337);
    assert!(decode_utxo_entries(&[]).unwrap().is_empty());
}

/// Demonstrates the test-injection escape hatch: a client built with a
/// [`MockTransport`](crate::transport::mock::MockTransport) reports
/// `is_connected()` without ever opening a real socket. This is the
/// core value prop of the `PirTransport` trait.
#[test]
fn connect_with_transport_marks_connected() {
    use crate::transport::mock::MockTransport;
    let mut client = OnionClient::new("wss://mock-onion");
    assert!(!client.is_connected());
    client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));
    assert!(client.is_connected());
}

#[test]
fn replacing_transport_invalidates_all_session_bindings() {
    use crate::transport::mock::MockTransport;

    let db = proof_test_db(10_273, 20_547, 948_454);
    let mut client = OnionClient::new("wss://mock-onion");
    client.connect_with_transport(Box::new(MockTransport::new("wss://old-session")));
    seed_test_session_bindings(&mut client, &db);

    assert!(client.catalog.is_some());
    assert!(client.proof_catalog.is_some());
    assert!(client.verified_database_roots(db.db_id).is_some());
    assert!(client.verified_tree_tops.contains(&db.db_id));
    assert!(!client.onion_params.is_empty());
    assert!(client.info_json.is_some());
    #[cfg(feature = "onion")]
    {
        assert!(!client.onion_merkle.is_empty());
        assert!(client.fhe.is_some());
    }

    client.connect_with_transport(Box::new(MockTransport::new("wss://new-session")));

    assert!(client.is_connected());
    assert!(client.catalog.is_none());
    assert!(client.proof_catalog.is_none());
    assert!(client.verified_database_roots(db.db_id).is_none());
    assert!(client.verified_tree_tops.is_empty());
    assert!(client.onion_params.is_empty());
    assert!(client.info_json.is_none());
    #[cfg(feature = "onion")]
    {
        assert!(client.onion_merkle.is_empty());
        assert!(client.fhe.is_none());
    }
}

#[tokio::test]
async fn duplicate_connect_is_idempotent_and_preserves_live_session() {
    use crate::transport::mock::MockTransport;

    let db = proof_test_db(10_273, 20_547, 948_454);
    let mut client = OnionClient::new("wss://must-not-be-dialed");
    client.connect_with_transport(Box::new(MockTransport::new("wss://live-session")));
    seed_test_session_bindings(&mut client, &db);

    client.connect().await.unwrap();

    assert!(client.is_connected());
    assert!(client.catalog.is_some());
    assert!(client.proof_catalog.is_some());
    assert!(client.verified_database_roots(db.db_id).is_some());
    assert!(client.verified_tree_tops.contains(&db.db_id));
    #[cfg(feature = "onion")]
    {
        assert!(!client.onion_merkle.is_empty());
        assert!(client.fhe.is_some());
    }
}

// ─── Tracing smoke test ──────────────────────────────────────────────
//
// Companion to `tracing_instrument_emits_backend_field_for_dpf` in
// `dpf.rs` — proves the OnionClient span carries `backend="onion"`
// so future maintainers can find OnionPIR-specific traces via a
// single `backend=onion` filter.

#[derive(Clone)]
struct BufferWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
    type Writer = BufferWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn tracing_instrument_emits_backend_field_for_onion() {
    use crate::transport::mock::MockTransport;
    use tracing_subscriber::fmt;

    let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = fmt::Subscriber::builder()
        .with_span_events(fmt::format::FmtSpan::CLOSE)
        .with_writer(BufferWriter(buf.clone()))
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        let mut client = OnionClient::new("wss://mock-onion");
        client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));
    });

    let captured = String::from_utf8(buf.lock().unwrap().clone())
        .expect("tracing writer produced valid UTF-8");
    assert!(
        captured.contains("connect_with_transport"),
        "expected span name in captured output, got: {}",
        captured
    );
    assert!(
        captured.contains("backend=\"onion\""),
        "expected backend=\"onion\" field in captured output, got: {}",
        captured
    );
}

// ─── Metrics recorder tests ─────────────────────────────────────────────
//
// Companion to the DPF/Harmony metrics tests. OnionClient has a
// single transport (no hint/query split), so the `connects`
// counter tops out at 1 here where DPF/Harmony top out at 2.

/// Installing a recorder *before* `connect_with_transport` must
/// fire exactly one `on_connect` callback for OnionClient's single
/// transport, and must propagate the recorder to that transport so
/// subsequent per-frame byte callbacks flow through.
#[test]
fn metrics_recorder_fires_on_connect_via_inject_onion() {
    use crate::transport::mock::MockTransport;
    use pir_sdk::AtomicMetrics;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_metrics_recorder(Some(recorder.clone()));

    client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));

    let snap = recorder.snapshot();
    assert_eq!(
        snap.connects, 1,
        "expected one on_connect for OnionClient's single transport"
    );
    assert_eq!(snap.disconnects, 0);
}

/// `disconnect` fires a single `on_disconnect` — same semantic as
/// DPF/Harmony, the signal is "client left the connected state".
#[tokio::test]
async fn metrics_recorder_fires_on_disconnect_onion() {
    use crate::transport::mock::MockTransport;
    use pir_sdk::AtomicMetrics;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_metrics_recorder(Some(recorder.clone()));

    client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));
    client.disconnect().await.unwrap();

    let snap = recorder.snapshot();
    assert_eq!(snap.connects, 1);
    assert_eq!(snap.disconnects, 1);
}

/// Installing the recorder *after* `connect_with_transport` still
/// propagates the handle to the transport. Drive a `send` through
/// the conn directly — it must fire `on_bytes_sent("onion", N)`
/// on the recorder even though it was installed post-connect.
#[tokio::test]
async fn metrics_recorder_propagates_to_transport_after_connect_onion() {
    use crate::transport::mock::MockTransport;
    use crate::transport::PirTransport;
    use pir_sdk::AtomicMetrics;

    let mut client = OnionClient::new("wss://mock-onion");
    client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));

    // Install the recorder post-connect.
    let recorder = Arc::new(AtomicMetrics::new());
    client.set_metrics_recorder(Some(recorder.clone()));

    // Drive one send through the transport directly.
    client
        .conn
        .as_mut()
        .unwrap()
        .send(vec![1, 2, 3, 4, 5, 6, 7])
        .await
        .unwrap();

    let snap = recorder.snapshot();
    assert_eq!(snap.bytes_sent, 7);
    assert_eq!(snap.frames_sent, 1);
}

/// `set_metrics_recorder(None)` silences both the client-level and
/// transport-level callbacks.
#[tokio::test]
async fn metrics_recorder_uninstall_silences_everything_onion() {
    use crate::transport::mock::MockTransport;
    use crate::transport::PirTransport;
    use pir_sdk::AtomicMetrics;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_metrics_recorder(Some(recorder.clone()));
    client.connect_with_transport(Box::new(MockTransport::new("wss://mock-onion")));

    // Uninstall mid-session.
    client.set_metrics_recorder(None);
    // Neither the client-level disconnect callback nor the
    // transport-level send callback should fire now.
    client
        .conn
        .as_mut()
        .unwrap()
        .send(vec![9; 42])
        .await
        .unwrap();
    client.disconnect().await.unwrap();

    let snap = recorder.snapshot();
    // Only the pre-uninstall connect tick survives.
    assert_eq!(snap.connects, 1);
    assert_eq!(snap.disconnects, 0);
    assert_eq!(snap.bytes_sent, 0);
    assert_eq!(snap.frames_sent, 0);
}

/// `fire_query_start` returns `Some(Instant)` only when a recorder
/// is installed — keeps the no-recorder path at zero overhead.
#[test]
fn fire_query_start_returns_instant_only_when_recorder_installed_onion() {
    use pir_sdk::AtomicMetrics;

    let mut client = OnionClient::new("wss://mock-onion");
    assert!(client.fire_query_start(0, 10).is_none());

    let recorder = Arc::new(AtomicMetrics::new());
    client.set_metrics_recorder(Some(recorder));
    assert!(client.fire_query_start(0, 10).is_some());
}

/// `fire_query_end` records non-zero duration when threading the
/// captured `Instant`. We sleep a few ms to make the measured
/// duration distinguishable from clock jitter.
#[test]
fn fire_query_end_records_non_zero_duration_with_recorder_onion() {
    use pir_sdk::AtomicMetrics;
    use std::thread::sleep;
    use std::time::Duration as StdDuration;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_metrics_recorder(Some(recorder.clone()));

    let started = client.fire_query_start(0, 10);
    assert!(started.is_some());
    sleep(StdDuration::from_millis(5));
    client.fire_query_end(0, 10, true, started);

    let snap = recorder.snapshot();
    assert_eq!(snap.queries_started, 1);
    assert_eq!(snap.queries_completed, 1);
    assert!(
        snap.min_query_latency_micros >= 1_000,
        "expected min_query_latency_micros >= 1000, got {}",
        snap.min_query_latency_micros
    );
}

/// `fire_query_end` with `started_at = None` records `Duration::ZERO`
/// — best-effort observation per [`PirMetrics::on_query_end`].
#[test]
fn fire_query_end_with_none_start_records_zero_duration_onion() {
    use pir_sdk::AtomicMetrics;

    let recorder = Arc::new(AtomicMetrics::new());
    let mut client = OnionClient::new("wss://mock-onion");

    let started = client.fire_query_start(0, 10); // None (no recorder yet)
    client.set_metrics_recorder(Some(recorder.clone()));
    client.fire_query_end(0, 10, true, started);

    let snap = recorder.snapshot();
    assert_eq!(snap.queries_completed, 1);
    assert_eq!(snap.min_query_latency_micros, 0);
    assert_eq!(snap.max_query_latency_micros, 0);
}

// ─── Leakage recorder wiring ────────────────────────────────────────────

/// `record_round` emits to an installed buffering recorder.
#[test]
fn leakage_recorder_records_via_helper_onion() {
    use pir_sdk::BufferingLeakageRecorder;

    let rec = Arc::new(BufferingLeakageRecorder::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_leakage_recorder(Some(rec.clone()));

    // OnionPIR INDEX shape: items[g] = INDEX_CUCKOO_NUM_HASHES = 2
    // (matches DPF) — captures the Merkle INDEX item-count symmetry
    // invariant in profile form.
    client.record_round(RoundProfile {
        kind: RoundKind::Index,
        server_id: 0,
        db_id: Some(0),
        request_bytes: 1024,
        response_bytes: 4096,
        items: vec![2; 75],
    });

    let snap = rec.snapshot();
    assert_eq!(snap.len(), 1);
    assert!(matches!(snap[0].kind, RoundKind::Index));
    assert_eq!(snap[0].server_id, 0); // Onion is single-server
    assert_eq!(snap[0].items.len(), 75);
    assert!(snap[0].items.iter().all(|&x| x == 2));
}

/// `set_leakage_recorder(None)` silences subsequent emissions.
#[test]
fn leakage_recorder_uninstall_silences_onion() {
    use pir_sdk::BufferingLeakageRecorder;

    let rec = Arc::new(BufferingLeakageRecorder::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_leakage_recorder(Some(rec.clone()));
    client.set_leakage_recorder(None);

    client.record_round(RoundProfile {
        kind: RoundKind::OnionKeyRegister,
        server_id: 0,
        db_id: Some(0),
        request_bytes: 100_000,
        response_bytes: 5,
        items: Vec::new(),
    });

    assert!(rec.is_empty());
}

/// Driving a real `fetch_server_info` through `MockTransport` emits
/// exactly one `Info` round on server 0. Proves the wiring at the
/// actual emission site.
#[tokio::test]
async fn leakage_recorder_captures_info_round_end_to_end_onion() {
    use crate::transport::mock::MockTransport;
    use pir_sdk::BufferingLeakageRecorder;

    let rec = Arc::new(BufferingLeakageRecorder::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_leakage_recorder(Some(rec.clone()));

    // Construct a minimal valid REQ_GET_INFO_JSON response. The
    // payload is a JSON blob; `fetch_server_info` parses it via
    // `parse_onion_params_per_db`. We need at least one valid DB
    // entry, otherwise the function errors out before recording the
    // round. To keep the test focused on the leakage-recorder wiring
    // (which fires regardless of parse outcome), build a JSON that
    // has at least one OnionPIR entry.
    let json = r#"{"main":{"backend":"onionpir","index_bins":1024,"chunk_bins":2048,"index_k":75,"chunk_k":80,"tag_seed":0,"index_slots_per_bin":4,"index_slot_size":13,"chunk_slot_size":44,"total_packed":1000}}"#;
    let payload_len = (1 + json.len()) as u32;
    let mut info_resp = Vec::with_capacity(4 + 1 + json.len());
    info_resp.extend_from_slice(&payload_len.to_le_bytes());
    info_resp.push(0x03); // RESP_GET_INFO_JSON
    info_resp.extend_from_slice(json.as_bytes());
    let total_response_size = info_resp.len() as u64;

    let mut mock = MockTransport::new("wss://mock-onion");
    mock.enqueue_response(info_resp);

    client.connect_with_transport(Box::new(mock));
    // `fetch_server_info` may or may not succeed depending on whether
    // the JSON triggers the catalog fallback path; we only care that
    // the Info round was recorded before any failure.
    let _ = client.fetch_server_info().await;

    let snap = rec.snapshot();
    assert!(!snap.is_empty(), "expected at least one Info round");
    let r = &snap[0];
    assert!(matches!(r.kind, RoundKind::Info));
    assert_eq!(r.server_id, 0); // Onion single-server
    assert_eq!(r.db_id, None);
    // request: REQ_GET_INFO_JSON is `[4B len=1][1B 0x03]` = 5 bytes.
    assert_eq!(r.request_bytes, 5);
    // response: full wire frame = 4 (length prefix) + 1 (variant) + json.
    assert_eq!(r.response_bytes, total_response_size);
    assert!(r.items.is_empty());
}

/// Leakage and metrics recorders coexist independently.
#[tokio::test]
async fn leakage_and_metrics_recorders_are_independent_onion() {
    use crate::transport::mock::MockTransport;
    use pir_sdk::{AtomicMetrics, BufferingLeakageRecorder};

    let leakage = Arc::new(BufferingLeakageRecorder::new());
    let metrics = Arc::new(AtomicMetrics::new());
    let mut client = OnionClient::new("wss://mock-onion");
    client.set_leakage_recorder(Some(leakage.clone()));
    client.set_metrics_recorder(Some(metrics.clone()));

    let json = r#"{"main":{"backend":"onionpir","index_bins":1024,"chunk_bins":2048,"index_k":75,"chunk_k":80,"tag_seed":0,"index_slots_per_bin":4,"index_slot_size":13,"chunk_slot_size":44,"total_packed":1000}}"#;
    let payload_len = (1 + json.len()) as u32;
    let mut info_resp = Vec::with_capacity(4 + 1 + json.len());
    info_resp.extend_from_slice(&payload_len.to_le_bytes());
    info_resp.push(0x03);
    info_resp.extend_from_slice(json.as_bytes());

    let mut mock = MockTransport::new("wss://mock-onion");
    mock.enqueue_response(info_resp);

    client.connect_with_transport(Box::new(mock));
    let _ = client.fetch_server_info().await;

    // Leakage saw the Info round.
    assert!(!leakage.is_empty());
    // Metrics saw byte counts via the transport.
    let snap = metrics.snapshot();
    assert!(snap.bytes_sent > 0);
    assert!(snap.bytes_received > 0);
}
