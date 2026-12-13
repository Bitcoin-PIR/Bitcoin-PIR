use super::*;
use crate::protocol::{REQ_GET_DB_CATALOG_V2, RESP_DB_CATALOG_V2};
use crate::transport::PirTransport;
use async_trait::async_trait;
use pir_core::cuckoo::HeaderAnchor;
use pir_core::seeds::{ChainAnchor as CoreChainAnchor, DeltaAnchor, DeltaSeeds, SnapshotSeeds};
use pir_db_attest::{ChainAnchor, RootBundlePayload};
use pir_sdk::PirResult;
use sha2::{Digest, Sha256};

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn sample_bundle() -> (DatabaseProofBundle, DatabaseInfo) {
    let roots = vec![
        pir_db_attest::NamedRoot {
            label: "merkle/bucket/super_root".into(),
            root: [7u8; 32],
        },
        pir_db_attest::NamedRoot {
            label: "merkle/onion/super_root".into(),
            root: [8u8; 32],
        },
    ];
    let payload = RootBundlePayload {
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Delta,
        from_anchor: ChainAnchor {
            block_hash: [3u8; 32],
            height: 940_611,
        },
        anchor: ChainAnchor {
            block_hash: [4u8; 32],
            height: 948_454,
        },
        utxo_muhash: [5u8; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: [6u8; 32],
        issued_at: 1_700_000_000,
        roots,
    };
    let root_bundle_payload = payload.encode().unwrap();
    let database_manifest_sha256 = b"database manifest\n".to_vec();
    let all_artifacts_manifest_sha256 = b"all artifacts\n".to_vec();
    let server_db_manifest_toml = b"[[file]]\npath='batch_pir_cuckoo.bin'\n".to_vec();
    let evidence = pir_db_attest::BuildEvidence {
        version: pir_db_attest::EVIDENCE_VERSION_V1,
        builder_git_commit: "abc123".into(),
        builder_binary_sha256: [1u8; 32],
        tee_platform: "sev-snp".into(),
        tee_image_measurement: Vec::new(),
        core_version: "Bitcoin Core v31.0.0".into(),
        snapshot_sha256: [2u8; 32],
        snapshot_bytes: 42,
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Delta,
        from_anchor: ChainAnchor {
            block_hash: [3u8; 32],
            height: 940_611,
        },
        anchor: ChainAnchor {
            block_hash: [4u8; 32],
            height: 948_454,
        },
        utxo_muhash: [5u8; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: [6u8; 32],
        index_bins_per_table: 53_282,
        chunk_bins_per_table: 112_332,
        onion_entry_size: 3328,
        bucket_super_root: [7u8; 32],
        onion_super_root: [8u8; 32],
        root_bundle_payload_sha256: sha256(&root_bundle_payload),
        signed_root_bundle_sha256: None,
        database_manifest_sha256: sha256(&database_manifest_sha256),
        all_artifacts_manifest_sha256: sha256(&all_artifacts_manifest_sha256),
        server_db_manifest_sha256: sha256(&server_db_manifest_toml),
        evidence_mode: pir_db_attest::EvidenceMode::FullBuild,
        predecessor_evidence_sha256: None,
        predecessor_report_sha256: None,
        onion_layout_v2: None,
    };
    let build_evidence = evidence.encode().unwrap();
    let report_data = pir_db_attest::report_data_for_evidence_bytes(
        pir_db_attest::EVIDENCE_VERSION_V1,
        &build_evidence,
    )
    .unwrap();
    let mut sev_snp_report = vec![
        0u8;
        pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET
            + pir_db_attest::SEV_SNP_REPORT_DATA_LEN
    ];
    sev_snp_report[pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET
        ..pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET + pir_db_attest::SEV_SNP_REPORT_DATA_LEN]
        .copy_from_slice(&report_data);

    let bundle = DatabaseProofBundle {
        db_id: 1,
        build_evidence,
        root_bundle_payload,
        sev_snp_report,
        database_manifest_sha256,
        all_artifacts_manifest_sha256,
        server_db_manifest_toml,
    };
    let catalog_anchor = DeltaAnchor {
        from: CoreChainAnchor {
            block_hash: [3u8; 32],
            block_height: 940_611,
        },
        to: CoreChainAnchor {
            block_hash: [4u8; 32],
            block_height: 948_454,
        },
    };
    let seeds = DeltaSeeds::derive(&catalog_anchor);
    let db_info = DatabaseInfo {
        db_id: 1,
        kind: DatabaseKind::Delta {
            base_height: 940_611,
        },
        name: "delta_940611_948454".into(),
        height: 948_454,
        index_bins: 53_282,
        chunk_bins: 112_332,
        index_k: pir_core::params::K as u8,
        chunk_k: pir_core::params::K_CHUNK as u8,
        tag_seed: seeds.index_tag,
        dpf_n_index: 16,
        dpf_n_chunk: 17,
        has_bucket_merkle: true,
        index_master_seed: seeds.index_master,
        chunk_master_seed: seeds.chunk_master,
        anchor_kind: 2,
        anchor_bytes: catalog_anchor.to_bytes().to_vec(),
        schema: pir_sdk::DbSchema::V2,
    };
    (bundle, db_info)
}

fn sample_bundle_v2() -> (DatabaseProofBundle, DatabaseInfo) {
    let (mut bundle, db_info) = sample_bundle();
    let mut evidence = pir_db_attest::BuildEvidence::decode(&bundle.build_evidence).unwrap();
    let layout = OnionQueryLayoutV2::current(116_030, 965, 4_792, 3_328);
    let params = BuildParamsV2 {
        index_bins_per_table: evidence.index_bins_per_table,
        chunk_bins_per_table: evidence.chunk_bins_per_table,
        onion: layout,
    };
    let mut payload = RootBundlePayload::decode(&bundle.root_bundle_payload).unwrap();
    payload.params_hash = params.params_hash();
    bundle.root_bundle_payload = payload.encode().unwrap();
    evidence.version = EVIDENCE_VERSION_V2;
    evidence.evidence_mode = pir_db_attest::EvidenceMode::ReattestExisting;
    evidence.predecessor_evidence_sha256 = Some([9u8; 32]);
    evidence.predecessor_report_sha256 = Some([10u8; 32]);
    evidence.onion_layout_v2 = Some(layout);
    evidence.params_hash = params.params_hash();
    evidence.root_bundle_payload_sha256 = sha256(&bundle.root_bundle_payload);
    bundle.build_evidence = evidence.encode().unwrap();
    let report_data =
        pir_db_attest::report_data_for_evidence_bytes(EVIDENCE_VERSION_V2, &bundle.build_evidence)
            .unwrap();
    bundle.sev_snp_report[pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET
        ..pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET + pir_db_attest::SEV_SNP_REPORT_DATA_LEN]
        .copy_from_slice(&report_data);
    (bundle, db_info)
}

/// Re-encode `evidence` into `bundle` and re-bind the SEV-SNP REPORT_DATA.
fn rebind_evidence(bundle: &mut DatabaseProofBundle, evidence: &pir_db_attest::BuildEvidence) {
    bundle.build_evidence = evidence.encode().unwrap();
    let report_data =
        pir_db_attest::report_data_for_evidence_bytes(evidence.version, &bundle.build_evidence)
            .unwrap();
    bundle.sev_snp_report[pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET
        ..pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET + pir_db_attest::SEV_SNP_REPORT_DATA_LEN]
        .copy_from_slice(&report_data);
}

/// `(tag, index master, chunk master)` for `anchor` in the DB V2 (`seed/v1`)
/// or DB V3 (`seed/v2`) domain.
fn anchor_seeds(anchor: HeaderAnchor, v3: bool) -> (u64, u64, u64) {
    match anchor {
        HeaderAnchor::Snapshot(a) => {
            let s = if v3 {
                SnapshotSeeds::derive_v3(&a)
            } else {
                SnapshotSeeds::derive(&a)
            };
            (s.index_tag, s.index_master, s.chunk_master)
        }
        HeaderAnchor::Delta(a) => {
            let s = if v3 {
                DeltaSeeds::derive_v3(&a)
            } else {
                DeltaSeeds::derive(&a)
            };
            (s.index_tag, s.index_master, s.chunk_master)
        }
    }
}

fn with_seeds(db_info: &DatabaseInfo, v3: bool) -> DatabaseInfo {
    let (tag_seed, index_master_seed, chunk_master_seed) =
        anchor_seeds(db_info.chain_anchor().unwrap(), v3);
    DatabaseInfo {
        tag_seed,
        index_master_seed,
        chunk_master_seed,
        ..db_info.clone()
    }
}

/// A DB V3 proof for the delta of `sample_bundle`, or for a snapshot at its
/// tip. The Onion bin counts differ from the DPF ones, as in any real build.
fn sample_bundle_v3(snapshot: bool) -> (DatabaseProofBundle, DatabaseInfo) {
    let (mut bundle, mut db_info) = sample_bundle();
    let mut evidence = pir_db_attest::BuildEvidence::decode(&bundle.build_evidence).unwrap();
    let mut payload = RootBundlePayload::decode(&bundle.root_bundle_payload).unwrap();
    if snapshot {
        let origin = ChainAnchor {
            block_hash: [0u8; 32],
            height: 0,
        };
        evidence.build_kind = BuildKind::Snapshot;
        evidence.from_anchor = origin;
        payload.build_kind = BuildKind::Snapshot;
        payload.from_anchor = origin;
        db_info.kind = DatabaseKind::Full;
        db_info.anchor_kind = 1;
        db_info.anchor_bytes = CoreChainAnchor {
            block_hash: [4u8; 32],
            block_height: 948_454,
        }
        .to_bytes()
        .to_vec();
    }
    db_info.schema = DbSchema::V3;
    let db_info = with_seeds(&db_info, true);

    let layout = OnionQueryLayoutV2::v3(116_030, 965, 4_792, 3_328);
    let params = BuildParamsV3::current(
        evidence.index_bins_per_table,
        evidence.chunk_bins_per_table,
        layout,
    );
    payload.params_hash = params.params_hash();
    bundle.root_bundle_payload = payload.encode().unwrap();
    evidence.version = EVIDENCE_VERSION_V3;
    evidence.onion_layout_v2 = Some(layout);
    evidence.params_hash = params.params_hash();
    evidence.root_bundle_payload_sha256 = sha256(&bundle.root_bundle_payload);
    rebind_evidence(&mut bundle, &evidence);
    (bundle, db_info)
}

fn encode_proof_response_version(
    bundle: &DatabaseProofBundle,
    version: u16,
    opcode: u8,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&version.to_le_bytes());
    body.push(bundle.db_id);
    lp(&mut body, &bundle.build_evidence);
    lp(&mut body, &bundle.root_bundle_payload);
    lp(&mut body, &bundle.sev_snp_report);
    lp(&mut body, &bundle.database_manifest_sha256);
    lp(&mut body, &bundle.all_artifacts_manifest_sha256);
    lp(&mut body, &bundle.server_db_manifest_toml);
    let mut response = vec![opcode];
    response.extend_from_slice(&body);
    response
}

fn encode_proof_response(bundle: &DatabaseProofBundle) -> Vec<u8> {
    encode_proof_response_version(bundle, DATABASE_PROOF_BUNDLE_VERSION, RESP_DB_PROOF)
}

fn encode_catalog_response(db: &DatabaseInfo) -> Vec<u8> {
    let mut response = vec![RESP_DB_CATALOG_V2];
    response.push(1); // num_dbs
    response.push(db.db_id);
    response.push(match db.kind {
        DatabaseKind::Full => 0,
        DatabaseKind::Delta { .. } => 1,
    });
    response.push(db.name.len() as u8);
    response.extend_from_slice(db.name.as_bytes());
    response.extend_from_slice(&db.base_height().to_le_bytes());
    response.extend_from_slice(&db.height.to_le_bytes());
    response.extend_from_slice(&db.index_bins.to_le_bytes());
    response.extend_from_slice(&db.chunk_bins.to_le_bytes());
    response.push(db.index_k);
    response.push(db.chunk_k);
    response.extend_from_slice(&db.tag_seed.to_le_bytes());
    response.push(db.dpf_n_index);
    response.push(db.dpf_n_chunk);
    response.push(if db.has_bucket_merkle { 1 } else { 0 });
    response.push(0x01); // CATALOG_EXT_V1
    response.extend_from_slice(&db.index_master_seed.to_le_bytes());
    response.extend_from_slice(&db.chunk_master_seed.to_le_bytes());
    response.push(db.anchor_kind);
    response.extend_from_slice(&db.anchor_bytes);
    response
}

struct CannedTransport {
    replies: std::collections::VecDeque<Vec<u8>>,
    requests: Vec<Vec<u8>>,
}

impl CannedTransport {
    fn new(replies: Vec<Vec<u8>>) -> Self {
        Self {
            replies: replies.into(),
            requests: Vec::new(),
        }
    }
}

#[async_trait]
impl PirTransport for CannedTransport {
    async fn send(&mut self, _data: Vec<u8>) -> PirResult<()> {
        Ok(())
    }

    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        unimplemented!()
    }

    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        self.requests.push(request.to_vec());
        self.replies
            .pop_front()
            .ok_or_else(|| PirError::ServerError("no canned reply".into()))
    }

    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }

    fn url(&self) -> &str {
        "canned://db-proof"
    }
}

#[test]
fn decode_database_proof_response_roundtrip() {
    let (bundle, _) = sample_bundle();
    let response = encode_proof_response(&bundle);

    assert_eq!(decode_database_proof_response(&response).unwrap(), bundle);
}

#[test]
fn v2_verifier_recomputes_and_returns_typed_onion_layout() {
    let (bundle, db_info) = sample_bundle_v2();
    let response =
        encode_proof_response_version(&bundle, DATABASE_PROOF_BUNDLE_VERSION_V2, RESP_DB_PROOF_V2);
    let verified =
        verify_database_proof_v2_response(&db_info, &response, &DatabaseProofPolicy::mainnet())
            .unwrap();
    let layout = verified.onion_layout_v2.unwrap();
    assert_eq!(layout.total_packed_entries, 116_030);
    assert_eq!(layout.index_bins_per_table, 965);
    assert_eq!(layout.chunk_bins_per_table, 4_792);
}

#[test]
fn v2_verifier_never_falls_back_to_v1() {
    let (bundle, db_info) = sample_bundle();
    let response = encode_proof_response(&bundle);
    let err =
        verify_database_proof_v2_response(&db_info, &response, &DatabaseProofPolicy::mainnet())
            .unwrap_err();
    assert!(matches!(err, PirError::UnexpectedResponse { .. }));
}

#[test]
fn v2_verifier_rejects_layout_not_committed_by_params_hash() {
    let (mut bundle, db_info) = sample_bundle_v2();
    let mut evidence = pir_db_attest::BuildEvidence::decode(&bundle.build_evidence).unwrap();
    evidence
        .onion_layout_v2
        .as_mut()
        .unwrap()
        .chunk_bins_per_table += 1;
    bundle.build_evidence = evidence.encode().unwrap();
    let report_data =
        pir_db_attest::report_data_for_evidence_bytes(EVIDENCE_VERSION_V2, &bundle.build_evidence)
            .unwrap();
    bundle.sev_snp_report[pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET
        ..pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET + pir_db_attest::SEV_SNP_REPORT_DATA_LEN]
        .copy_from_slice(&report_data);
    let response =
        encode_proof_response_version(&bundle, DATABASE_PROOF_BUNDLE_VERSION_V2, RESP_DB_PROOF_V2);
    let err =
        verify_database_proof_v2_response(&db_info, &response, &DatabaseProofPolicy::mainnet())
            .unwrap_err();
    assert!(err.to_string().contains("params_hash_v2 mismatch"));
}

#[tokio::test]
async fn fetch_catalog_and_v2_proof_over_transport() {
    let (bundle, db_info) = sample_bundle_v2();
    let mut transport = CannedTransport::new(vec![
        encode_catalog_response(&db_info),
        encode_proof_response_version(&bundle, DATABASE_PROOF_BUNDLE_VERSION_V2, RESP_DB_PROOF_V2),
    ]);

    let catalog = fetch_database_catalog(&mut transport).await.unwrap();
    assert_eq!(catalog.databases.len(), 1);
    let catalog_db = &catalog.databases[0];
    assert_eq!(catalog_db.db_id, db_info.db_id);
    assert_eq!(catalog_db.name, db_info.name);
    assert_eq!(catalog_db.base_height(), db_info.base_height());
    assert_eq!(catalog_db.height, db_info.height);
    assert_eq!(catalog_db.index_bins, db_info.index_bins);
    assert_eq!(catalog_db.chunk_bins, db_info.chunk_bins);
    assert_eq!(catalog_db.index_k, db_info.index_k);
    assert_eq!(catalog_db.chunk_k, db_info.chunk_k);
    assert_eq!(catalog_db.has_bucket_merkle, db_info.has_bucket_merkle);

    let fetched = fetch_database_proof_v2(&mut transport, 1).await.unwrap();
    assert_eq!(fetched, bundle);
    let verified = verify_database_proof_v2(
        &catalog.databases[0],
        &fetched,
        &DatabaseProofPolicy::mainnet(),
    )
    .unwrap();
    assert_eq!(verified.muhash, [5u8; 32]);
    assert_eq!(verified.bucket_super_root, [7u8; 32]);

    assert_eq!(transport.requests.len(), 2);
    assert_eq!(transport.requests[0][4], REQ_GET_DB_CATALOG_V2);
    assert_eq!(transport.requests[1][4], REQ_GET_DB_PROOF_V2);
    assert_eq!(transport.requests[1][5], 1);

    let (legacy, _) = sample_bundle();
    let mut legacy_transport = CannedTransport::new(vec![encode_proof_response(&legacy)]);
    let error = fetch_database_proof_v2(&mut legacy_transport, 1)
        .await
        .unwrap_err();
    assert!(matches!(error, PirError::UnexpectedResponse { .. }));
    assert_eq!(legacy_transport.requests.len(), 1);
}

fn error_response(message: &str) -> Vec<u8> {
    let mut response = vec![RESP_ERROR];
    response.extend_from_slice(&(message.len() as u32).to_le_bytes());
    response.extend_from_slice(message.as_bytes());
    response
}

#[tokio::test]
async fn fetch_any_asks_for_v2_first_and_v1_only_after_a_server_error() {
    // A v2 proof: one request.
    let (v2, _) = sample_bundle_v2();
    let v2_response =
        encode_proof_response_version(&v2, DATABASE_PROOF_BUNDLE_VERSION_V2, RESP_DB_PROOF_V2);
    let mut transport = CannedTransport::new(vec![v2_response]);
    assert_eq!(
        fetch_database_proof_any(&mut transport, 1).await.unwrap(),
        v2
    );
    assert_eq!(transport.requests.len(), 1);
    assert_eq!(transport.requests[0][4], REQ_GET_DB_PROOF_V2);

    // No v2 proof on the server: the v1 request follows.
    let (v1, _) = sample_bundle();
    let mut transport = CannedTransport::new(vec![
        error_response("db proof v2 not configured for db_id 1"),
        encode_proof_response(&v1),
    ]);
    assert_eq!(
        fetch_database_proof_any(&mut transport, 1).await.unwrap(),
        v1
    );
    assert_eq!(transport.requests.len(), 2);
    assert_eq!(transport.requests[1][4], REQ_GET_DB_PROOF);

    // Neither: both answers are in the error.
    let mut transport = CannedTransport::new(vec![
        error_response("no v2 proof"),
        error_response("no v1 proof"),
    ]);
    let error = fetch_database_proof_any(&mut transport, 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("no v2 proof") && error.contains("no v1 proof"),
        "{error}"
    );

    // Anything but a server error ends the attempt: no second request.
    let mut transport = CannedTransport::new(vec![vec![0x7f]]);
    assert!(matches!(
        fetch_database_proof_any(&mut transport, 1).await,
        Err(PirError::UnexpectedResponse { .. })
    ));
    assert_eq!(transport.requests.len(), 1);
}

#[test]
fn verify_database_proof_checks_catalog_and_policy() {
    let (bundle, db_info) = sample_bundle();
    let mut policy = DatabaseProofPolicy::mainnet();
    policy.expected_params_hash = Some([6u8; 32]);
    policy.allowed_builder_binary_sha256.push([1u8; 32]);
    policy.allowed_builder_git_commits.push("abc123".into());

    let verified = verify_database_proof(&db_info, &bundle, &policy).unwrap();
    assert_eq!(verified.db_id, 1);
    assert_eq!(verified.height, 948_454);
    assert_eq!(verified.from_height, 940_611);
    assert_eq!(verified.bucket_super_root, [7u8; 32]);
    assert_eq!(verified.onion_super_root, [8u8; 32]);
    assert_eq!(verified.onion_entry_size, 3328);
    assert_eq!(
        verified.manifest_root,
        sha256(b"[[file]]\npath='batch_pir_cuckoo.bin'\n")
    );
}

#[test]
fn verify_database_proof_rejects_manifest_bytes_not_bound_by_evidence() {
    let (mut bundle, db_info) = sample_bundle();
    bundle.server_db_manifest_toml.push(b'#');

    let err =
        verify_database_proof(&db_info, &bundle, &DatabaseProofPolicy::mainnet()).unwrap_err();
    assert!(
        err.to_string()
            .contains("server_db_manifest_sha256 mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn verify_database_proof_rejects_untrusted_catalog_query_parameters() {
    let (bundle, db_info) = sample_bundle();
    let cases = [
        (
            "index_k",
            DatabaseInfo {
                index_k: db_info.index_k.wrapping_sub(1),
                ..db_info.clone()
            },
        ),
        (
            "chunk_k",
            DatabaseInfo {
                chunk_k: db_info.chunk_k.wrapping_sub(1),
                ..db_info.clone()
            },
        ),
        (
            "tag_seed",
            DatabaseInfo {
                tag_seed: db_info.tag_seed ^ 1,
                ..db_info.clone()
            },
        ),
        (
            "dpf_n_index",
            DatabaseInfo {
                dpf_n_index: db_info.dpf_n_index.wrapping_add(1),
                ..db_info.clone()
            },
        ),
        (
            "dpf_n_chunk",
            DatabaseInfo {
                dpf_n_chunk: db_info.dpf_n_chunk.wrapping_add(1),
                ..db_info.clone()
            },
        ),
        (
            "index_master_seed",
            DatabaseInfo {
                index_master_seed: db_info.index_master_seed ^ 1,
                ..db_info.clone()
            },
        ),
        (
            "chunk_master_seed",
            DatabaseInfo {
                chunk_master_seed: db_info.chunk_master_seed ^ 1,
                ..db_info.clone()
            },
        ),
    ];

    for (field, tampered) in cases {
        let err =
            verify_database_proof(&tampered, &bundle, &DatabaseProofPolicy::mainnet()).unwrap_err();
        assert!(
            err.to_string().contains(&format!("{} mismatch", field)),
            "unexpected error for {field}: {err}"
        );
    }
}

#[test]
fn catalog_query_parameters_accept_snapshot_derived_seeds() {
    let (_, mut db_info) = sample_bundle();
    let anchor = CoreChainAnchor {
        block_hash: [9u8; 32],
        block_height: 940_611,
    };
    let seeds = SnapshotSeeds::derive(&anchor);
    db_info.kind = DatabaseKind::Full;
    db_info.height = anchor.block_height;
    db_info.index_k = pir_core::params::K as u8;
    db_info.chunk_k = pir_core::params::K_CHUNK as u8;
    db_info.tag_seed = seeds.index_tag;
    db_info.index_master_seed = seeds.index_master;
    db_info.chunk_master_seed = seeds.chunk_master;
    db_info.anchor_kind = 1;
    db_info.anchor_bytes = anchor.to_bytes().to_vec();

    verify_catalog_query_parameters(&db_info).unwrap();
}

#[test]
fn verify_database_proof_rejects_height_mismatch() {
    let (bundle, mut db_info) = sample_bundle();
    db_info.height = 948_455;
    let err =
        verify_database_proof(&db_info, &bundle, &DatabaseProofPolicy::mainnet()).unwrap_err();
    assert!(err.to_string().contains("height mismatch"));
}

#[test]
fn verify_database_proof_rejects_catalog_anchor_hash_mismatch() {
    let (bundle, mut db_info) = sample_bundle();
    let mut anchor = db_info.chain_anchor().expect("delta anchor");
    match &mut anchor {
        pir_core::cuckoo::HeaderAnchor::Delta(delta) => {
            delta.to.block_hash[0] ^= 0x55;
            db_info.anchor_bytes = delta.to_bytes().to_vec();
        }
        _ => panic!("expected delta anchor"),
    }

    let err =
        verify_database_proof(&db_info, &bundle, &DatabaseProofPolicy::mainnet()).unwrap_err();
    assert!(err.to_string().contains("catalog_anchor mismatch"));
}

#[test]
fn v3_proof_verifies_for_snapshot_and_delta() {
    for snapshot in [true, false] {
        let (bundle, db_info) = sample_bundle_v3(snapshot);
        let verified =
            verify_database_proof_v2(&db_info, &bundle, &DatabaseProofPolicy::mainnet()).unwrap();
        let layout = verified.onion_layout_v2.unwrap();
        assert_eq!(layout.index_slot_size, 15);
        // 3,328-byte bins: 3,072 payload bytes hold 204 slots, 256 the path.
        assert_eq!(layout.index_slots_per_bin, 204);
        assert_eq!((layout.merkle_arity, layout.in_bin_merkle_levels), (2, 8));
        assert_eq!(
            (layout.index_bins_per_table, layout.chunk_bins_per_table),
            (965, 4_792)
        );
    }
}

/// `seed/v1` and `seed/v2` are separate domains: a catalog entry must carry
/// the seeds of its own schema, for both anchor kinds.
#[test]
fn proof_rejects_catalog_seeds_from_the_other_schema_domain() {
    let policy = DatabaseProofPolicy::mainnet();
    for snapshot in [true, false] {
        let (bundle, db_info) = sample_bundle_v3(snapshot);
        let err =
            verify_database_proof_v2(&with_seeds(&db_info, false), &bundle, &policy).unwrap_err();
        assert!(err.to_string().contains("tag_seed mismatch"), "{err}");
    }
    let (bundle, db_info) = sample_bundle_v2();
    let err = verify_database_proof_v2(&with_seeds(&db_info, true), &bundle, &policy).unwrap_err();
    assert!(err.to_string().contains("tag_seed mismatch"), "{err}");
}

#[test]
fn evidence_version_must_match_the_catalog_schema() {
    let policy = DatabaseProofPolicy::mainnet();
    // V3 evidence against the same database listed as V2 (with V2 seeds).
    let (bundle, db_info) = sample_bundle_v3(false);
    let mut as_v2 = with_seeds(&db_info, false);
    as_v2.schema = DbSchema::V2;
    let err = verify_database_proof_v2(&as_v2, &bundle, &policy).unwrap_err();
    assert!(
        err.to_string()
            .contains("V3 evidence cannot prove a V2 database"),
        "{err}"
    );
    // V2 evidence against the same database listed as V3 (with V3 seeds).
    let (bundle, db_info) = sample_bundle_v2();
    let mut as_v3 = with_seeds(&db_info, true);
    as_v3.schema = DbSchema::V3;
    let err = verify_database_proof_v2(&as_v3, &bundle, &policy).unwrap_err();
    assert!(
        err.to_string()
            .contains("V2 evidence cannot prove a V3 database"),
        "{err}"
    );
}

/// The V3 params hash commits to the typed Onion layout, not to the DPF bin
/// counts a second time: each Onion dimension is individually bound.
#[test]
fn v3_verifier_rejects_layout_not_committed_by_params_hash() {
    let bump: [fn(&mut OnionQueryLayoutV2); 3] = [
        |layout| layout.total_packed_entries += 1,
        |layout| layout.index_bins_per_table += 1,
        |layout| layout.chunk_bins_per_table += 1,
    ];
    for bump in bump {
        let (mut bundle, db_info) = sample_bundle_v3(false);
        let mut evidence = pir_db_attest::BuildEvidence::decode(&bundle.build_evidence).unwrap();
        bump(evidence.onion_layout_v2.as_mut().unwrap());
        rebind_evidence(&mut bundle, &evidence);
        let err = verify_database_proof_v2(&db_info, &bundle, &DatabaseProofPolicy::mainnet())
            .unwrap_err();
        assert!(err.to_string().contains("params_hash_v3 mismatch"), "{err}");
    }
}
