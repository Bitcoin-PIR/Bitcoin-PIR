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

/// A delta proof bundle with its catalog entry. Its evidence and root
/// bundle carry a placeholder params hash; [`sample_bundle`] turns it into
/// the bundle the verifier accepts.
fn base_bundle() -> (DatabaseProofBundle, DatabaseInfo) {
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
        version: EVIDENCE_VERSION_V3,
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
        onion_layout_v2: Some(OnionQueryLayoutV2::v3(116_030, 965, 4_792, 3_328)),
    };
    let build_evidence = evidence.encode().unwrap();
    let report_data =
        pir_db_attest::report_data_for_evidence_bytes(EVIDENCE_VERSION_V3, &build_evidence)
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
    let seeds = DeltaSeeds::derive_v3(&catalog_anchor);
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
    };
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

/// The seed of `domain` for the anchor of a catalog entry under the tag
/// prefix `BitcoinPIR/seed/v1/`: the derivation of `pir_core::seeds` with
/// another prefix.
fn seed_v1(domain: &str, anchor: &HeaderAnchor) -> u64 {
    let tag = sha256(&[b"BitcoinPIR/seed/v1/".as_slice(), domain.as_bytes()].concat());
    let (kind, anchors): (&[u8], Vec<CoreChainAnchor>) = match anchor {
        HeaderAnchor::Snapshot(a) => (b"snapshot/", vec![*a]),
        HeaderAnchor::Delta(a) => (b"delta/", vec![a.from, a.to]),
    };
    let mut message = [tag, tag].concat();
    message.extend_from_slice(kind);
    for a in anchors {
        message.extend_from_slice(&a.block_height.to_le_bytes());
        message.extend_from_slice(&a.block_hash);
    }
    u64::from_le_bytes(sha256(&message)[..8].try_into().unwrap())
}

/// The catalog entry `db_info` with seeds derived from its anchor in the
/// `seed/v1` domain, which no supported database uses.
fn with_seed_v1_domain_seeds(db_info: &DatabaseInfo) -> DatabaseInfo {
    use pir_core::seeds::domain;
    let anchor = db_info.chain_anchor().unwrap();
    DatabaseInfo {
        tag_seed: seed_v1(domain::INDEX_TAG_FINGERPRINT, &anchor),
        index_master_seed: seed_v1(domain::INDEX_CUCKOO_MASTER, &anchor),
        chunk_master_seed: seed_v1(domain::CHUNK_CUCKOO_MASTER, &anchor),
        ..db_info.clone()
    }
}

/// A proof for the delta of `base_bundle`, or for a snapshot at its tip. The
/// Onion bin counts differ from the DPF ones, as in any real build.
fn sample_bundle(snapshot: bool) -> (DatabaseProofBundle, DatabaseInfo) {
    let (mut bundle, mut db_info) = base_bundle();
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
        let anchor = CoreChainAnchor {
            block_hash: [4u8; 32],
            block_height: 948_454,
        };
        let seeds = SnapshotSeeds::derive_v3(&anchor);
        db_info.kind = DatabaseKind::Full;
        db_info.anchor_kind = 1;
        db_info.anchor_bytes = anchor.to_bytes().to_vec();
        db_info.tag_seed = seeds.index_tag;
        db_info.index_master_seed = seeds.index_master;
        db_info.chunk_master_seed = seeds.chunk_master;
    }

    let layout = OnionQueryLayoutV2::v3(116_030, 965, 4_792, 3_328);
    let params = BuildParamsV3::current(
        evidence.index_bins_per_table,
        evidence.chunk_bins_per_table,
        layout,
    );
    payload.params_hash = params.params_hash();
    bundle.root_bundle_payload = payload.encode().unwrap();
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
    encode_proof_response_version(bundle, DATABASE_PROOF_BUNDLE_VERSION_V2, RESP_DB_PROOF_V2)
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
    response.extend_from_slice(&[0x02, 3, 32, 8]); // CATALOG_EXT_V2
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
    let (bundle, _) = sample_bundle(false);
    let response = encode_proof_response(&bundle);

    assert_eq!(
        decode_database_proof_v2_response(&response).unwrap(),
        bundle
    );
}

#[test]
fn response_verifier_recomputes_and_returns_typed_onion_layout() {
    let (bundle, db_info) = sample_bundle(false);
    let response = encode_proof_response(&bundle);
    let verified =
        verify_database_proof_v2_response(&db_info, &response, &DatabaseProofPolicy::mainnet())
            .unwrap();
    let layout = verified.onion_layout_v2.unwrap();
    assert_eq!(layout.total_packed_entries, 116_030);
    assert_eq!(layout.index_bins_per_table, 965);
    assert_eq!(layout.chunk_bins_per_table, 4_792);
}

/// Only the `0x0c` response with bundle version 2 is a proof.
#[test]
fn a_response_of_another_variant_or_bundle_version_is_rejected() {
    let (bundle, db_info) = sample_bundle(false);
    let policy = DatabaseProofPolicy::mainnet();

    let other_variant = encode_proof_response_version(&bundle, 1, 0x0a);
    let err = verify_database_proof_v2_response(&db_info, &other_variant, &policy).unwrap_err();
    assert!(matches!(err, PirError::UnexpectedResponse { .. }), "{err}");

    for version in [0, 1, 3] {
        let other_version = encode_proof_response_version(&bundle, version, RESP_DB_PROOF_V2);
        let err = verify_database_proof_v2_response(&db_info, &other_version, &policy).unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported db proof bundle version"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn fetch_catalog_and_proof_over_transport() {
    let (bundle, db_info) = sample_bundle(false);
    let mut transport = CannedTransport::new(vec![
        encode_catalog_response(&db_info),
        encode_proof_response(&bundle),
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

    let mut other_transport =
        CannedTransport::new(vec![encode_proof_response_version(&bundle, 1, 0x0a)]);
    let error = fetch_database_proof_v2(&mut other_transport, 1)
        .await
        .unwrap_err();
    assert!(matches!(error, PirError::UnexpectedResponse { .. }));
    assert_eq!(other_transport.requests.len(), 1);
}

fn error_response(message: &str) -> Vec<u8> {
    let mut response = vec![RESP_ERROR];
    response.extend_from_slice(&(message.len() as u32).to_le_bytes());
    response.extend_from_slice(message.as_bytes());
    response
}

/// A server without a proof for the database answers with an error. The
/// fetch reports it and sends no other request.
#[tokio::test]
async fn fetch_sends_one_proof_request_and_reports_a_server_error() {
    let (bundle, _) = sample_bundle(false);
    let mut transport = CannedTransport::new(vec![
        error_response("db proof v2 not configured for db_id 1"),
        encode_proof_response(&bundle),
    ]);
    let error = fetch_database_proof_v2(&mut transport, 1)
        .await
        .unwrap_err();
    assert!(
        matches!(error, PirError::ServerError(ref message) if message.contains("not configured")),
        "{error}"
    );
    assert_eq!(transport.requests.len(), 1);
    assert_eq!(transport.requests[0][4..], [REQ_GET_DB_PROOF_V2, 1]);
}

#[test]
fn verify_database_proof_checks_catalog_and_policy() {
    let (bundle, db_info) = sample_bundle(false);
    let evidence = pir_db_attest::BuildEvidence::decode(&bundle.build_evidence).unwrap();
    let mut policy = DatabaseProofPolicy::mainnet();
    policy.expected_params_hash = Some(evidence.params_hash);
    policy.allowed_builder_binary_sha256.push([1u8; 32]);
    policy.allowed_builder_git_commits.push("abc123".into());

    let verified = verify_database_proof_v2(&db_info, &bundle, &policy).unwrap();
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

    // Each policy field is enforced.
    type PolicyChange = fn(&mut DatabaseProofPolicy);
    let rejected: [(&str, PolicyChange); 4] = [
        ("network_magic", |policy| {
            policy.expected_network_magic = Some([0x0b, 0x11, 0x09, 0x07])
        }),
        ("params_hash", |policy| {
            policy.expected_params_hash = Some([6u8; 32])
        }),
        ("builder_binary_sha256", |policy| {
            policy.allowed_builder_binary_sha256 = vec![[2u8; 32]]
        }),
        ("builder_git_commit", |policy| {
            policy.allowed_builder_git_commits = vec!["def456".into()]
        }),
    ];
    for (field, change) in rejected {
        let mut other = policy.clone();
        change(&mut other);
        let err = verify_database_proof_v2(&db_info, &bundle, &other).unwrap_err();
        assert!(
            err.to_string().contains(&format!("{field} mismatch")),
            "{field}: {err}"
        );
    }

    let mut other_db = db_info.clone();
    other_db.db_id = 2;
    let err = verify_database_proof_v2(&other_db, &bundle, &policy).unwrap_err();
    assert!(err.to_string().contains("db_id mismatch"), "{err}");
}

#[test]
fn verify_database_proof_rejects_manifest_bytes_not_bound_by_evidence() {
    let (mut bundle, db_info) = sample_bundle(false);
    bundle.server_db_manifest_toml.push(b'#');

    let err =
        verify_database_proof_v2(&db_info, &bundle, &DatabaseProofPolicy::mainnet()).unwrap_err();
    assert!(
        err.to_string()
            .contains("server_db_manifest_sha256 mismatch"),
        "unexpected error: {err}"
    );
}

#[test]
fn verify_database_proof_rejects_untrusted_catalog_query_parameters() {
    let (bundle, db_info) = sample_bundle(false);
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
        let err = verify_database_proof_v2(&tampered, &bundle, &DatabaseProofPolicy::mainnet())
            .unwrap_err();
        assert!(
            err.to_string().contains(&format!("{} mismatch", field)),
            "unexpected error for {field}: {err}"
        );
    }
}

#[test]
fn catalog_query_parameters_accept_snapshot_derived_seeds() {
    let (_, mut db_info) = sample_bundle(false);
    let anchor = CoreChainAnchor {
        block_hash: [9u8; 32],
        block_height: 940_611,
    };
    let seeds = SnapshotSeeds::derive_v3(&anchor);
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
    let (bundle, mut db_info) = sample_bundle(false);
    db_info.height = 948_455;
    let err =
        verify_database_proof_v2(&db_info, &bundle, &DatabaseProofPolicy::mainnet()).unwrap_err();
    assert!(err.to_string().contains("height mismatch"));
}

#[test]
fn verify_database_proof_rejects_catalog_anchor_hash_mismatch() {
    let (bundle, mut db_info) = sample_bundle(false);
    let mut anchor = db_info.chain_anchor().expect("delta anchor");
    match &mut anchor {
        pir_core::cuckoo::HeaderAnchor::Delta(delta) => {
            delta.to.block_hash[0] ^= 0x55;
            db_info.anchor_bytes = delta.to_bytes().to_vec();
        }
        _ => panic!("expected delta anchor"),
    }

    let err =
        verify_database_proof_v2(&db_info, &bundle, &DatabaseProofPolicy::mainnet()).unwrap_err();
    assert!(err.to_string().contains("catalog_anchor mismatch"));
}

#[test]
fn proof_verifies_for_snapshot_and_delta() {
    for snapshot in [true, false] {
        let (bundle, db_info) = sample_bundle(snapshot);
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

/// The catalog seeds must be the `seed/v2` derivation of the anchor, for
/// both anchor kinds: seeds derived in the `seed/v1` domain are rejected.
#[test]
fn proof_rejects_catalog_seeds_from_another_seed_domain() {
    let policy = DatabaseProofPolicy::mainnet();
    for snapshot in [true, false] {
        let (bundle, db_info) = sample_bundle(snapshot);
        let err = verify_database_proof_v2(&with_seed_v1_domain_seeds(&db_info), &bundle, &policy)
            .unwrap_err();
        assert!(err.to_string().contains("tag_seed mismatch"), "{err}");
    }
}

/// Build evidence of version 1 or 2 is refused, even when the SEV-SNP
/// report binds it as a builder of that version did: only version 3 proves
/// a database this SDK queries.
#[test]
fn evidence_of_another_version_is_rejected() {
    let policy = DatabaseProofPolicy::mainnet();
    for version in [1u16, 2] {
        let (mut bundle, db_info) = sample_bundle(false);
        // The version field of the evidence (version 1 evidence ends
        // before the evidence mode, 15 bytes earlier), then REPORT_DATA as
        // the builder of that version computed it: the evidence digest
        // under `build-evidence/v<version>`, then the digest of that under
        // `build-evidence/report-data/v<version>`.
        bundle.build_evidence[..2].copy_from_slice(&version.to_le_bytes());
        if version == 1 {
            bundle
                .build_evidence
                .truncate(bundle.build_evidence.len() - 15);
        }
        let domain = |name: &str| {
            format!("BitcoinPIR/attested-builder/build-evidence/{name}v{version}\0").into_bytes()
        };
        let digest = sha256(&[domain(""), bundle.build_evidence.clone()].concat());
        let high = sha256(&[domain("report-data/"), digest.to_vec()].concat());
        let offset = pir_db_attest::SEV_SNP_REPORT_DATA_OFFSET;
        bundle.sev_snp_report[offset..offset + 32].copy_from_slice(&digest);
        bundle.sev_snp_report[offset + 32..offset + 64].copy_from_slice(&high);

        let err = verify_database_proof_v2(&db_info, &bundle, &policy).unwrap_err();
        assert!(
            err.to_string()
                .contains(&format!("unsupported evidence version: {version} ")),
            "{err}"
        );
    }
}

/// The params hash commits to the typed Onion layout, not to the DPF bin
/// counts a second time: each Onion dimension is individually bound.
#[test]
fn verifier_rejects_layout_not_committed_by_params_hash() {
    let bump: [fn(&mut OnionQueryLayoutV2); 3] = [
        |layout| layout.total_packed_entries += 1,
        |layout| layout.index_bins_per_table += 1,
        |layout| layout.chunk_bins_per_table += 1,
    ];
    for bump in bump {
        let (mut bundle, db_info) = sample_bundle(false);
        let mut evidence = pir_db_attest::BuildEvidence::decode(&bundle.build_evidence).unwrap();
        bump(evidence.onion_layout_v2.as_mut().unwrap());
        rebind_evidence(&mut bundle, &evidence);
        let err = verify_database_proof_v2(&db_info, &bundle, &DatabaseProofPolicy::mainnet())
            .unwrap_err();
        assert!(err.to_string().contains("params_hash_v3 mismatch"), "{err}");
    }
}
