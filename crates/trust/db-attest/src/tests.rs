use super::*;

fn sample_evidence() -> BuildEvidence {
    BuildEvidence {
        version: EVIDENCE_VERSION_V1,
        builder_git_commit: "abc123".into(),
        builder_binary_sha256: [1u8; 32],
        tee_platform: "sev-snp".into(),
        tee_image_measurement: vec![2u8; 48],
        core_version: "Bitcoin Core v31.0.0".into(),
        snapshot_sha256: [3u8; 32],
        snapshot_bytes: 1234,
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Snapshot,
        from_anchor: ChainAnchor {
            block_hash: [0u8; 32],
            height: 0,
        },
        anchor: ChainAnchor {
            block_hash: [4u8; 32],
            height: 953_383,
        },
        utxo_muhash: [5u8; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: [6u8; 32],
        index_bins_per_table: 570_712,
        chunk_bins_per_table: 1_074_267,
        onion_entry_size: 3328,
        bucket_super_root: [7u8; 32],
        onion_super_root: [8u8; 32],
        root_bundle_payload_sha256: [9u8; 32],
        signed_root_bundle_sha256: Some([10u8; 32]),
        database_manifest_sha256: [11u8; 32],
        all_artifacts_manifest_sha256: [12u8; 32],
        server_db_manifest_sha256: [13u8; 32],
        evidence_mode: EvidenceMode::FullBuild,
        predecessor_evidence_sha256: None,
        predecessor_report_sha256: None,
        onion_layout_v2: None,
    }
}

#[test]
fn evidence_roundtrip() {
    let evidence = sample_evidence();
    let encoded = evidence.encode().unwrap();
    assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);
}

#[test]
fn v2_reattest_roundtrip_binds_both_predecessor_inputs() {
    let mut evidence = sample_evidence();
    evidence.version = EVIDENCE_VERSION_V2;
    evidence.evidence_mode = EvidenceMode::ReattestExisting;
    evidence.predecessor_evidence_sha256 = Some([14u8; 32]);
    evidence.predecessor_report_sha256 = Some([15u8; 32]);
    evidence.onion_layout_v2 = Some(OnionQueryLayoutV2::current(
        1_234_567, 612_345, 1_345_678, 3_328,
    ));
    let encoded = evidence.encode().unwrap();
    assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);

    evidence.predecessor_report_sha256 = None;
    assert!(matches!(
        evidence.encode(),
        Err(DbAttestError::Malformed(
            "reattest_existing evidence requires predecessor evidence and report digests"
        ))
    ));
}

#[test]
fn report_data_is_full_64_byte_binding() {
    let evidence = sample_evidence();
    let encoded = evidence.encode().unwrap();
    let evidence_hash = evidence_digest(evidence.version, &encoded).unwrap();
    let report_data = evidence.report_data().unwrap();
    assert_eq!(&report_data[..32], &evidence_hash);
    assert_ne!(&report_data[32..], &[0u8; 32]);

    let mut changed = evidence.clone();
    changed.server_db_manifest_sha256 = [99u8; 32];
    assert_ne!(report_data, changed.report_data().unwrap());
}

#[test]
fn rejects_newline_metadata() {
    let mut evidence = sample_evidence();
    evidence.core_version = "bad\nversion".into();
    assert!(matches!(evidence.encode(), Err(DbAttestError::Message(_))));
}

#[test]
fn params_v2_matches_producer_golden_vector() {
    let params = BuildParamsV2 {
        index_bins_per_table: 565_684,
        chunk_bins_per_table: 1_064_454,
        onion: OnionQueryLayoutV2::current(1_234_567, 612_345, 1_345_678, 3_328),
    };
    assert_eq!(params.encode().len(), 96);
    assert_eq!(
        hex::encode(params.params_hash()),
        "da2d3ad06596a646c8a9c516a904d1d79d8fbb8df0591a8a8f3135283d88592c"
    );
}
