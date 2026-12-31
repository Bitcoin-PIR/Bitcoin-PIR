use super::*;

fn sample_evidence() -> BuildEvidence {
    BuildEvidence {
        version: EVIDENCE_VERSION_V4,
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
            height: 976_083,
        },
        utxo_muhash: [5u8; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: [6u8; 32],
        onion_entry_size: 7_680,
        onion_super_root: [8u8; 32],
        root_bundle_payload_sha256: [9u8; 32],
        signed_root_bundle_sha256: Some([10u8; 32]),
        database_manifest_sha256: [11u8; 32],
        all_artifacts_manifest_sha256: [12u8; 32],
        server_db_manifest_sha256: [13u8; 32],
        evidence_mode: EvidenceMode::FullBuild,
        predecessor_evidence_sha256: None,
        predecessor_report_sha256: None,
        onion_layout_v2: Some(OnionQueryLayoutV2::v3(1_736_981, 9_728, 37_000, 7_680)),
    }
}

/// The sample as a delta re-attested from predecessor evidence.
fn reattested_delta() -> BuildEvidence {
    BuildEvidence {
        evidence_mode: EvidenceMode::ReattestExisting,
        predecessor_evidence_sha256: Some([14u8; 32]),
        predecessor_report_sha256: Some([15u8; 32]),
        build_kind: BuildKind::Delta,
        from_anchor: ChainAnchor {
            block_hash: [16u8; 32],
            height: 948_454,
        },
        signed_root_bundle_sha256: None,
        ..sample_evidence()
    }
}

#[test]
fn evidence_roundtrip() {
    for evidence in [sample_evidence(), reattested_delta()] {
        let encoded = evidence.encode().unwrap();
        assert_eq!(&encoded[..2], &EVIDENCE_VERSION_V4.to_le_bytes());
        assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);
    }
}

#[test]
fn reattest_roundtrip_binds_both_predecessor_inputs() {
    let mut evidence = reattested_delta();
    let encoded = evidence.encode().unwrap();
    assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);

    evidence.predecessor_report_sha256 = None;
    assert!(matches!(
        evidence.encode(),
        Err(DbAttestError::Malformed(
            "reattest_existing evidence requires predecessor evidence and report digests"
        ))
    ));
    let tag = encoded.len() - 12 - 32 - 1;
    assert_eq!(encoded[tag], 1);
    let mut without_report = encoded[..tag].to_vec();
    without_report.push(0);
    without_report.extend_from_slice(&encoded[encoded.len() - 12..]);
    assert!(matches!(
        BuildEvidence::decode(&without_report),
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
    assert_eq!(
        report_data,
        report_data_for_evidence_bytes(EVIDENCE_VERSION_V4, &encoded).unwrap()
    );

    let mut changed = evidence.clone();
    changed.server_db_manifest_sha256 = [99u8; 32];
    assert_ne!(report_data, changed.report_data().unwrap());

    let mut report = vec![0u8; SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN + 8];
    report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN]
        .copy_from_slice(&report_data);
    evidence.verify_sev_snp_report_data(&report).unwrap();
    assert!(changed.verify_sev_snp_report_data(&report).is_err());
}

#[test]
fn rejects_newline_metadata() {
    let mut evidence = sample_evidence();
    evidence.core_version = "bad\nversion".into();
    assert!(matches!(evidence.encode(), Err(DbAttestError::Message(_))));
}

#[test]
fn evidence_of_another_version_is_refused() {
    let encoded = sample_evidence().encode().unwrap();
    assert_eq!(encoded[..2], EVIDENCE_VERSION_V4.to_le_bytes());
    let report = vec![0u8; SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN];
    for version in [0u16, 1, 2, 3, 5, u16::MAX] {
        let expected = format!("unsupported evidence version: {version} ");
        let refused = |error: DbAttestError| {
            let message = error.to_string();
            assert!(message.starts_with(&expected), "{message}");
            assert!(message.contains("only version 4"), "{message}");
        };
        let mut relabelled = encoded.clone();
        relabelled[..2].copy_from_slice(&version.to_le_bytes());
        let mut truncated = relabelled.clone();
        truncated.truncate(encoded.len() - 15);
        for bytes in [&relabelled, &truncated] {
            refused(BuildEvidence::decode(bytes).unwrap_err());
            refused(evidence_digest(version, bytes).unwrap_err());
            refused(report_data_for_evidence_bytes(version, bytes).unwrap_err());
            let bundle = ProofBundle {
                build_evidence: bytes.clone(),
                root_bundle_payload: Vec::new(),
                sev_snp_report: report.clone(),
                database_manifest_sha256: Vec::new(),
                all_artifacts_manifest_sha256: Vec::new(),
                server_db_manifest_toml: Vec::new(),
            };
            refused(bundle.verify().unwrap_err());
        }

        let mut evidence = sample_evidence();
        evidence.version = version;
        refused(evidence.encode().unwrap_err());
        refused(evidence.evidence_file_sha256().unwrap_err());
        refused(evidence.report_data().unwrap_err());
        refused(evidence.verify_sev_snp_report_data(&report).unwrap_err());
    }
    assert!(matches!(
        BuildEvidence::decode(&encoded[..encoded.len() - 15]),
        Err(DbAttestError::Malformed(_))
    ));
}

#[test]
fn evidence_requires_the_onion_layout_with_in_bin_siblings() {
    let mut evidence = sample_evidence();
    evidence.onion_layout_v2 = None;
    assert!(matches!(
        evidence.encode(),
        Err(DbAttestError::Malformed("evidence missing Onion layout"))
    ));
    evidence.onion_layout_v2 = Some(layout_without_in_bin_siblings());
    assert!(matches!(
        evidence.encode(),
        Err(DbAttestError::Malformed("invalid Onion Merkle geometry"))
    ));
}

fn layout_without_in_bin_siblings() -> OnionQueryLayoutV2 {
    OnionQueryLayoutV2 {
        index_slots_per_bin: 512,
        merkle_arity: 240,
        in_bin_merkle_levels: 0,
        ..OnionQueryLayoutV2::v3(1_234_567, 10_452, 38_572, 7_680)
    }
}

#[test]
fn db_v4_params_evidence_and_domains() {
    let params = BuildParamsV4::current(OnionQueryLayoutV2::v3(1_234_567, 10_452, 38_572, 7_680));
    params.validate().unwrap();
    assert_eq!(params.encode().len(), 48);
    assert_eq!(params.onion.payload_bytes(), 7_424);
    assert_eq!(params.onion.index_slots_per_bin, 494);
    assert_eq!(params.onion.index_slot_size, 15);
    assert_eq!(params.onion.merkle_arity, 2);
    assert_eq!(params.onion.in_bin_merkle_levels, 8);
    assert!(BuildParamsV4::current(layout_without_in_bin_siblings())
        .validate()
        .is_err());

    let producer = rootbundle::BuildParamsV4::current(7_680, 1_234_567, 10_452, 38_572);
    assert_eq!(producer.encode(), params.encode());
    assert_eq!(producer.params_hash(), params.params_hash());

    let mut evidence = sample_evidence();
    evidence.params_hash = params.params_hash();
    evidence.onion_entry_size = 7_680;
    evidence.onion_layout_v2 = Some(params.onion);
    let encoded = evidence.encode().unwrap();
    assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);
    let expected_digest: [u8; 32] =
        Sha256::digest([EVIDENCE_V4_DOMAIN, encoded.as_slice()].concat()).into();
    assert_eq!(evidence_digest(4, &encoded).unwrap(), expected_digest);
    let report_data = evidence.report_data().unwrap();
    let expected_high: [u8; 32] =
        Sha256::digest([REPORT_DATA_V4_DOMAIN, expected_digest.as_slice()].concat()).into();
    assert_eq!(report_data[..32], expected_digest);
    assert_eq!(report_data[32..], expected_high);
}

/// Shared with `vendor/rootbundle/tests/golden_vectors.rs` and
/// `web/src/__tests__/oram-source-proof.test.ts`.
#[test]
fn db_v4_params_hash_matches_the_shared_golden_and_binds_every_dimension() {
    for (entry_size, expected) in [
        (
            3_328,
            "83f0dd1118c039905b3155c83b0e9921cd035623827d20fe43850948774c9a64",
        ),
        (
            7_680,
            "f75c99e261faa3b7939d7efac822ae17494c44e8b83d61fc719772124001fa2c",
        ),
    ] {
        let params =
            BuildParamsV4::current(OnionQueryLayoutV2::v3(964_962, 10_452, 38_572, entry_size));
        params.validate().unwrap();
        assert_eq!(hex::encode(params.params_hash()), expected);
        assert_eq!(
            rootbundle::BuildParamsV4::current(entry_size, 964_962, 10_452, 38_572).params_hash(),
            params.params_hash()
        );

        let mut changed = [params; 3];
        changed[0].onion.total_packed_entries += 1;
        changed[1].onion.index_bins_per_table += 1;
        changed[2].onion.chunk_bins_per_table += 1;
        for other in changed {
            assert_ne!(other.params_hash(), params.params_hash());
        }
    }
}

#[test]
fn onion_layout_supports_n4096_pq_entry_sizes_and_rejects_bad_merkle_geometry() {
    let baseline =
        BuildParamsV4::current(OnionQueryLayoutV2::v3(1_234_567, 612_345, 1_345_678, 3_328));

    for (entry_size, expected_slots) in [(4_608u32, 290u16), (6_656u32, 426u16), (7_680u32, 494u16)]
    {
        let layout = OnionQueryLayoutV2::v3(1_234_567, 450_000, 900_000, entry_size);
        layout.validate().expect("valid N=4096 PQ layout");
        assert_eq!(layout.payload_bytes(), entry_size - 256);
        assert_eq!(layout.index_slots_per_bin, expected_slots);
        assert_eq!(layout.merkle_arity, 2);
        assert_eq!(layout.in_bin_merkle_levels, 8);

        let params = BuildParamsV4::current(layout);
        params.validate().unwrap();
        assert_eq!(params.encode().len(), 48);
        assert_ne!(params.params_hash(), baseline.params_hash());

        for bad in [
            OnionQueryLayoutV2 {
                merkle_arity: 3,
                ..layout
            },
            OnionQueryLayoutV2 {
                merkle_arity: (entry_size / 32) as u16,
                ..layout
            },
            OnionQueryLayoutV2 {
                in_bin_merkle_levels: 7,
                ..layout
            },
            OnionQueryLayoutV2 {
                merkle_hash_bytes: 20,
                ..layout
            },
        ] {
            assert!(matches!(
                bad.validate(),
                Err(DbAttestError::Malformed("invalid Onion Merkle geometry"))
            ));
        }
        let bad_slots = OnionQueryLayoutV2 {
            index_slots_per_bin: expected_slots + 1,
            ..layout
        };
        assert!(matches!(
            bad_slots.validate(),
            Err(DbAttestError::Malformed(
                "invalid Onion index slot geometry"
            ))
        ));
    }
}

#[test]
fn synthetic_db_v4_proof_bundle_verifies_without_bucket_super_root() {
    let layout = OnionQueryLayoutV2::v3(421_405, 4_676, 16_909, 7_680);
    let params = BuildParamsV4::current(layout);
    let onion_super_root = [0x42u8; 32];
    let payload = RootBundlePayload {
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Snapshot,
        from_anchor: ChainAnchor {
            block_hash: [0u8; 32],
            height: 0,
        },
        anchor: ChainAnchor {
            block_hash: [0x11u8; 32],
            height: 976_083,
        },
        utxo_muhash: [0x22u8; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: params.params_hash(),
        issued_at: 1_780_000_000,
        roots: vec![NamedRoot {
            label: "merkle/onion/super_root".into(),
            root: onion_super_root,
        }],
    };
    let payload_bytes = payload.encode().unwrap();
    let db_manifest = b"db-manifest\n".to_vec();
    let all_manifest = b"all-manifest\n".to_vec();
    let server_manifest = b"[manifest]\nversion = 1\n".to_vec();
    let evidence = BuildEvidence {
        params_hash: params.params_hash(),
        anchor: payload.anchor,
        utxo_muhash: payload.utxo_muhash,
        onion_super_root,
        root_bundle_payload_sha256: sha256_bytes(&payload_bytes),
        signed_root_bundle_sha256: None,
        database_manifest_sha256: sha256_bytes(&db_manifest),
        all_artifacts_manifest_sha256: sha256_bytes(&all_manifest),
        server_db_manifest_sha256: sha256_bytes(&server_manifest),
        onion_layout_v2: Some(layout),
        ..sample_evidence()
    };
    let evidence_bytes = evidence.encode().unwrap();
    let mut report = vec![0u8; SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN];
    report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN]
        .copy_from_slice(&evidence.report_data().unwrap());
    let bundle = ProofBundle {
        build_evidence: evidence_bytes,
        root_bundle_payload: payload_bytes,
        sev_snp_report: report,
        database_manifest_sha256: db_manifest,
        all_artifacts_manifest_sha256: all_manifest,
        server_db_manifest_toml: server_manifest,
    };
    let verified = bundle.verify().unwrap();
    assert_eq!(verified.evidence.version, EVIDENCE_VERSION_V4);
    assert_eq!(verified.evidence.onion_super_root, onion_super_root);

    let mut relabelled = bundle;
    relabelled.build_evidence[0] = 3;
    assert!(relabelled
        .verify()
        .unwrap_err()
        .to_string()
        .starts_with("unsupported evidence version: 3 "));
}
