use super::*;

fn sample_evidence() -> BuildEvidence {
    BuildEvidence {
        version: EVIDENCE_VERSION_V3,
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
        index_bins_per_table: 577_384,
        chunk_bins_per_table: 1_085_476,
        onion_entry_size: 7_680,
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

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn evidence_roundtrip() {
    for evidence in [sample_evidence(), reattested_delta()] {
        let encoded = evidence.encode().unwrap();
        assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);
    }
}

/// The exact encoding, digest and REPORT_DATA of version 3 evidence.
#[test]
fn evidence_encoding_digest_and_report_data_are_fixed() {
    let evidence = sample_evidence();
    let encoded = evidence.encode().unwrap();
    assert_eq!(encoded.len(), 568);
    assert_eq!(encoded[..2], [3, 0]);
    assert_eq!(
        sha256_hex(&encoded),
        "81e5a7e4b298c856c8e18765eca820a5776937c04858dd0982632bc15bb8f0fd"
    );
    assert_eq!(
        hex::encode(evidence_digest(EVIDENCE_VERSION_V3, &encoded).unwrap()),
        "58acb9b0434e3fe50affe758bb12a3d1715f1da1e0399ead907713e57c0f42d9"
    );
    assert_eq!(
        hex::encode(evidence.report_data().unwrap()),
        "58acb9b0434e3fe50affe758bb12a3d1715f1da1e0399ead907713e57c0f42d9\
         1ff5e7ef191718a08e9a45775fd83ecb0f1050dea645895c54dd83fbb87eace7"
    );

    let evidence = reattested_delta();
    let encoded = evidence.encode().unwrap();
    assert_eq!(encoded.len(), 600);
    assert_eq!(
        sha256_hex(&encoded),
        "6b8040ff376611f1f5bb0be059d821f0e8859e1cb6b5636087afb467068ad1f2"
    );
    assert_eq!(
        hex::encode(evidence.report_data().unwrap()),
        "212b63b3549f633954f09fc7a2c0ee0f8b78738e773a27fc1493c10eda8ce0ff\
         3c31b916184394928ea3748638ea49188cb49ad56d9b0ef738aad765fff14d6b"
    );
}

#[test]
fn reattest_roundtrip_binds_both_predecessor_inputs() {
    // Version 2 evidence carries the same predecessor fields.
    let mut version_2 = version_2_evidence();
    version_2.evidence_mode = EvidenceMode::ReattestExisting;
    version_2.predecessor_evidence_sha256 = Some([14u8; 32]);
    version_2.predecessor_report_sha256 = Some([15u8; 32]);
    let encoded = version_2.encode().unwrap();
    assert_eq!(BuildEvidence::decode(&encoded).unwrap(), version_2);
    version_2.predecessor_report_sha256 = None;
    assert!(version_2.encode().is_err());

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
    // The same in bytes: the report option tag cleared, its digest cut.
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
        report_data_for_evidence_bytes(EVIDENCE_VERSION_V3, &encoded).unwrap()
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

/// The sample relabelled as version 2 evidence: the same fields, and a
/// layout without Merkle siblings in the bins.
fn version_2_evidence() -> BuildEvidence {
    BuildEvidence {
        version: EVIDENCE_VERSION_V2,
        onion_layout_v2: Some(OnionQueryLayoutV2::current(1_736_981, 9_728, 37_000, 7_680)),
        ..sample_evidence()
    }
}

/// The sample relabelled as version 1 evidence, which ends after the
/// manifest digests and has no Onion layout.
fn version_1_evidence() -> BuildEvidence {
    BuildEvidence {
        version: EVIDENCE_VERSION_V1,
        onion_layout_v2: None,
        ..sample_evidence()
    }
}

/// Evidence of versions 1 and 2 (databases with 20-byte script keys) is
/// read and written, and nothing more: it has no digest and no REPORT_DATA,
/// and a proof bundle with it does not verify.
#[test]
fn evidence_of_versions_1_and_2_is_decoded_and_never_verified() {
    for evidence in [version_1_evidence(), version_2_evidence()] {
        let version = evidence.version;
        let encoded = evidence.encode().unwrap();
        assert_eq!(encoded[..2], version.to_le_bytes());
        assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);

        let expected = format!("unsupported evidence version: {version} ");
        let refused = |error: DbAttestError| {
            let message = error.to_string();
            assert!(message.starts_with(&expected), "{message}");
            assert!(message.contains("only version 3"), "{message}");
        };
        refused(evidence.report_data().unwrap_err());
        refused(evidence_digest(version, &encoded).unwrap_err());
        refused(report_data_for_evidence_bytes(version, &encoded).unwrap_err());
        let report = vec![0u8; SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN];
        refused(evidence.verify_sev_snp_report_data(&report).unwrap_err());

        // A proof bundle with such evidence does not verify, whatever else
        // it carries.
        let bundle = ProofBundle {
            build_evidence: encoded,
            root_bundle_payload: Vec::new(),
            sev_snp_report: report,
            database_manifest_sha256: Vec::new(),
            all_artifacts_manifest_sha256: Vec::new(),
            server_db_manifest_toml: Vec::new(),
        };
        refused(bundle.verify().unwrap_err());
    }
    // Version 1 evidence ends before the evidence mode: 15 bytes shorter.
    assert_eq!(
        version_1_evidence().encode().unwrap().len() + 15,
        sample_evidence().encode().unwrap().len()
    );
}

/// A version this crate does not know neither encodes nor decodes.
#[test]
fn evidence_of_an_unknown_version_is_refused() {
    let encoded = sample_evidence().encode().unwrap();
    for version in [0u16, 4, u16::MAX] {
        let expected = format!("unsupported evidence version: {version}");
        let mut bytes = encoded.clone();
        bytes[..2].copy_from_slice(&version.to_le_bytes());
        let error = BuildEvidence::decode(&bytes).unwrap_err().to_string();
        assert!(error.starts_with(&expected), "{error}");
        let mut evidence = sample_evidence();
        evidence.version = version;
        let error = evidence.encode().unwrap_err().to_string();
        assert!(error.starts_with(&expected), "{error}");
        assert!(evidence_digest(version, &encoded).is_err());
        assert!(report_data_for_evidence_bytes(version, &encoded).is_err());
    }
}

/// The version of the evidence fixes its Onion Merkle layout: version 3
/// bins end in their Merkle path, version 2 bins do not.
#[test]
fn evidence_version_and_onion_layout_agree() {
    let mut evidence = sample_evidence();
    evidence.onion_layout_v2 = None;
    assert!(matches!(
        evidence.encode(),
        Err(DbAttestError::Malformed("v2 evidence missing Onion layout"))
    ));
    evidence.onion_layout_v2 = version_2_evidence().onion_layout_v2;
    assert!(matches!(
        evidence.encode(),
        Err(DbAttestError::Malformed(
            "evidence version does not match the Onion Merkle layout"
        ))
    ));
    let mut evidence = version_2_evidence();
    evidence.onion_layout_v2 = sample_evidence().onion_layout_v2;
    assert!(evidence.encode().is_err());

    // Version 3 evidence relabelled as version 2 decodes to the version 2
    // layout, which has other slots per bin: it is other evidence.
    let mut relabelled = sample_evidence().encode().unwrap();
    relabelled[0] = 2;
    let decoded = BuildEvidence::decode(&relabelled).unwrap();
    assert_eq!(decoded.onion_layout_v2.unwrap().in_bin_merkle_levels, 0);
}

/// A layout without Merkle siblings in the bins, with one sibling row per
/// bin (arity 240 for 7,680-byte bins and 512 slots).
fn layout_without_in_bin_siblings() -> OnionQueryLayoutV2 {
    OnionQueryLayoutV2::current(1_234_567, 10_452, 38_572, 7_680)
}

#[test]
fn db_v3_params_evidence_and_domains() {
    let params = BuildParamsV3::current(
        450_000,
        900_000,
        OnionQueryLayoutV2::v3(1_234_567, 10_452, 38_572, 7_680),
    );
    params.validate().unwrap();
    assert_eq!(params.encode().len(), 102);
    // 7,424 payload bytes: 494 slots of 15 bytes and 14 bytes of padding.
    assert_eq!(params.onion.payload_bytes(), 7_424);
    assert_eq!(params.onion.index_slots_per_bin, 494);
    assert_eq!(params.onion.index_slot_size, 15);
    assert_eq!(params.onion.merkle_arity, 2);
    assert_eq!(params.onion.in_bin_merkle_levels, 8);
    // A Merkle layout without sibling levels over DB V3 bins, and the
    // reverse, are refused, and so are DB V3 parameters around a layout
    // without sibling levels in the bins.
    let mut mixed = params.onion;
    mixed.in_bin_merkle_levels = 0;
    assert!(mixed.validate().is_err());
    assert!(
        BuildParamsV3::current(450_000, 900_000, layout_without_in_bin_siblings())
            .validate()
            .is_err()
    );
    let mut mixed = params.onion;
    mixed.merkle_arity = 240;
    assert!(mixed.validate().is_err());
    let mut mixed = params.onion;
    mixed.index_slots_per_bin = 512;
    assert!(mixed.validate().is_err());
    let mut mixed = layout_without_in_bin_siblings();
    mixed.in_bin_merkle_levels = 8;
    assert!(mixed.validate().is_err());
    assert_eq!(params.onion_index_record_bytes, 39);
    let producer =
        rootbundle::BuildParamsV3::current(450_000, 900_000, 7_680, 1_234_567, 10_452, 38_572);
    assert_eq!(producer.encode(), params.encode());
    assert_eq!(producer.params_hash(), params.params_hash());
    let core_anchor = pir_core::seeds::ChainAnchor {
        block_hash: [0xab; 32],
        block_height: 850_000,
    };
    let rb_anchor = rootbundle::ChainAnchor {
        block_hash: [0xab; 32],
        height: 850_000,
    };
    assert_eq!(
        rootbundle::derive_snapshot_seed_u64_v3("index/cuckoo/master", &rb_anchor),
        pir_core::seeds::derive_seed_u64_v3("index/cuckoo/master", &core_anchor)
    );
    let core_delta = pir_core::seeds::DeltaAnchor {
        from: core_anchor,
        to: pir_core::seeds::ChainAnchor {
            block_hash: [0xcd; 32],
            block_height: 850_100,
        },
    };
    let rb_delta = rootbundle::DeltaAnchor {
        from: rb_anchor,
        to: rootbundle::ChainAnchor {
            block_hash: [0xcd; 32],
            height: 850_100,
        },
    };
    assert_eq!(
        rootbundle::derive_delta_seed_u64_v3("chunk/cuckoo/master", &rb_delta),
        pir_core::seeds::derive_seed_u64_v3("chunk/cuckoo/master", &core_delta)
    );

    let mut evidence = sample_evidence();
    evidence.params_hash = params.params_hash();
    evidence.onion_entry_size = 7_680;
    evidence.onion_layout_v2 = Some(params.onion);
    let encoded = evidence.encode().unwrap();
    assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);
    let expected_digest: [u8; 32] =
        Sha256::digest([EVIDENCE_V3_DOMAIN, encoded.as_slice()].concat()).into();
    assert_eq!(evidence_digest(3, &encoded).unwrap(), expected_digest);
    let report_data = evidence.report_data().unwrap();
    let expected_high: [u8; 32] =
        Sha256::digest([REPORT_DATA_V3_DOMAIN, expected_digest.as_slice()].concat()).into();
    assert_eq!(report_data[..32], expected_digest);
    assert_eq!(report_data[32..], expected_high);

    evidence.onion_layout_v2 = Some(layout_without_in_bin_siblings());
    assert!(evidence.encode().is_err());
}

/// Shared with `vendor/rootbundle/tests/golden_vectors.rs` and
/// `web/src/__tests__/oram-source-proof.test.ts`. DPF and Onion bin counts
/// differ so the two pairs cannot be swapped unnoticed.
#[test]
fn db_v3_params_hash_matches_the_shared_golden_and_binds_every_dimension() {
    for (entry_size, expected) in [
        (
            3_328,
            "487b37b74690ab4310b1fafc5331fadd45097f18ef35dbac5d4130890b34eab0",
        ),
        (
            7_680,
            "9d7955eaad3a85531529665e8101c4839ca3c93eb0627029211a94de8ea8b301",
        ),
    ] {
        let params = BuildParamsV3::current(
            565_684,
            1_064_454,
            OnionQueryLayoutV2::v3(964_962, 10_452, 38_572, entry_size),
        );
        params.validate().unwrap();
        assert_eq!(hex::encode(params.params_hash()), expected);
        assert_eq!(
            rootbundle::BuildParamsV3::current(
                565_684, 1_064_454, entry_size, 964_962, 10_452, 38_572
            )
            .params_hash(),
            params.params_hash()
        );

        let mut changed = [params; 5];
        changed[0].index_bins_per_table += 1;
        changed[1].chunk_bins_per_table += 1;
        changed[2].onion.total_packed_entries += 1;
        changed[3].onion.index_bins_per_table += 1;
        changed[4].onion.chunk_bins_per_table += 1;
        for other in changed {
            assert_ne!(other.params_hash(), params.params_hash());
        }
    }
}

/// The Onion trailer of the encoded parameters: record and slot sizes,
/// CHUNK groups, bucket Merkle arity, Merkle hash size, then the Onion
/// Merkle geometry (sibling levels stored in each bin, arity) and the
/// three Onion dimensions.
#[test]
fn db_v3_params_onion_trailer() {
    let v3 = BuildParamsV3::current(
        565_684,
        1_064_454,
        OnionQueryLayoutV2::v3(964_962, 10_452, 38_572, 3_328),
    )
    .encode();
    assert_eq!(v3.len(), 102);
    assert_eq!(v3[..2], 3u16.to_le_bytes());
    let words: Vec<u16> = v3[74..90]
        .chunks_exact(2)
        .map(|word| u16::from_le_bytes([word[0], word[1]]))
        .collect();
    // 3,072 payload bytes hold 204 slots of 15 bytes.
    assert_eq!(words, [39, 15, 204, 80, 8, 32, 8, 2]);
    assert_eq!(v3[70..74], 3_328u32.to_le_bytes());
    assert_eq!(v3[90..94], 964_962u32.to_le_bytes());
    assert_eq!(v3[94..98], 10_452u32.to_le_bytes());
    assert_eq!(v3[98..102], 38_572u32.to_le_bytes());
}

#[test]
fn onion_layout_supports_n4096_pq_entry_sizes_and_rejects_bad_merkle_geometry() {
    let baseline = BuildParamsV3::current(
        565_684,
        1_064_454,
        OnionQueryLayoutV2::v3(1_234_567, 612_345, 1_345_678, 3_328),
    );

    for (entry_size, expected_slots) in [
        (4_608u32, 290u16), // N=4096, K=1, PlainMod=10
        (6_656u32, 426u16), // N=4096, K=2, PlainMod=14
        (7_680u32, 494u16), // N=4096, K=2, PlainMod=16
    ] {
        let layout = OnionQueryLayoutV2::v3(1_234_567, 450_000, 900_000, entry_size);
        layout.validate().expect("valid N=4096 PQ layout");
        assert_eq!(layout.payload_bytes(), entry_size - 256);
        assert_eq!(layout.index_slots_per_bin, expected_slots);
        assert_eq!(layout.merkle_arity, 2);
        assert_eq!(layout.in_bin_merkle_levels, 8);

        let params = BuildParamsV3::current(565_684, 1_064_454, layout);
        params.validate().unwrap();
        assert_eq!(params.encode().len(), 102);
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

        // The layout of version 2 evidence for the same bins: all slots,
        // one sibling row per bin.
        let slots_only = OnionQueryLayoutV2::current(1_234_567, 450_000, 900_000, entry_size);
        slots_only.validate().unwrap();
        assert_eq!(slots_only.index_slots_per_bin as u32, entry_size / 15);
        assert_eq!(slots_only.merkle_arity as u32, entry_size / 32);
        let mut bad_arity = slots_only;
        bad_arity.merkle_arity -= 1;
        assert!(matches!(
            bad_arity.validate(),
            Err(DbAttestError::Malformed("invalid Onion Merkle geometry"))
        ));
        // Parameters exist for DB V3 layouts only.
        assert!(BuildParamsV3::current(565_684, 1_064_454, slots_only)
            .validate()
            .is_err());
    }
}

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// The published proof of the production snapshot 976083: version 3
/// evidence, bound by a SEV-SNP report whose REPORT_DATA the builder TEE
/// computed.
#[test]
fn the_published_db_v3_proof_verifies() {
    let dir = repo_root().join("web/public/proofs/oram-source/mainnet-976083-7680-v3");
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let bundle = ProofBundle {
        build_evidence: read("build-evidence.bin"),
        root_bundle_payload: read("root-bundle-payload.bin"),
        sev_snp_report: read("build-evidence.sev-snp-report.bin"),
        database_manifest_sha256: read("database.manifest.sha256"),
        all_artifacts_manifest_sha256: read("all-artifacts.manifest.sha256"),
        server_db_manifest_toml: read("server-db-MANIFEST.toml"),
    };
    let proof = bundle.verify().unwrap();
    let evidence = &proof.evidence;
    assert_eq!(evidence.version, EVIDENCE_VERSION_V3);
    assert_eq!(evidence.build_kind, BuildKind::Snapshot);
    assert_eq!(evidence.anchor.height, 976_083);
    assert_eq!(evidence.encode().unwrap(), bundle.build_evidence);
    assert_eq!(
        hex::encode(evidence.params_hash),
        "4cd1d27c99946ce2a1fea3e686188b141dde52fd53dc9a47b7f481e1ceeb8723"
    );
    let layout = evidence.onion_layout_v2.unwrap();
    assert_eq!(
        layout,
        OnionQueryLayoutV2::v3(421_405, 4_676, 16_909, 7_680)
    );
    assert_eq!(
        BuildParamsV3::current(
            evidence.index_bins_per_table,
            evidence.chunk_bins_per_table,
            layout
        )
        .params_hash(),
        evidence.params_hash
    );
    assert_eq!(
        hex::encode(evidence.report_data().unwrap()),
        "23b00dee9de471b038f57127843865bfd40326c2c317ef97d3ab96cb3de51a4c\
         f2efef4a505c55a89fefd0d6ef8120092deb0dbaa764dd9260a7031dfe282950"
    );
    assert_eq!(
        extract_sev_snp_report_data(&bundle.sev_snp_report).unwrap(),
        evidence.report_data().unwrap()
    );

    // The same evidence relabelled as version 2 is not verified.
    let mut relabelled = bundle.clone();
    relabelled.build_evidence[0] = 2;
    assert!(relabelled
        .verify()
        .unwrap_err()
        .to_string()
        .starts_with("unsupported evidence version: 2 "));
}
