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
    // A DB V2 Merkle layout over DB V3 bins, and the reverse, are refused,
    // and so are DB V3 parameters around a DB V2 Onion layout.
    let mut mixed = params.onion;
    mixed.in_bin_merkle_levels = 0;
    assert!(mixed.validate().is_err());
    assert!(BuildParamsV3::current(
        450_000,
        900_000,
        OnionQueryLayoutV2::current(1_234_567, 10_452, 38_572, 7_680),
    )
    .validate()
    .is_err());
    let mut mixed = params.onion;
    mixed.merkle_arity = 240;
    assert!(mixed.validate().is_err());
    let mut mixed = params.onion;
    mixed.index_slots_per_bin = 512;
    assert!(mixed.validate().is_err());
    let mut mixed = OnionQueryLayoutV2::current(1_234_567, 10_452, 38_572, 7_680);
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
    assert_ne!(
        params.params_hash(),
        BuildParamsV2 {
            index_bins_per_table: 450_000,
            chunk_bins_per_table: 900_000,
            onion: OnionQueryLayoutV2::current(1_234_567, 450_000, 900_000, 7_680),
        }
        .params_hash()
    );

    let mut evidence = sample_evidence();
    evidence.version = EVIDENCE_VERSION_V3;
    evidence.params_hash = params.params_hash();
    evidence.onion_entry_size = 7_680;
    evidence.onion_layout_v2 = Some(params.onion);
    let encoded = evidence.encode().unwrap();
    assert_eq!(BuildEvidence::decode(&encoded).unwrap(), evidence);
    let expected_digest: [u8; 32] =
        Sha256::digest([EVIDENCE_V3_DOMAIN, encoded.as_slice()].concat()).into();
    assert_eq!(evidence_digest(3, &encoded).unwrap(), expected_digest);
    assert_ne!(
        evidence_digest(2, &encoded).unwrap(),
        evidence_digest(3, &encoded).unwrap()
    );

    evidence.onion_layout_v2 = Some(OnionQueryLayoutV2::current(
        1_234_567, 450_000, 900_000, 7_680,
    ));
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

/// The Onion trailer keeps the V2 slot order: CHUNK groups, bucket Merkle
/// arity, Merkle hash size. The record and slot sizes in front of them are
/// DB V3 values, and V2's zero pad gives way to the Onion Merkle geometry:
/// sibling levels stored in each bin, then the arity.
#[test]
fn db_v3_params_keep_the_v2_onion_trailer_slots() {
    let v2 = BuildParamsV2 {
        index_bins_per_table: 565_684,
        chunk_bins_per_table: 1_064_454,
        onion: OnionQueryLayoutV2::current(964_962, 10_452, 38_572, 3_328),
    }
    .encode();
    let v3 = BuildParamsV3::current(
        565_684,
        1_064_454,
        OnionQueryLayoutV2::v3(964_962, 10_452, 38_572, 3_328),
    )
    .encode();
    // V3 has two more u16 header fields, so its trailer starts 4 bytes later.
    assert_eq!(v3[80..86], v2[76..82]);
    assert_eq!(v3[82..84], 8u16.to_le_bytes());
    assert_eq!(v2[82..84], 0u16.to_le_bytes());
    assert_eq!(v3[86..88], 8u16.to_le_bytes());
    assert_eq!(v3[88..90], 2u16.to_le_bytes());
    assert_eq!(v3.len(), 102);
}

#[test]
fn onion_layout_supports_n4096_pq_entry_sizes_and_rejects_bad_merkle_arity() {
    let baseline = BuildParamsV2 {
        index_bins_per_table: 565_684,
        chunk_bins_per_table: 1_064_454,
        onion: OnionQueryLayoutV2::current(1_234_567, 612_345, 1_345_678, 3_328),
    };

    for (entry_size, expected_slots, expected_arity) in [
        (4_608u32, 307u16, 144u16), // N=4096, K=1, PlainMod=10
        (6_656u32, 443u16, 208u16), // N=4096, K=2, PlainMod=14
        (7_680u32, 512u16, 240u16), // N=4096, K=2, PlainMod=16
    ] {
        let layout = OnionQueryLayoutV2::current(1_234_567, 450_000, 900_000, entry_size);
        layout.validate().expect("valid N=4096 PQ layout");
        assert_eq!(layout.index_slots_per_bin, expected_slots);
        assert_eq!(layout.merkle_arity, expected_arity);

        let params = BuildParamsV2 {
            index_bins_per_table: 565_684,
            chunk_bins_per_table: 1_064_454,
            onion: layout.clone(),
        };
        assert_eq!(params.encode().len(), 96);
        assert_ne!(params.params_hash(), baseline.params_hash());

        let mut bad_arity = layout.clone();
        bad_arity.merkle_arity = expected_arity - 1;
        assert!(matches!(
            bad_arity.validate(),
            Err(DbAttestError::Malformed("invalid Onion Merkle geometry"))
        ));
    }
}
