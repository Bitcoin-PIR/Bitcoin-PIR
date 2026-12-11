use ed25519_dalek::SigningKey;
use rootbundle::{
    sign_root_bundle, BuildKind, BuildParamsV2, BuildParamsV3, ChainAnchor, NamedRoot,
    RootBundlePayload, SignedRootBundle,
};

fn payload() -> RootBundlePayload {
    RootBundlePayload {
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Snapshot,
        from_anchor: ChainAnchor {
            block_hash: [0; 32],
            height: 0,
        },
        anchor: ChainAnchor {
            block_hash: [0xab; 32],
            height: 950_000,
        },
        utxo_muhash: [0xcd; 32],
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: BuildParamsV2::current_snapshot(
            565_684, 1_064_454, 3_328, 815_432, 612_345, 1_345_678,
        )
        .params_hash(),
        issued_at: 1_780_000_000,
        roots: vec![
            NamedRoot {
                label: "dpf/chunk/super_root".into(),
                root: [2; 32],
            },
            NamedRoot {
                label: "dpf/index/super_root".into(),
                root: [1; 32],
            },
            NamedRoot {
                label: "onion/super_root".into(),
                root: [3; 32],
            },
        ],
    }
}

#[test]
fn v1_payload_and_signed_bundle_are_byte_stable() {
    let payload = payload();
    let key0 = SigningKey::from_bytes(&[7; 32]);
    let key1 = SigningKey::from_bytes(&[9; 32]);
    let bundle = SignedRootBundle {
        signatures: vec![
            sign_root_bundle(&payload, &key0).unwrap(),
            sign_root_bundle(&payload, &key1).unwrap(),
        ],
        payload,
    };

    let expected_payload = include_str!("../testdata/v1_payload.hex").trim();
    let expected_bundle = include_str!("../testdata/v1_bundle.hex").trim();
    assert_eq!(
        hex::encode(bundle.payload.encode().unwrap()),
        expected_payload
    );
    assert_eq!(hex::encode(bundle.encode().unwrap()), expected_bundle);

    let decoded = SignedRootBundle::decode(&hex::decode(expected_bundle).unwrap()).unwrap();
    assert_eq!(decoded.encode().unwrap(), bundle.encode().unwrap());
    let trusted: Vec<[u8; 32]> = include_str!("../testdata/v1_trusted_keys.hex")
        .lines()
        .map(|line| hex::decode(line).unwrap().try_into().unwrap())
        .collect();
    assert_eq!(decoded.verify_quorum(&trusted, 2), Ok(2));
}

/// Shared with `pir-db-attest` and `web/src/__tests__/oram-source-proof.test.ts`.
/// The DPF and Onion bin counts differ so the two pairs cannot be swapped
/// unnoticed.
#[test]
fn v3_build_params_are_byte_stable_and_bind_the_onion_bins() {
    let params = BuildParamsV3::current(565_684, 1_064_454, 3_328, 964_962, 10_452, 38_572);
    assert_eq!(
        hex::encode(params.encode()),
        "0300500020002000250028000100080027004b000300b4a10800040002000d0014040000c000c07cba2800\
         0150000300063e1000030002002c0015020000c000c07cba200000000d000027000f00cc0050000800\
         20000800020062b90e00d4280000ac960000"
    );
    assert_eq!(
        hex::encode(params.params_hash()),
        "487b37b74690ab4310b1fafc5331fadd45097f18ef35dbac5d4130890b34eab0"
    );
    assert_eq!(
        hex::encode(
            BuildParamsV3 {
                onion_entry_size: 7_680,
                ..params
            }
            .params_hash()
        ),
        "9d7955eaad3a85531529665e8101c4839ca3c93eb0627029211a94de8ea8b301"
    );

    let mut changed = [params; 6];
    changed[0].index_bins_per_table += 1;
    changed[1].chunk_bins_per_table += 1;
    changed[2].onion_entry_size += 32;
    changed[3].onion_total_packed_entries += 1;
    changed[4].onion_index_bins_per_table += 1;
    changed[5].onion_chunk_bins_per_table += 1;
    for other in changed {
        assert_ne!(other.params_hash(), params.params_hash());
    }
}
