use super::*;
use crate::{BuildKind, ChainAnchor, NamedRoot};

fn hybrid_key(tag: u8) -> HybridBuilderSigningKey {
    let mut seed = [tag; HYBRID_BUILDER_SEED_LEN];
    seed[32] ^= 0xa5;
    HybridBuilderSigningKey::from_seed(&seed)
}

fn sample_payload() -> RootBundlePayload {
    RootBundlePayload {
        network_magic: *b"\xf9\xbe\xb4\xd9",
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
        params_hash: [0xef; 32],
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
        ],
    }
}

#[test]
fn hybrid_quorum_roundtrip_and_tamper_rejection() {
    let payload = sample_payload();
    let k1 = hybrid_key(1);
    let k2 = hybrid_key(2);
    let k3 = hybrid_key(3);
    let trusted = vec![k1.verifying_key(), k2.verifying_key(), k3.verifying_key()];

    let bundle = SignedRootBundleV2 {
        payload: payload.clone(),
        signatures: vec![
            sign_hybrid_root_bundle(&payload, &k1, &[1u8; 32]).unwrap(),
            sign_hybrid_root_bundle(&payload, &k3, &[2u8; 32]).unwrap(),
        ],
    };
    let encoded = bundle.encode().unwrap();
    let decoded = SignedRootBundleV2::decode(&encoded).unwrap();
    assert_eq!(decoded, bundle);
    assert_eq!(decoded.verify_hybrid_threshold(&trusted, 2), Ok(2));
    assert!(matches!(
        decoded.verify_hybrid_threshold(&trusted, 3),
        Err(BundleError::QuorumNotMet {
            valid: 2,
            threshold: 3
        })
    ));

    // Reject duplicate signer.
    let mut dup = decoded.clone();
    dup.signatures.push(dup.signatures[0].clone());
    assert_eq!(
        dup.verify_hybrid_threshold(&trusted, 2),
        Err(BundleError::DuplicateSigner)
    );

    // Tamper Ed25519 only -> fail.
    let mut bad_ed = decoded.clone();
    bad_ed.signatures[0].ed25519_sig[0] ^= 0xff;
    assert_eq!(
        bad_ed.verify_hybrid_threshold(&trusted, 2),
        Err(BundleError::BadSignature)
    );

    // Tamper ML-DSA-65 only -> fail.
    let mut bad_pq = decoded;
    bad_pq.signatures[1].mldsa65_sig[7] ^= 0xff;
    assert_eq!(
        bad_pq.verify_hybrid_threshold(&trusted, 2),
        Err(BundleError::BadSignature)
    );
}
