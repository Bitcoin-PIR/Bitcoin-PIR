use super::*;

fn hybrid_seeds(tag: u8) -> HybridAttestSeeds {
    HybridAttestSeeds {
        x25519: Zeroizing::new([tag; 32]),
        kem: Zeroizing::new([tag ^ 0xff; MLKEM768_SEED_LEN]),
        attest_random: [0x42; 32],
    }
}

#[test]
fn hybrid_attestation_seeds_are_consumed_once() {
    let seeds = hybrid_seeds(1);
    assert_eq!(*seeds.x25519, [1u8; 32]);
    let mut slot = Some(seeds);
    let taken = slot.take().expect("bound by attestV3");
    assert_eq!(*taken.x25519, [1u8; 32]);
    assert!(slot.is_none());
}

#[test]
fn the_hybrid_attest_nonce_commits_to_both_ephemeral_public_keys() {
    let seeds = hybrid_seeds(7);
    let (x25519_pub, kem_ek) =
        pir_channel::hybrid_client_eph_pubs_from_seeds(*seeds.x25519, *seeds.kem);
    assert_eq!(
        seeds.attest_nonce(),
        pir_core::attest::derive_attest_nonce_v2(x25519_pub, &kem_ek, seeds.attest_random)
    );
    // Another X25519 key, another ML-KEM key, another nonce. (Byte 1: X25519
    // clamps the low three bits of byte 0, which do not change the key.)
    let mut other = hybrid_seeds(7);
    other.x25519[1] ^= 1;
    assert_ne!(other.attest_nonce(), seeds.attest_nonce());
    let mut other = hybrid_seeds(7);
    other.kem[0] ^= 1;
    assert_ne!(other.attest_nonce(), seeds.attest_nonce());

    let (Ok(a), Ok(b)) = (HybridAttestSeeds::generate(), HybridAttestSeeds::generate()) else {
        panic!("entropy");
    };
    assert_ne!(*a.x25519, *b.x25519);
    assert_ne!(*a.kem, *b.kem);
    assert_ne!(a.attest_random, b.attest_random);
}

/// Only an error frame from the server means "no hybrid channel here": any
/// other failure of the attestation stays a failure.
#[test]
fn only_an_error_frame_means_the_server_has_no_hybrid_channel() {
    use pir_sdk::PirError;

    let refused = hybrid_attest_outcome(Err(PirError::ServerError(
        "unsupported request 0x15 for primary role".into(),
    )));
    assert!(matches!(refused, Ok(None)));

    for failure in [
        PirError::Protocol("unexpected response variant 0x05 for attest v3".into()),
        PirError::Decode("attest v3 response truncated".into()),
        PirError::ConnectionClosed("socket closed".into()),
    ] {
        assert!(hybrid_attest_outcome(Err(failure)).is_err());
    }
}

#[test]
fn hybrid_server_keys_must_have_their_exact_lengths() {
    let (x25519, kem_ek) = hybrid_server_keys(&[1u8; 32], &[2u8; MLKEM768_EK_LEN]).unwrap();
    assert_eq!(x25519, [1u8; 32]);
    assert_eq!(*kem_ek, [2u8; MLKEM768_EK_LEN]);

    assert!(hybrid_server_keys(&[1u8; 31], &[2u8; MLKEM768_EK_LEN])
        .unwrap_err()
        .contains("X25519 key must be 32 bytes"));
    // A classical attestation has no ML-KEM key to hand over.
    assert!(hybrid_server_keys(&[1u8; 32], &[])
        .unwrap_err()
        .contains("ML-KEM-768 key must be 1184 bytes, got 0"));
    assert!(hybrid_server_keys(&[1u8; 32], &[2u8; 32]).is_err());
}

#[test]
fn database_proof_frame_requires_exact_length_prefix() {
    let frame = [2, 0, 0, 0, 0x0a, 0x01];
    assert_eq!(
        database_proof_payload_from_frame(&frame).unwrap(),
        &[0x0a, 0x01]
    );

    assert!(database_proof_payload_from_frame(&[]).is_err());
    assert!(database_proof_payload_from_frame(&[0x0a]).is_err());
    assert!(database_proof_payload_from_frame(&[1, 0, 0, 0]).is_err());

    let truncated = [2, 0, 0, 0, 0x0a];
    assert!(database_proof_payload_from_frame(&truncated)
        .unwrap_err()
        .contains("length mismatch"));

    let concatenated = [1, 0, 0, 0, 0x0a, 1, 0, 0, 0, 0x0a];
    assert!(database_proof_payload_from_frame(&concatenated)
        .unwrap_err()
        .contains("length mismatch"));
}

#[test]
fn database_proof_exposes_onion_entry_size() {
    let roots = VerifiedDatabaseRoots {
        db_id: 1,
        manifest_root: [9; 32],
        build_kind: pir_db_attest::BuildKind::Snapshot,
        from_height: 0,
        from_block_hash: [0; 32],
        height: 940_611,
        block_hash: [1; 32],
        muhash: [2; 32],
        onion_super_root: [4; 32],
        onion_entry_size: 3328,
        onion_layout_v2: None,
        params_hash: [5; 32],
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        builder_binary_sha256: [6; 32],
        builder_git_commit: "test".into(),
    };

    let json = database_proof_json(&roots);
    assert_eq!(json["manifestRootHex"], "09".repeat(32));
    assert_eq!(json["onionEntrySize"], 3328);
    assert_eq!(json["proofVersion"], 4);
    assert!(json.get("bucketSuperRootHex").is_none());
    let proof = WasmDatabaseProof { inner: roots };
    assert_eq!(proof.manifest_root_hex(), "09".repeat(32));
    assert_eq!(proof.onion_entry_size(), 3328);
    assert_eq!(proof.proof_version(), 4);
}

#[test]
fn database_proof_v4_exposes_schema_and_onion_layout() {
    let layout = pir_db_attest::OnionQueryLayoutV2::v3(948_640, 10_273, 37_954, 7_680);
    let roots = VerifiedDatabaseRoots {
        db_id: 0,
        manifest_root: [9; 32],
        build_kind: pir_db_attest::BuildKind::Snapshot,
        from_height: 0,
        from_block_hash: [0; 32],
        height: 948_454,
        block_hash: [1; 32],
        muhash: [2; 32],
        onion_super_root: [4; 32],
        onion_entry_size: 7680,
        onion_layout_v2: Some(layout),
        params_hash: [5; 32],
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        builder_binary_sha256: [6; 32],
        builder_git_commit: "test-v4".into(),
    };
    assert_eq!(database_proof_json(&roots)["proofVersion"], 4);
    let proof = WasmDatabaseProof { inner: roots };
    assert_eq!(proof.proof_version(), 4);
    assert_eq!(proof.onion_index_slot_size(), Some(15));
    // 7,424 payload bytes of 15-byte slots; the last 256 bytes are the path.
    assert_eq!(proof.onion_index_slots_per_bin(), Some(494));
    assert_eq!(proof.onion_index_bins_per_table(), Some(10_273));
    assert_eq!(proof.onion_chunk_bins_per_table(), Some(37_954));
}

#[test]
fn unpack_script_hashes_empty_input_ok() {
    let out = unpack_script_hashes(&[]).unwrap();
    assert!(out.is_empty());
}

#[test]
fn unpack_script_hashes_multiple_of_32_ok() {
    let mut buf = Vec::new();
    for i in 0..3u8 {
        buf.extend(std::iter::repeat(i).take(32));
    }
    let out = unpack_script_hashes(&buf).unwrap();
    assert_eq!(out.len(), 3);
    assert_eq!(out[0], [0u8; 32]);
    assert_eq!(out[1], [1u8; 32]);
    assert_eq!(out[2], [2u8; 32]);
}

#[test]
fn unpack_script_hashes_non_multiple_errors() {
    for len in [19, 20, 21, 31, 33, 40, 65] {
        assert!(unpack_script_hashes(&vec![0u8; len]).is_err(), "{len}");
    }
    // 160 bytes are five 32-byte keys, never eight 20-byte ones.
    assert_eq!(unpack_script_hashes(&[0u8; 160]).unwrap().len(), 5);
}

#[test]
fn query_results_to_json_shape() {
    use pir_sdk::{QueryResult, UtxoEntry};

    let mut txid = [0u8; 32];
    txid[31] = 0xab;

    let mut raw = QueryResult::with_entries(vec![UtxoEntry {
        txid,
        vout: 7,
        amount_sats: 12345,
    }]);
    raw.merkle_verified = true;

    let results = query_results_to_json(&[None, Some(raw)]);
    assert_eq!(results.len(), 2);
    assert!(results[0].is_null());
    let entries = results[1]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["vout"], 7);
    assert_eq!(entries[0]["amountSats"], 12345);
    assert_eq!(results[1]["merkleVerified"], true);
}

#[test]
fn query_results_to_json_merkle_failed_propagates() {
    use pir_sdk::QueryResult;

    let results = query_results_to_json(&[Some(QueryResult::merkle_failed())]);
    assert_eq!(results[0]["merkleVerified"], false);
    assert_eq!(results[0]["entries"].as_array().unwrap().len(), 0);
}
