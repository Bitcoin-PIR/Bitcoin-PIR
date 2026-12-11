use super::*;

fn hybrid_seeds(tag: u8) -> HybridAttestSeeds {
    HybridAttestSeeds {
        x25519: Zeroizing::new([tag; 32]),
        kem: Zeroizing::new([tag ^ 0xff; MLKEM768_SEED_LEN]),
        attest_random: [0x42; 32],
    }
}

#[test]
fn failed_reattest_clears_the_previous_handshake_seed() {
    let mut slots: AttestSeedSlots = [Some([0x11; 32]), Some([0x22; 32])];
    let mut hybrid: HybridAttestSeedSlots = [Some(hybrid_seeds(1)), Some(hybrid_seeds(2))];

    // `begin_attest_attempt` runs before randomness or network I/O. A
    // failure after this point leaves no older binding available, of either
    // channel kind: the last attestation alone decides which upgrade can run.
    begin_attest_attempt(&mut slots, &mut hybrid, 0);

    assert_eq!(slots[0], None);
    assert!(hybrid[0].is_none());
    assert_eq!(slots[1], Some([0x22; 32]));
    assert!(hybrid[1].is_some());
}

#[test]
fn hybrid_attestation_seeds_are_consumed_once() {
    let mut hybrid: HybridAttestSeedSlots = [Some(hybrid_seeds(1)), Some(hybrid_seeds(2))];

    let taken = take_hybrid_attest_seeds(&mut hybrid, 1).expect("bound by attestV3");
    assert_eq!(*taken.x25519, [2u8; 32]);
    assert!(take_hybrid_attest_seeds(&mut hybrid, 1).is_none());
    assert!(hybrid[0].is_some());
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
fn failed_handshake_cannot_reuse_a_consumed_attestation_seed() {
    let mut slots: AttestSeedSlots = [Some([0x31; 32]), Some([0x32; 32])];

    // The real handshake starts only after this one-shot take. Simulate a
    // later transport failure by deliberately not putting it back.
    assert_eq!(take_attest_seed(&mut slots, 1), Some([0x32; 32]));

    assert_eq!(take_attest_seed(&mut slots, 1), None);
    assert_eq!(slots[0], Some([0x31; 32]));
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
        bucket_super_root: [3; 32],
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
    let proof = WasmDatabaseProof { inner: roots };
    assert_eq!(proof.manifest_root_hex(), "09".repeat(32));
    assert_eq!(proof.onion_entry_size(), 3328);
}

#[test]
fn database_proof_v2_exposes_typed_onion_layout() {
    let layout = pir_db_attest::OnionQueryLayoutV2::current(948_640, 10_273, 37_954, 3_328);
    let roots = VerifiedDatabaseRoots {
        db_id: 0,
        manifest_root: [9; 32],
        build_kind: pir_db_attest::BuildKind::Snapshot,
        from_height: 0,
        from_block_hash: [0; 32],
        height: 948_454,
        block_hash: [1; 32],
        muhash: [2; 32],
        bucket_super_root: [3; 32],
        onion_super_root: [4; 32],
        onion_entry_size: 3328,
        onion_layout_v2: Some(layout),
        params_hash: [5; 32],
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        builder_binary_sha256: [6; 32],
        builder_git_commit: "test-v2".into(),
    };

    let json = database_proof_json(&roots);
    assert_eq!(json["proofVersion"], 2);
    assert_eq!(json["onionTotalPackedEntries"], 948_640);
    let proof = WasmDatabaseProof { inner: roots };
    assert_eq!(proof.proof_version(), 2);
    assert_eq!(proof.onion_index_bins_per_table(), Some(10_273));
    assert_eq!(proof.onion_chunk_bins_per_table(), Some(37_954));
}

#[test]
fn database_proof_v3_exposes_schema_and_onion_layout() {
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
        bucket_super_root: [3; 32],
        onion_super_root: [4; 32],
        onion_entry_size: 7680,
        onion_layout_v2: Some(layout),
        params_hash: [5; 32],
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        builder_binary_sha256: [6; 32],
        builder_git_commit: "test-v3".into(),
    };
    assert_eq!(database_proof_json(&roots)["proofVersion"], 3);
    let proof = WasmDatabaseProof { inner: roots };
    assert_eq!(proof.proof_version(), 3);
    assert_eq!(proof.onion_index_slot_size(), Some(15));
    // 7,424 payload bytes of 15-byte slots; the last 256 bytes are the path.
    assert_eq!(proof.onion_index_slots_per_bin(), Some(494));
}

#[test]
fn unpack_script_hashes_empty_input_ok() {
    let out = unpack_script_hashes(&[]).unwrap();
    assert!(out.is_empty());
}

#[test]
fn unpack_script_hashes_multiple_of_20_ok() {
    let mut buf = Vec::new();
    for i in 0..3u8 {
        buf.extend(std::iter::repeat(i).take(20));
    }
    let out = unpack_script_hashes(&buf).unwrap();
    assert_eq!(out.len(), 3);
    assert_eq!(out[0], [0u8; 20]);
    assert_eq!(out[1], [1u8; 20]);
    assert_eq!(out[2], [2u8; 20]);
}

#[test]
fn unpack_script_hashes_non_multiple_errors() {
    let buf = vec![0u8; 19];
    assert!(unpack_script_hashes(&buf).is_err());
    let buf = vec![0u8; 21];
    assert!(unpack_script_hashes(&buf).is_err());
    let buf = vec![0u8; 41];
    assert!(unpack_script_hashes(&buf).is_err());
}

#[test]
fn unpack_script_keys_uses_explicit_schema() {
    let ambiguous = vec![0u8; 160];
    let v2 = unpack_script_keys(&ambiguous, 2).unwrap();
    let v3 = unpack_script_keys(&ambiguous, 3).unwrap();
    assert_eq!(v2.len(), 8);
    assert_eq!(v3.len(), 5);
    assert!(matches!(v2[0], ScriptKey::Hash160(hash) if hash == [0u8; 20]));
    assert!(matches!(v3[0], ScriptKey::Sha256(hash) if hash == [0u8; 32]));
    assert!(unpack_script_keys(&[0u8; 19], 2).is_err());
    assert!(unpack_script_keys(&[0u8; 31], 3).is_err());
    assert!(unpack_script_keys(&[0u8; 32], 1).is_err());
}

#[test]
fn validate_master_key_len_accepts_only_16() {
    assert!(validate_master_key_len(15).is_err());
    assert!(validate_master_key_len(17).is_err());
    assert!(validate_master_key_len(0).is_err());
    assert!(validate_master_key_len(16).is_ok());

    assert!(validate_master_key_256_len(16).is_err());
    assert!(validate_master_key_256_len(31).is_err());
    assert!(validate_master_key_256_len(33).is_err());
    assert!(validate_master_key_256_len(32).is_ok());
}

#[test]
fn validate_prp_backend_matches_constants() {
    assert!(validate_prp_backend(PRP_HMR12).is_ok());
    assert!(validate_prp_backend(PRP_FASTPRP).is_ok());
    assert!(validate_prp_backend(PRP_HMR12_256).is_ok());
    assert!(validate_prp_backend(PRP_FASTPRP_256).is_ok());
    // PRP_ALF (= 2) was removed 2026-05-12 and now errors.
    assert!(validate_prp_backend(2).is_err());
    assert!(validate_prp_backend(5).is_err());
    assert!(validate_prp_backend(99).is_err());
    assert!(validate_prp_backend(255).is_err());
}

#[test]
fn sync_result_to_json_shape() {
    use pir_sdk::{QueryResult, SyncResult, UtxoEntry};

    let mut txid = [0u8; 32];
    txid[31] = 0xab;

    let mut raw = QueryResult::with_entries(vec![UtxoEntry {
        txid,
        vout: 7,
        amount_sats: 12345,
    }]);
    raw.merkle_verified = true;
    let sync = SyncResult {
        results: vec![None, Some(raw)],
        synced_height: 900_000,
        was_fresh_sync: true,
    };

    let json = sync_result_to_json(&sync);
    assert_eq!(json["syncedHeight"], 900_000);
    assert_eq!(json["wasFreshSync"], true);
    let results = json["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(results[0].is_null());
    let entries = results[1]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["vout"], 7);
    assert_eq!(entries[0]["amountSats"], 12345);
    assert_eq!(results[1]["merkleVerified"], true);
}

#[test]
fn sync_result_to_json_merkle_failed_propagates() {
    use pir_sdk::{QueryResult, SyncResult};

    let sync = SyncResult {
        results: vec![Some(QueryResult::merkle_failed())],
        synced_height: 0,
        was_fresh_sync: false,
    };

    let json = sync_result_to_json(&sync);
    assert_eq!(json["results"][0]["merkleVerified"], false);
    assert_eq!(json["results"][0]["entries"].as_array().unwrap().len(), 0);
}
