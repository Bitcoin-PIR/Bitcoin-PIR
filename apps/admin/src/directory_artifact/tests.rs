use super::*;

fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir()
}
use ed25519_dalek::SigningKey;
use pir_directory_nostr::DirectoryEntryStatusV1;

const NOW: u64 = 1_500;

fn write_key(path: &Path, seed: [u8; 32]) {
    crate::keygen::write_secret_key(path, &seed, false).unwrap();
}

fn assertion_args(operator_signing_key: PathBuf, out: PathBuf) -> AssertionArgs {
    AssertionArgs {
        operator_signing_key,
        stable_server_id: "pir-a".into(),
        assertion_epoch: 7,
        not_before: 1_000,
        valid_until: 2_500,
        endpoints: vec![
            "wss://pir-a.example/v2".into(),
            "wss://pir-a.example/v1".into(),
        ],
        now_unix: NOW,
        out,
        force: false,
    }
}

fn entry_args(assertion: PathBuf, directory_signing_key: PathBuf, out: PathBuf) -> EntryArgs {
    EntryArgs {
        assertion,
        directory_signing_key,
        reserved_xonly_pubkey_hex: Vec::new(),
        directory_sequence: 11,
        directory_valid_until: 2_400,
        created_at: NOW,
        role: RoleArg::Primary,
        attestation: AttestationArg::None,
        backends: vec![
            "onion=paid".into(),
            "dpf=best-effort".into(),
            "harmony=paid".into(),
        ],
        health_class: HealthClassArg::Available,
        health_observed_bucket: NOW,
        now_unix: NOW,
        out,
        force: false,
    }
}

#[test]
fn assertion_entry_and_all_sixteen_checkpoints_roundtrip_offline() {
    let directory = private_tempdir().unwrap();
    let operator_key = SigningKey::from_bytes(&[3; 32]);
    let operator_path = directory.path().join("operator.key");
    let directory_key_path = directory.path().join("directory.key");
    let assertion_path = directory.path().join("assertion.bin");
    let entry_path = directory.path().join("entry.event.json");
    let checkpoints_path = directory.path().join("checkpoints.json");
    write_key(&operator_path, operator_key.to_bytes());
    write_key(&directory_key_path, [5; 32]);

    build_assertion(assertion_args(
        operator_path.clone(),
        assertion_path.clone(),
    ))
    .unwrap();
    let assertion =
        DirectoryOperatorAssertionV1::decode(&fs::read(&assertion_path).unwrap()).unwrap();
    assert_eq!(
        assertion.provider_id,
        derive_provider_id(&operator_key.verifying_key().to_bytes(), "pir-a")
    );
    assert_eq!(assertion.endpoints[0].url, "wss://pir-a.example/v1");
    assert_eq!(assertion.endpoints[1].url, "wss://pir-a.example/v2");

    let reused_seed_error = build_entry(entry_args(
        assertion_path.clone(),
        operator_path,
        directory.path().join("must-not-exist.event.json"),
    ))
    .unwrap_err();
    assert!(reused_seed_error.contains("must not reuse"));

    build_entry(entry_args(
        assertion_path.clone(),
        directory_key_path.clone(),
        entry_path.clone(),
    ))
    .unwrap();
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([5; 32]).unwrap();
    let entry_json = parse_event_message(&fs::read(&entry_path).unwrap(), "test entry").unwrap();
    let verified =
        verify_directory_entry_event_v1(&entry_json, publisher.public_key(), NOW).unwrap();
    let hints = verified.discovery_entry().catalog_hints();
    assert_eq!(hints.len(), 3);
    assert_eq!(hints[0].backend, DirectoryBackendV1::Dpf);
    assert_eq!(hints[0].access, DirectoryAccessClassV1::BestEffort);
    assert_eq!(hints[1].backend, DirectoryBackendV1::Harmony);
    assert_eq!(hints[2].backend, DirectoryBackendV1::Onion);
    assert!(hints
        .iter()
        .all(|hint| hint.role == DirectoryServerRoleV1::Primary
            && hint.attestation == DirectoryAttestationV1::None));

    build_checkpoints(CheckpointArgs {
        entry_events: vec![entry_path.clone()],
        directory_signing_key: directory_key_path,
        reserved_xonly_pubkey_hex: Vec::new(),
        checkpoint_epoch: 13,
        not_before: 1_000,
        valid_until: 2_400,
        created_at: NOW,
        now_unix: NOW,
        out: checkpoints_path.clone(),
        force: false,
    })
    .unwrap();
    let bundle: Vec<Box<RawValue>> =
        serde_json::from_slice(&fs::read(&checkpoints_path).unwrap()).unwrap();
    assert_eq!(bundle.len(), 16);
    for message in bundle {
        let event_json = parse_event_message(message.get().as_bytes(), "test checkpoint").unwrap();
        verify_directory_checkpoint_event_v1(&event_json, publisher.public_key(), NOW).unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [assertion_path, entry_path, checkpoints_path] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}

#[test]
fn backend_hints_are_parsed_sorted_and_unique_per_backend() {
    let role = DirectoryServerRoleV1::Secondary;
    let attestation = DirectoryAttestationV1::SevSnp;
    let hints = parse_backend_hints(
        &["oram=free".into(), "dpf=best-effort".into()],
        role,
        attestation,
    )
    .unwrap();
    assert_eq!(hints[0].backend, DirectoryBackendV1::Dpf);
    assert_eq!(hints[1].backend, DirectoryBackendV1::Oram);
    assert_eq!(hints[1].access, DirectoryAccessClassV1::Free);
    assert!(hints
        .iter()
        .all(|hint| hint.role == role && hint.attestation == attestation));
    for bad in [
        vec![],
        vec!["dpf".to_owned()],
        vec!["dpf=free".to_owned(), "dpf=paid".to_owned()],
        vec!["tee-oram-v1=free".to_owned()],
        vec!["onion=cheap".to_owned()],
    ] {
        assert!(
            parse_backend_hints(&bad, role, attestation).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn directory_keygen_writes_a_loadable_owner_only_key_and_never_clobbers() {
    let directory = private_tempdir().unwrap();
    let path = directory.path().join("directory-nostr.key");
    assert_eq!(
        generate_directory_key(DirectoryKeygenArgs {
            out: path.clone(),
            force: false,
        }),
        Ok(())
    );
    let bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 32);
    let (publisher, _) = load_directory_key_with_ed25519_public(&path, &[], &[]).unwrap();
    assert_ne!(publisher.public_key(), &[0; 32]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let error = generate_directory_key(DirectoryKeygenArgs {
        out: path.clone(),
        force: false,
    })
    .unwrap_err();
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn tombstone_and_checkpoint_roundtrip_offline() {
    let directory = private_tempdir().unwrap();
    let directory_key_path = directory.path().join("directory.key");
    let tombstone_path = directory.path().join("tombstone.event.json");
    let checkpoints_path = directory.path().join("checkpoints.json");
    write_key(&directory_key_path, [0x55; 32]);

    build_tombstone(TombstoneArgs {
        provider_id_hex: hex::encode([0x91; 32]),
        directory_signing_key: directory_key_path.clone(),
        reserved_xonly_pubkey_hex: Vec::new(),
        directory_sequence: 3,
        directory_valid_until: 2_400,
        health_class: HealthClassArg::Unavailable,
        health_observed_bucket: NOW,
        created_at: NOW,
        now_unix: NOW,
        out: tombstone_path.clone(),
        force: false,
    })
    .unwrap();

    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([0x55; 32]).unwrap();
    let tombstone_json =
        parse_event_message(&fs::read(&tombstone_path).unwrap(), "test tombstone").unwrap();
    let verified =
        verify_directory_entry_event_v1(&tombstone_json, publisher.public_key(), NOW).unwrap();
    assert_eq!(
        verified.discovery_entry().status(),
        DirectoryEntryStatusV1::Tombstone
    );
    assert!(verified.discovery_entry().operator_assertion().is_none());

    build_checkpoints(CheckpointArgs {
        entry_events: vec![tombstone_path.clone()],
        directory_signing_key: directory_key_path,
        reserved_xonly_pubkey_hex: Vec::new(),
        checkpoint_epoch: 14,
        not_before: 1_000,
        valid_until: 2_400,
        created_at: NOW,
        now_unix: NOW,
        out: checkpoints_path.clone(),
        force: false,
    })
    .unwrap();
    let bundle: Vec<Box<RawValue>> =
        serde_json::from_slice(&fs::read(&checkpoints_path).unwrap()).unwrap();
    assert_eq!(bundle.len(), 16);
    for message in bundle {
        let event_json = parse_event_message(message.get().as_bytes(), "test checkpoint").unwrap();
        verify_directory_checkpoint_event_v1(&event_json, publisher.public_key(), NOW).unwrap();
    }
}

#[test]
fn invalid_endpoint_existing_output_and_wrong_directory_key_fail_closed() {
    let directory = private_tempdir().unwrap();
    let operator_path = directory.path().join("operator.key");
    write_key(&operator_path, [7; 32]);
    let mut args = assertion_args(operator_path, directory.path().join("assertion.bin"));
    args.endpoints = vec!["ws://pir-a.example/v1".into()];
    let error = build_assertion(args).unwrap_err();
    assert!(error.contains("signing failed"), "{error}");

    let existing = directory.path().join("existing");
    write_output(&existing, b"first", false).unwrap();
    assert!(write_output(&existing, b"second", false).is_err());
    assert!(require_output_absent(&existing).is_err());
    assert_eq!(fs::read(existing).unwrap(), b"first");

    let wrong = DirectoryPublisherKeyV1::from_secret_bytes([8; 32]).unwrap();
    let right = DirectoryPublisherKeyV1::from_secret_bytes([9; 32]).unwrap();
    let entry = DirectoryEntryV1::new_tombstone(
        [0x91; 32],
        1,
        1_600,
        DirectoryHealthV1 {
            class: DirectoryHealthClassV1::Unavailable,
            observed_bucket: NOW,
        },
        NOW,
    )
    .unwrap();
    let event = wrong.sign_entry_event(&entry, NOW, &[1; 32]).unwrap();
    let event_json = event.to_json_bytes().unwrap();
    assert!(verify_directory_entry_event_v1(&event_json, right.public_key(), NOW).is_err());
}

#[test]
fn build_assertion_v2_creates_verifiable_hybrid_artifact() {
    let directory = private_tempdir().unwrap();
    let operator_path = directory.path().join("op-hybrid.key");
    crate::keygen::run(crate::keygen::KeygenArgs {
        out: Some(operator_path.clone()),
        force: false,
        hybrid: true,
    })
    .unwrap();
    let out_path = directory.path().join("assertion-v2.bin");
    let mut args = assertion_args(operator_path.clone(), out_path.clone());
    args.endpoints = vec!["wss://pir-pq.example/v2".into()];
    build_assertion_v2(args).unwrap();

    let raw = fs::read(&out_path).unwrap();
    let decoded = HybridOperatorAssertionV2::decode(&raw).unwrap();
    let seed =
        crate::keygen::read_secret_bytes::<HYBRID_ASSERTION_SEED_LEN>(&operator_path).unwrap();
    let key = HybridDirectorySigningKey::from_seed(&seed);
    let pid = derive_provider_id_v2(
        &key.ed25519_pubkey(),
        key.mldsa65_pubkey(),
        &decoded.stable_server_id,
    );
    decoded
        .verify_current_for(
            &pid,
            &key.ed25519_pubkey(),
            key.mldsa65_pubkey(),
            NOW,
            &DirectoryAssertionRollbackGuardV1::initial(),
        )
        .unwrap();
}
