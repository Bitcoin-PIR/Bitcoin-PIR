use super::*;
use pir_db_attest::BuildKind;
use pir_sdk::DatabaseKind;

fn db(height: u32) -> DatabaseInfo {
    DatabaseInfo {
        db_id: 7,
        kind: DatabaseKind::Full,
        name: "test".into(),
        height,
        index_bins: 1,
        chunk_bins: 1,
        index_k: 1,
        chunk_k: 1,
        tag_seed: 0,
        dpf_n_index: 1,
        dpf_n_chunk: 1,
        has_bucket_merkle: true,
        index_master_seed: 0,
        chunk_master_seed: 0,
        anchor_kind: 0,
        anchor_bytes: vec![],
        schema: pir_sdk::DbSchema::V2,
    }
}

fn roots(height: u32) -> VerifiedDatabaseRoots {
    VerifiedDatabaseRoots {
        db_id: 7,
        manifest_root: [0; 32],
        build_kind: BuildKind::Snapshot,
        from_height: 0,
        from_block_hash: [0; 32],
        height,
        block_hash: [0; 32],
        muhash: [0; 32],
        bucket_super_root: [1; 32],
        onion_super_root: [2; 32],
        onion_entry_size: 3328,
        onion_layout_v2: None,
        params_hash: [0; 32],
        network_magic: [0; 4],
        builder_binary_sha256: [0; 32],
        builder_git_commit: "test".into(),
    }
}

#[test]
fn install_is_explicit_and_rotation_invalidates() {
    let mut state = VerifiedRootState::default();
    assert!(state.get(7).is_none());
    state
        .install(
            &DatabaseCatalog {
                databases: vec![db(10)],
            },
            roots(10),
        )
        .unwrap();
    assert!(state.get(7).is_some());
    state.reconcile_catalog(&DatabaseCatalog {
        databases: vec![db(11)],
    });
    assert!(state.get(7).is_none());
}

#[test]
fn query_parameter_rotation_invalidates_roots() {
    let baseline = db(10);
    let variants = [
        DatabaseInfo {
            tag_seed: 1,
            ..baseline.clone()
        },
        DatabaseInfo {
            dpf_n_index: 2,
            ..baseline.clone()
        },
        DatabaseInfo {
            dpf_n_chunk: 2,
            ..baseline.clone()
        },
        DatabaseInfo {
            has_bucket_merkle: false,
            ..baseline.clone()
        },
    ];

    for changed in variants {
        let mut state = VerifiedRootState::default();
        state
            .install(
                &DatabaseCatalog {
                    databases: vec![baseline.clone()],
                },
                roots(10),
            )
            .unwrap();
        state.reconcile_catalog(&DatabaseCatalog {
            databases: vec![changed],
        });
        assert!(state.get(7).is_none());
    }
}
