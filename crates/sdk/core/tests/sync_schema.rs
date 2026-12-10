//! DB V2 (HASH160) and DB V3 (SHA-256) databases can be listed side by side.
//! A sync chain never crosses schemas: a script key is valid for one of them,
//! and a snapshot result cannot be merged with a delta of the other.

use pir_sdk::{
    compute_sync_plan, compute_sync_plan_for_schema, DatabaseCatalog, DatabaseInfo, DatabaseKind,
    DbSchema, PirError, SyncPlan,
};

fn db(db_id: u8, kind: DatabaseKind, height: u32, schema: DbSchema) -> DatabaseInfo {
    DatabaseInfo {
        db_id,
        kind,
        name: format!("db{db_id}"),
        height,
        index_bins: 128,
        chunk_bins: 128,
        index_k: 4,
        chunk_k: 4,
        tag_seed: 0,
        dpf_n_index: 7,
        dpf_n_chunk: 7,
        has_bucket_merkle: false,
        index_master_seed: 1,
        chunk_master_seed: 2,
        anchor_kind: 0,
        anchor_bytes: Vec::new(),
        schema,
    }
}

/// The V3 snapshot is the highest one, and a V2 delta starting at its height
/// is listed before the V3 delta: a planner that ignores the schema picks
/// `db2 (V3 full) -> db3 (V2 delta)`.
fn side_by_side() -> DatabaseCatalog {
    let delta = |base_height| DatabaseKind::Delta { base_height };
    DatabaseCatalog {
        databases: vec![
            db(0, DatabaseKind::Full, 100, DbSchema::V2),
            db(1, delta(100), 120, DbSchema::V2),
            db(2, DatabaseKind::Full, 110, DbSchema::V3),
            db(3, delta(110), 120, DbSchema::V2),
            db(4, delta(110), 120, DbSchema::V3),
        ],
    }
}

fn db_ids(plan: &SyncPlan) -> Vec<u8> {
    plan.steps.iter().map(|step| step.db_id).collect()
}

#[test]
fn a_fresh_sync_stays_inside_one_schema() {
    let catalog = side_by_side();

    let v2 = compute_sync_plan(&catalog, None).unwrap();
    assert_eq!(db_ids(&v2), [0, 1]);
    assert_eq!(v2.target_height, 120);
    assert!(v2.is_fresh_sync);
    assert_eq!(
        db_ids(&compute_sync_plan_for_schema(&catalog, DbSchema::V2, None).unwrap()),
        [0, 1]
    );

    let v3 = compute_sync_plan_for_schema(&catalog, DbSchema::V3, None).unwrap();
    assert_eq!(db_ids(&v3), [2, 4]);
    assert_eq!(v3.target_height, 120);
    assert!(v3.is_fresh_sync);
}

#[test]
fn an_incremental_sync_uses_the_delta_of_its_own_schema() {
    let catalog = side_by_side();
    assert_eq!(
        db_ids(&compute_sync_plan(&catalog, Some(110)).unwrap()),
        [3]
    );
    assert_eq!(
        db_ids(&compute_sync_plan_for_schema(&catalog, DbSchema::V3, Some(110)).unwrap()),
        [4]
    );
    // No V3 delta starts at 100: fall back to the V3 snapshot, not to db1.
    assert_eq!(
        db_ids(&compute_sync_plan_for_schema(&catalog, DbSchema::V3, Some(100)).unwrap()),
        [2, 4]
    );
}

#[test]
fn no_plan_ever_mixes_schemas() {
    let catalog = side_by_side();
    for schema in [DbSchema::V2, DbSchema::V3] {
        for last_height in [None, Some(100), Some(105), Some(110), Some(120)] {
            let plan = compute_sync_plan_for_schema(&catalog, schema, last_height).unwrap();
            for step in &plan.steps {
                assert_eq!(catalog.get(step.db_id).unwrap().schema, schema);
            }
        }
    }
}

#[test]
fn a_schema_the_server_does_not_hold_has_no_plan() {
    let v3_only = side_by_side().with_schema(DbSchema::V3);
    assert!(matches!(
        compute_sync_plan(&v3_only, None),
        Err(PirError::NoSyncPath(_))
    ));
    assert_eq!(
        db_ids(&compute_sync_plan_for_schema(&v3_only, DbSchema::V3, None).unwrap()),
        [2, 4]
    );
    assert!(matches!(
        compute_sync_plan(&DatabaseCatalog::new(), None),
        Err(PirError::InvalidCatalog(_))
    ));
}
