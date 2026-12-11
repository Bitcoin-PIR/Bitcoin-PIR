use super::*;
use std::fs;

const PARAMS: &str = "onionpir;wire=2;N=4096;test";

/// A database directory with the five raw files and a derived directory with
/// the four tables and their sidecar.
fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    fixture_for(false)
}

/// The same for a DB V3 database when `schema_v3`: three raw files, two tables.
fn fixture_for(schema_v3: bool) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let (input_names, output_names) = file_sets(schema_v3);
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("server-db");
    let derived = default_derived_dir(&db);
    fs::create_dir_all(&db).unwrap();
    fs::create_dir_all(&derived).unwrap();
    for name in input_names {
        fs::write(db.join(name), format!("raw {name}")).unwrap();
    }
    for name in output_names {
        fs::write(derived.join(name), format!("ntt {name}")).unwrap();
    }
    let sidecar = OnionDerived::describe(&db, &derived, PARAMS, schema_v3).unwrap();
    fs::write(derived.join(DERIVED_FILENAME), sidecar.to_toml()).unwrap();
    (root, db, derived)
}

#[test]
fn default_directory_sits_next_to_the_database() {
    assert_eq!(
        default_derived_dir(Path::new("/data/main_976083/server-db")),
        Path::new("/data/main_976083/server-db.onion-derived")
    );
}

#[test]
fn a_fresh_directory_loads_and_round_trips() {
    let (_root, db, derived) = fixture();
    let loaded = OnionDerived::load_and_check(&db, &derived, PARAMS, true).unwrap();
    assert_eq!(
        loaded,
        OnionDerived::describe(&db, &derived, PARAMS, false).unwrap()
    );
    assert_eq!(OnionDerived::parse(&loaded.to_toml()).unwrap(), loaded);
    assert_eq!(loaded.inputs.len(), INPUT_FILENAMES.len());
    assert_eq!(loaded.outputs.len(), OUTPUT_FILENAMES.len());
    assert!(!loaded.schema_v3());
}

#[test]
fn a_db_v3_directory_has_no_sibling_files_and_does_not_mix_with_db_v2() {
    let (_root, db, derived) = fixture_for(true);
    let loaded = OnionDerived::load_and_check(&db, &derived, PARAMS, true).unwrap();
    assert!(loaded.schema_v3());
    assert_eq!(
        loaded.inputs.keys().collect::<Vec<_>>(),
        [
            INDEX_BINS_FILENAME,
            INDEX_META_FILENAME,
            PACKED_ENTRIES_FILENAME
        ]
    );
    assert_eq!(
        loaded.outputs.keys().collect::<Vec<_>>(),
        [INDEX_ALL_FILENAME, SHARED_NTT_FILENAME]
    );
    assert_eq!(OnionDerived::parse(&loaded.to_toml()).unwrap(), loaded);

    // DB V3 tables listed with DB V2 raw files, and the reverse, are refused.
    let (_root2, db2, derived2) = fixture_for(false);
    let v2 = OnionDerived::load_and_check(&db2, &derived2, PARAMS, false).unwrap();
    let mut mixed = loaded.clone();
    mixed.inputs = v2.inputs.clone();
    assert!(OnionDerived::parse(&mixed.to_toml())
        .unwrap_err()
        .contains("[inputs] lists"));
    let mut mixed = v2;
    mixed.inputs = loaded.inputs.clone();
    assert!(OnionDerived::parse(&mixed.to_toml())
        .unwrap_err()
        .contains("[inputs] lists"));
}

#[test]
fn other_fhe_parameters_are_refused() {
    let (_root, db, derived) = fixture();
    let err = OnionDerived::load_and_check(&db, &derived, "onionpir;wire=2;N=2048;test", true)
        .unwrap_err();
    assert!(err.contains("other FHE parameters"), "{err}");
}

#[test]
fn a_changed_raw_file_is_refused() {
    let (_root, db, derived) = fixture();
    fs::write(db.join(PACKED_ENTRIES_FILENAME), "another generation").unwrap();
    let err = OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap_err();
    assert!(
        err.contains("derived from another onion_packed_entries.bin"),
        "{err}"
    );
}

#[test]
fn a_changed_table_is_refused_only_when_tables_are_hashed() {
    let (_root, db, derived) = fixture();
    fs::write(derived.join(SHARED_NTT_FILENAME), "bit rot").unwrap();
    let err = OnionDerived::load_and_check(&db, &derived, PARAMS, true).unwrap_err();
    assert!(err.contains("does not match DERIVED.toml"), "{err}");
    OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap();

    fs::remove_file(derived.join(SHARED_NTT_FILENAME)).unwrap();
    let err = OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap_err();
    assert!(err.contains("derived table is missing"), "{err}");
}

#[test]
fn the_manifest_hash_of_a_raw_file_is_used_when_listed() {
    let (_root, db, derived) = fixture();
    // The manifest names another hash for one raw file: the derived tables do
    // not belong to the database that manifest describes.
    let other = hex_encode(&pir_core::merkle::sha256(b"another generation"));
    fs::write(
        db.join(MANIFEST_FILENAME),
        format!("[manifest]\nversion = 1\n\n[files]\n\"{INDEX_BINS_FILENAME}\" = \"{other}\"\n"),
    )
    .unwrap();
    let err = OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap_err();
    assert!(
        err.contains("derived from another onion_index_bins.bin"),
        "{err}"
    );

    // A zero placeholder is not a hash: the file itself is hashed.
    fs::write(
        db.join(MANIFEST_FILENAME),
        format!(
            "[manifest]\nversion = 1\n\n[files]\n\"{INDEX_BINS_FILENAME}\" = \"{}\"\n",
            "0".repeat(64)
        ),
    )
    .unwrap();
    OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap();
}

#[test]
fn malformed_sidecars_are_refused() {
    let (_root, db, derived) = fixture();
    let good = fs::read_to_string(derived.join(DERIVED_FILENAME)).unwrap();
    for (bad, what) in [
        (good.replace("version = 1", "version = 2"), "version 2"),
        (
            good.replace(&format!("\"{SHARED_NTT_FILENAME}\""), "\"other.bin\""),
            "[outputs] lists",
        ),
        (
            good.replace(&format!("\"{INDEX_META_FILENAME}\""), "\"other.bin\""),
            "[inputs] lists",
        ),
        (format!("{good}\n[extra]\nx = 1\n"), "not valid"),
    ] {
        fs::write(derived.join(DERIVED_FILENAME), bad).unwrap();
        let err = OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap_err();
        assert!(err.contains(what), "expected {what:?} in {err:?}");
    }
    fs::remove_file(derived.join(DERIVED_FILENAME)).unwrap();
    let err = OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap_err();
    assert!(err.contains("cannot read"), "{err}");
}
