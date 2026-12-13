use super::*;
use std::fs;

const PARAMS: &str = "onionpir;wire=2;N=4096;test";

/// A database directory with the three raw files and a derived directory
/// with the two tables and their sidecar.
fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let (input_names, output_names) = (INPUT_FILENAMES, OUTPUT_FILENAMES);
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
    let sidecar = OnionDerived::describe(&db, &derived, PARAMS).unwrap();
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
        OnionDerived::describe(&db, &derived, PARAMS).unwrap()
    );
    assert_eq!(OnionDerived::parse(&loaded.to_toml()).unwrap(), loaded);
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
}

/// A sidecar that lists Merkle sibling rows among the raw files, or Merkle
/// sibling tables among the derived ones, does not describe the tables of
/// a DB V3 database, whose bins carry their Merkle paths.
#[test]
fn a_sidecar_that_lists_merkle_sibling_tables_is_refused() {
    let (_root, db, derived) = fixture();
    let good = fs::read_to_string(derived.join(DERIVED_FILENAME)).unwrap();
    let hash = "ab".repeat(32);
    let sibling_rows = format!(
        "[inputs]\n\"merkle_onion_sib_rows_data.bin\" = \"{hash}\"\n\
         \"merkle_onion_sib_rows_index.bin\" = \"{hash}\"\n"
    );
    let sibling_tables = format!(
        "[outputs]\n\"merkle_onion_sib_data.bin\" = \"{hash}\"\n\
         \"merkle_onion_sib_index.bin\" = \"{hash}\"\n"
    );
    for (sidecar, section) in [
        (
            good.replace("[inputs]\n", &sibling_rows)
                .replace("[outputs]\n", &sibling_tables),
            "[inputs] lists",
        ),
        (good.replace("[inputs]\n", &sibling_rows), "[inputs] lists"),
        (
            good.replace("[outputs]\n", &sibling_tables),
            "[outputs] lists",
        ),
    ] {
        assert_ne!(sidecar, good);
        for err in [OnionDerived::parse(&sidecar).unwrap_err(), {
            fs::write(derived.join(DERIVED_FILENAME), &sidecar).unwrap();
            OnionDerived::load_and_check(&db, &derived, PARAMS, false).unwrap_err()
        }] {
            assert!(err.contains(section), "{err}");
            assert!(err.contains("merkle_onion_sib_"), "{err}");
            assert!(err.contains("not the tables of a DB V3 database"), "{err}");
        }
    }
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
