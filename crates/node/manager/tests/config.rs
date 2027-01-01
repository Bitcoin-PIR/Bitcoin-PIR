use pir_node_manager::config::{
    build_argv, ConfigStore, NodeDirs, ServiceSettings, Supervisor, APP_IDENTIFIER, DEFAULT_SERVICE,
};
use std::path::{Path, PathBuf};

#[test]
fn import_resolves_paths_and_preserves_spaces_as_single_argv_items() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source bundle");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("databases.toml"),
        r#"
[[database]]
name = "main"
type = "full"
path = "checkpoints/main database"
proof_v2_dir = "proofs/main"
base_height = 0
height = 123
"#,
    )
    .unwrap();
    let store = ConfigStore::load(
        temporary.path().join("config"),
        temporary.path().join("data"),
    )
    .unwrap();
    store
        .import_bundle(DEFAULT_SERVICE, source.join("databases.toml"))
        .unwrap();
    let snapshot = store.snapshot(DEFAULT_SERVICE).unwrap();
    let mut settings = snapshot.settings.services[0].clone();
    let active = settings.active_catalog.clone().unwrap();
    let database = &snapshot.catalog.unwrap().databases[0];
    assert_eq!(
        database.path,
        source
            .join("checkpoints/main database")
            .to_string_lossy()
            .into_owned()
    );
    assert_eq!(database.proof_v2_dir, Some(source.join("proofs/main")));

    settings.serve_queries = true;
    settings.extra_args = vec!["--identity-server-id".into(), "node one".into()];
    let argv = build_argv(&settings);
    assert!(argv.contains(&active.to_string_lossy().into_owned()));
    assert!(argv.contains(&"--serve-queries".to_owned()));
    assert_eq!(
        &argv[argv.len() - 2..],
        ["--identity-server-id", "node one"]
    );
}

#[test]
fn invalid_raw_catalog_does_not_replace_the_active_file() {
    let temporary = tempfile::tempdir().unwrap();
    let store = ConfigStore::load(
        temporary.path().join("config"),
        temporary.path().join("data"),
    )
    .unwrap();
    let source = temporary.path().join("databases.toml");
    std::fs::write(&source, "database = []\n").unwrap();
    store.import_bundle(DEFAULT_SERVICE, source).unwrap();
    let active = store
        .service(DEFAULT_SERVICE)
        .unwrap()
        .active_catalog
        .unwrap();
    let before = std::fs::read_to_string(&active).unwrap();
    assert!(store
        .save_raw_catalog(DEFAULT_SERVICE, "not valid TOML = [".into())
        .is_err());
    assert_eq!(std::fs::read_to_string(active).unwrap(), before);
}

/// `proof_dir` is not a key of a catalog. A bundle or an edit that sets it
/// is refused with the name of the database, and changes nothing.
#[test]
fn a_catalog_that_sets_proof_dir_is_refused() {
    const WITH_PROOF_DIR: &str = r#"
[[database]]
name = "main"
type = "full"
path = "checkpoints/main"
proof_dir = "proofs/main"
proof_v2_dir = "proofs/main_v2"
base_height = 0
height = 123
"#;
    let temporary = tempfile::tempdir().unwrap();
    let store = ConfigStore::load(
        temporary.path().join("config"),
        temporary.path().join("data"),
    )
    .unwrap();
    let source = temporary.path().join("databases.toml");
    std::fs::write(&source, WITH_PROOF_DIR).unwrap();
    let error = store
        .import_bundle(DEFAULT_SERVICE, source.clone())
        .unwrap_err();
    assert!(
        error.contains("database 0 (main) sets proof_dir"),
        "{error}"
    );
    assert!(store
        .service(DEFAULT_SERVICE)
        .unwrap()
        .active_catalog
        .is_none());

    let accepted = WITH_PROOF_DIR.replace("proof_dir = \"proofs/main\"\n", "");
    std::fs::write(&source, &accepted).unwrap();
    store.import_bundle(DEFAULT_SERVICE, source).unwrap();
    let active = store
        .service(DEFAULT_SERVICE)
        .unwrap()
        .active_catalog
        .unwrap();
    let before = std::fs::read_to_string(&active).unwrap();
    assert!(!before.contains("proof_dir"));
    let error = store
        .save_raw_catalog(DEFAULT_SERVICE, WITH_PROOF_DIR.into())
        .unwrap_err();
    assert!(
        error.contains("database 0 (main) sets proof_dir"),
        "{error}"
    );
    assert_eq!(std::fs::read_to_string(&active).unwrap(), before);

    // A catalog file edited by hand to set it does not load.
    std::fs::write(&active, WITH_PROOF_DIR).unwrap();
    let error = store.snapshot(DEFAULT_SERVICE).err().unwrap();
    assert!(
        error.contains("database 0 (main) sets proof_dir"),
        "{error}"
    );
}

#[test]
fn reimport_does_not_erase_user_catalog_edits() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("databases.toml");
    std::fs::write(&source, "database = []\n").unwrap();
    let store = ConfigStore::load(
        temporary.path().join("config"),
        temporary.path().join("data"),
    )
    .unwrap();
    store
        .import_bundle(DEFAULT_SERVICE, PathBuf::from(&source))
        .unwrap();
    let active = store
        .service(DEFAULT_SERVICE)
        .unwrap()
        .active_catalog
        .unwrap();
    std::fs::write(&active, "database = []\n# operator edit\n").unwrap();
    store.import_bundle(DEFAULT_SERVICE, source).unwrap();
    assert_eq!(
        std::fs::read_to_string(active).unwrap(),
        "database = []\n# operator edit\n"
    );
}

#[test]
fn a_version_1_file_becomes_one_service_and_services_keep_separate_catalogs() {
    let temporary = tempfile::tempdir().unwrap();
    let config_dir = temporary.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("node.toml"),
        format!(
            // A literal string: a Windows path's backslashes are not escapes.
            r#"schema_version = 1
data_dir = '{}'
bind_address = "127.0.0.1"
port = 9000
role = "secondary"
serve_queries = true
serve_hints = false
extra_args = []
close_to_tray = false
"#,
            temporary.path().join("data").display()
        ),
    )
    .unwrap();
    let store = ConfigStore::load(config_dir, temporary.path().join("unused")).unwrap();
    let mut settings = store.settings();
    assert_eq!(settings.schema_version, 2);
    assert!(!settings.close_to_tray);
    assert_eq!(settings.services.len(), 1);
    assert_eq!(settings.services[0].name, DEFAULT_SERVICE);
    assert_eq!(settings.services[0].port, 9000);
    assert!(build_argv(&settings.services[0])
        .windows(2)
        .any(|pair| pair == ["--role", "primary"]));
    assert!(settings.services[0].yield_on_memory_pressure);
    assert!(build_argv(&settings.services[0]).contains(&"--yield-on-memory-pressure".to_owned()));

    let mut disabled = settings.services[0].clone();
    disabled.yield_on_memory_pressure = false;
    assert!(!build_argv(&disabled).contains(&"--yield-on-memory-pressure".to_owned()));

    settings.services.push(ServiceSettings::new("hints", 9001));
    store.save_settings(settings.clone()).unwrap();
    let source = temporary.path().join("databases.toml");
    std::fs::write(&source, "database = []\n").unwrap();
    store
        .import_bundle(DEFAULT_SERVICE, source.clone())
        .unwrap();
    store.import_bundle("hints", source).unwrap();
    let first = store.service(DEFAULT_SERVICE).unwrap().active_catalog;
    let second = store.service("hints").unwrap().active_catalog;
    assert!(first.is_some() && second.is_some() && first != second);

    settings.services.push(ServiceSettings::new("hints", 9002));
    assert!(store.save_settings(settings).is_err());
    assert!(store.snapshot("missing").is_err());
}

#[test]
fn hand_copied_pir2_settings_reuse_the_current_binary_catalog_and_identity() {
    let temporary = tempfile::tempdir().unwrap();
    let config_dir = temporary.path().join("config");
    std::fs::create_dir_all(&config_dir).unwrap();
    let catalog = temporary.path().join("current data/databases.toml");
    std::fs::create_dir_all(catalog.parent().unwrap()).unwrap();
    std::fs::write(&catalog, "database = []\n").unwrap();
    let binary = temporary.path().join("current bin/unified_server");
    std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
    std::fs::write(&binary, "unchanged").unwrap();
    let logs = temporary.path().join("logs");
    std::fs::write(
        config_dir.join("node.toml"),
        format!(
            "schema_version = 2\n\
             data_dir = '{}'\n\
             close_to_tray = true\n\
             [[service]]\n\
             name = 'pir2'\n\
             active_catalog = '{}'\n\
             server_binary = '{}'\n\
             bind_address = '127.0.0.1'\n\
             port = 8092\n\
             role = 'secondary'\n\
             serve_queries = true\n\
             serve_hints = false\n\
             extra_args = ['--identity-key-path', '/nodes/identity/server.key', '--identity-server-id', 'pir2-macbook-v1']\n\
             supervisor = 'launchd'\n\
             launchd_label = 'org.bitcoinpir.pir2-macbook'\n\
             log_dir = '{}'\n",
            temporary.path().join("app data").display(),
            catalog.display(),
            binary.display(),
            logs.display(),
        ),
    )
    .unwrap();

    let store = ConfigStore::load(config_dir, temporary.path().join("unused")).unwrap();
    let service = store.service("pir2").unwrap();
    assert_eq!(service.supervisor, Supervisor::Launchd);
    assert_eq!(service.server_binary, Some(binary));
    assert_eq!(service.active_catalog, Some(catalog.clone()));
    let argv = build_argv(&service);
    assert!(argv.contains(&catalog.to_string_lossy().into_owned()));
    assert!(argv.windows(2).any(|pair| pair == ["--role", "primary"]));
    assert!(service.yield_on_memory_pressure);
    assert!(argv.contains(&"--yield-on-memory-pressure".to_owned()));
    assert!(argv
        .windows(2)
        .any(|pair| pair == ["--identity-server-id", "pir2-macbook-v1"]));
    let snapshot = store.snapshot("pir2").unwrap();
    assert_eq!(snapshot.catalog.unwrap().databases.len(), 0);
}

#[test]
fn a_new_node_keeps_its_data_in_the_local_directory_of_the_user() {
    let dirs = NodeDirs::platform().unwrap();
    assert!(dirs.config.ends_with(APP_IDENTIFIER));
    assert!(dirs.data.ends_with(Path::new(APP_IDENTIFIER).join("data")));
    // On Windows the configuration roams with the user and the data,
    // which holds database bundles, does not.
    #[cfg(windows)]
    {
        let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        let roaming = PathBuf::from(std::env::var_os("APPDATA").unwrap());
        assert!(dirs.data.starts_with(&local), "{}", dirs.data.display());
        assert!(
            dirs.config.starts_with(&roaming),
            "{}",
            dirs.config.display()
        );
        assert!(!dirs.data.starts_with(&roaming));
    }
    #[cfg(not(windows))]
    assert_eq!(
        dirs.data.parent(),
        dirs::data_dir()
            .map(|dir| dir.join(APP_IDENTIFIER))
            .as_deref()
    );
}
