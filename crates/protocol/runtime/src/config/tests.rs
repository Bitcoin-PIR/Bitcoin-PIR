use super::*;

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bpir-runtime-config-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn load_resolves_relative_database_and_proof_paths_against_config_dir() {
    let dir = temp_dir();
    let config_path = dir.join("databases.toml");
    std::fs::write(
        &config_path,
        r#"
[[database]]
name = "delta_940611_948454"
type = "delta"
path = "deltas/940611_948454_canonical_20260615"
proof_v2_dir = "attestations/delta_940611_948454_sev_snp_v2"
base_height = 940611
height = 948454
"#,
    )
    .unwrap();

    let config = ServerConfig::try_load(&config_path).unwrap();
    let db = &config.databases[0];

    assert_eq!(
        PathBuf::from(&db.path),
        dir.join("deltas/940611_948454_canonical_20260615")
    );
    assert_eq!(
        db.proof_v2_dir.as_ref().unwrap(),
        &dir.join("attestations/delta_940611_948454_sev_snp_v2")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn onion_derived_dir_defaults_next_to_the_database_and_resolves_when_set() {
    let dir = std::env::temp_dir().join(format!(
        "bpir-runtime-config-derived-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("databases.toml");
    std::fs::write(
        &config_path,
        r#"
[[database]]
name = "main"
type = "full"
path = "generations/976083/db0/server-db"
base_height = 0
height = 976083

[[database]]
name = "delta"
type = "delta"
path = "generations/976083/db1/server-db"
onion_derived_dir = "derived/db1"
base_height = 948454
height = 976083
"#,
    )
    .unwrap();

    let config = ServerConfig::try_load(&config_path).unwrap();
    assert_eq!(
        config.onion_derived_dir(0),
        dir.join("generations/976083/db0/server-db.onion-derived")
    );
    assert_eq!(config.onion_derived_dir(1), dir.join("derived/db1"));

    let _ = std::fs::remove_dir_all(&dir);
}

const WITH_PROOF_DIR: &str = r#"
[[database]]
name = "main"
type = "full"
path = "db0"
proof_v2_dir = "proof0"
base_height = 0
height = 976083

[[database]]
name = "delta_976083_977000"
type = "delta"
path = "db1"
proof_dir = "attestations/delta"
proof_v2_dir = "proof1"
base_height = 976083
height = 977000
"#;

#[test]
fn a_config_that_sets_proof_dir_is_refused_with_the_database_name() {
    let error = ServerConfig::from_toml(WITH_PROOF_DIR).unwrap_err();
    assert!(
        error.contains("database 1 (delta_976083_977000) sets proof_dir"),
        "{error}"
    );
    assert!(error.contains("proof_v2_dir"), "{error}");

    let without = WITH_PROOF_DIR.replace("proof_dir = \"attestations/delta\"\n", "");
    let config = ServerConfig::from_toml(&without).unwrap();
    assert_eq!(config.databases.len(), 2);
    assert_eq!(
        config.databases[1].proof_v2_dir.as_deref(),
        Some(Path::new("proof1"))
    );
    // What the config writes back has no such key either.
    assert!(!toml::to_string(&config).unwrap().contains("proof_dir"));
}

#[test]
fn loading_a_config_that_sets_proof_dir_stops() {
    let dir = std::env::temp_dir().join(format!(
        "bpir-runtime-config-proof-dir-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("databases.toml");
    std::fs::write(&config_path, WITH_PROOF_DIR).unwrap();
    let error = ServerConfig::try_load(&config_path).unwrap_err();
    assert!(
        error.contains("database 1 (delta_976083_977000) sets proof_dir"),
        "{error}"
    );
}
