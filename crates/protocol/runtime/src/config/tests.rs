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
proof_dir = "attestations/delta_940611_948454_sev_snp"
proof_v2_dir = "attestations/delta_940611_948454_sev_snp_v2"
base_height = 940611
height = 948454
"#,
    )
    .unwrap();

    let config = ServerConfig::load(&config_path);
    let db = &config.databases[0];

    assert_eq!(
        PathBuf::from(&db.path),
        dir.join("deltas/940611_948454_canonical_20260615")
    );
    assert_eq!(
        db.proof_dir.as_ref().unwrap(),
        &dir.join("attestations/delta_940611_948454_sev_snp")
    );
    assert_eq!(
        db.proof_v2_dir.as_ref().unwrap(),
        &dir.join("attestations/delta_940611_948454_sev_snp_v2")
    );

    let _ = std::fs::remove_dir_all(&dir);
}
