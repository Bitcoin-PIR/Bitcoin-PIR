use pir_runtime_core::config::ServerConfig;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn staging_script_creates_singleton_v2_catalog_and_rejects_legacy_flags() {
    let root = repo_root();
    let script = root.join("scripts/stage_vpsbg_tier3_generation.sh");
    let bundle_script = root.join("scripts/data-bundle.sh");
    let tmp = tempfile::tempdir().expect("tempdir");

    let build_out = tmp.path().join("build-out");
    fs::create_dir_all(build_out.join("server-db")).unwrap();
    fs::create_dir_all(build_out.join("oram-direct-inputs")).unwrap();
    for (rel, body) in [
        (
            "server-db/MANIFEST.toml",
            b"[manifest]\nversion = 1\n".as_slice(),
        ),
        ("server-db/chain_anchor.bin", b"anchor"),
        ("build-evidence.bin", b"evidence"),
        ("root-bundle-payload.bin", b"root-bundle"),
        ("build-evidence.sev-snp-report.bin", b"snp-report"),
        ("database.manifest.sha256", b"db-manifest"),
        ("all-artifacts.manifest.sha256", b"all-artifacts"),
        ("oram-direct-inputs/utxo_chunks_index_nodust.bin", b"idx"),
        ("oram-direct-inputs/utxo_chunks_nodust.bin", b"chk"),
        ("oram-direct-inputs/direct-inputs.sha256", b"direct"),
    ] {
        fs::write(build_out.join(rel), body).unwrap();
    }

    let data_root = tmp.path().join("data-root");
    let candidate = tmp.path().join("databases.toml.candidate");
    let out = Command::new("bash")
        .arg(&script)
        .args(["--generation", "gen-976083"])
        .args(["--db0-output", build_out.to_str().unwrap()])
        .args(["--db0-name", "main"])
        .args(["--db0-type", "full"])
        .args(["--db0-base-height", "0"])
        .args(["--db0-height", "976083"])
        .args(["--data-root", data_root.to_str().unwrap()])
        .args(["--candidate-config", candidate.to_str().unwrap()])
        .output()
        .expect("run stage_vpsbg_tier3_generation.sh");
    assert!(
        out.status.success(),
        "staging failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cfg = ServerConfig::try_load(&candidate).unwrap();
    assert_eq!(cfg.databases.len(), 1);
    let db = &cfg.databases[0];
    assert_eq!(db.name, "main");
    assert_eq!(db.db_type, "full");
    assert_eq!(db.base_height, 0);
    assert_eq!(db.height, 976083);
    // The only proof key of a staged catalog is proof_v2_dir.
    assert!(!fs::read_to_string(&candidate)
        .unwrap()
        .contains("proof_dir"));
    let expected_v2 = data_root.join("generations/gen-976083/db0");
    assert_eq!(db.proof_v2_dir.as_deref(), Some(expected_v2.as_path()));
    assert_eq!(
        Path::new(&db.path),
        data_root.join("generations/gen-976083/db0/server-db")
    );

    // data-bundle hash on the staged tree must list each relative file once (no server-db dupes).
    let hash_out = Command::new("bash")
        .arg(&bundle_script)
        .arg("hash")
        .arg(data_root.to_str().unwrap())
        .arg(candidate.to_str().unwrap())
        .output()
        .expect("run data-bundle.sh hash");
    assert!(
        hash_out.status.success(),
        "data-bundle.sh hash failed: {}",
        String::from_utf8_lossy(&hash_out.stderr)
    );
    let stdout = String::from_utf8(hash_out.stdout).expect("utf8 hash output");
    let rel_paths: Vec<&str> = stdout
        .lines()
        .map(|l| l.split("  ").nth(1).expect("sha256sum format"))
        .collect();
    assert_eq!(rel_paths.len(), 10);
    let unique: HashSet<&str> = rel_paths.iter().copied().collect();
    assert_eq!(
        unique.len(),
        rel_paths.len(),
        "duplicate files emitted by data-bundle.sh hash: {rel_paths:?}"
    );
    assert!(rel_paths.contains(&"generations/gen-976083/db0/server-db/MANIFEST.toml"));
    assert!(rel_paths.contains(&"generations/gen-976083/db0/build-evidence.bin"));

    // Legacy --db1-output and --db0-proof-v1 flags must be rejected.
    for legacy_flag in ["--db1-output", "--db0-proof-v1", "--db1-proof-v1"] {
        let bad = Command::new("bash")
            .arg(&script)
            .args(["--generation", "bad"])
            .args(["--db0-output", build_out.to_str().unwrap()])
            .args(["--db0-name", "main"])
            .args(["--db0-type", "full"])
            .args(["--db0-base-height", "0"])
            .args(["--db0-height", "976083"])
            .args([legacy_flag, build_out.to_str().unwrap()])
            .output()
            .expect("run legacy flag check");
        assert!(
            !bad.status.success(),
            "{legacy_flag} should be rejected in singleton V2 mode"
        );
    }
}

#[test]
fn data_bundle_976083_catalog_and_sums_match_attested_proofs() {
    let root = repo_root();
    let bundle_dir = root.join("deploy/data-bundles/976083");
    let cfg = ServerConfig::try_load(&bundle_dir.join("databases.toml")).unwrap();
    assert_eq!(cfg.databases.len(), 1);
    let db = &cfg.databases[0];
    assert_eq!(db.name, "main");
    assert_eq!(db.db_type, "full");
    assert_eq!(db.base_height, 0);
    assert_eq!(db.height, 976083);
    assert_eq!(
        db.proof_v2_dir.as_deref(),
        Some(bundle_dir.join("generations/976083/db0").as_path())
    );

    let sums_raw = fs::read_to_string(bundle_dir.join("SHA256SUMS")).expect("read SHA256SUMS");
    let mut bundle_map = BTreeMap::new();
    for line in sums_raw.lines() {
        let (hash, path) = line.split_once("  ").expect("sha256sum line");
        assert_eq!(hash.len(), 64);
        assert!(bundle_map.insert(path, hash).is_none(), "dup {path}");
    }
    assert_eq!(bundle_map.len(), 21);

    let proof_dir = root.join("web/public/proofs/oram-source/mainnet-976083-7680-v4");
    for (disk_name, rel_dest) in [
        (
            "all-artifacts.manifest.sha256",
            "generations/976083/db0/all-artifacts.manifest.sha256",
        ),
        ("ark.pem", "generations/976083/db0/ark.pem"),
        ("ask.pem", "generations/976083/db0/ask.pem"),
        (
            "build-evidence.bin",
            "generations/976083/db0/build-evidence.bin",
        ),
        (
            "build-evidence.sev-snp-report.bin",
            "generations/976083/db0/build-evidence.sev-snp-report.bin",
        ),
        (
            "database.manifest.sha256",
            "generations/976083/db0/database.manifest.sha256",
        ),
        (
            "root-bundle-payload.bin",
            "generations/976083/db0/root-bundle-payload.bin",
        ),
        (
            "server-db-MANIFEST.toml",
            "generations/976083/db0/server-db/MANIFEST.toml",
        ),
        ("vcek.pem", "generations/976083/db0/vcek.pem"),
    ] {
        let actual = sha256_hex(&fs::read(proof_dir.join(disk_name)).unwrap());
        assert_eq!(
            bundle_map.get(rel_dest),
            Some(&actual.as_str()),
            "{rel_dest}"
        );
    }

    let all_arts = fs::read_to_string(proof_dir.join("all-artifacts.manifest.sha256")).unwrap();
    let mut direct_input_count = 0;
    for line in all_arts.lines() {
        let (h, name) = line.split_once("  ").unwrap();
        if name.starts_with("oram-direct-inputs/") {
            direct_input_count += 1;
            let key = format!("generations/976083/db0/{name}");
            assert_eq!(bundle_map.get(key.as_str()), Some(&h), "{key}");
        }
    }
    assert_eq!(direct_input_count, 4);

    let db_manifest = fs::read_to_string(proof_dir.join("database.manifest.sha256")).unwrap();
    let db_manifest_map: BTreeMap<&str, &str> = db_manifest
        .lines()
        .map(|line| {
            let (h, name) = line.split_once("  ").unwrap();
            (name, h)
        })
        .collect();
    let manifest: toml::Value =
        toml::from_str(&fs::read_to_string(proof_dir.join("server-db-MANIFEST.toml")).unwrap())
            .unwrap();
    let files = manifest["files"].as_table().unwrap();
    assert_eq!(files.len(), 8);
    let zero_hash = "0".repeat(64);
    for (fname, expected) in files {
        let expected_hex = expected.as_str().unwrap();
        let key = format!("generations/976083/db0/server-db/{fname}");
        let bundle_hash = bundle_map
            .get(key.as_str())
            .copied()
            .unwrap_or_else(|| panic!("missing {key}"));
        if expected_hex == zero_hash {
            assert_eq!(
                Some(&bundle_hash),
                db_manifest_map.get(fname.as_str()),
                "{fname} real hash must match database.manifest.sha256"
            );
        } else {
            assert_eq!(bundle_hash, expected_hex, "{key}");
        }
    }
}
