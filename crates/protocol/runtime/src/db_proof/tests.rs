use super::*;
use tempfile::TempDir;

fn write_fixture(dir: &Path) {
    std::fs::write(dir.join("build-evidence.bin"), b"\x03\x00evidence").unwrap();
    std::fs::write(dir.join("root-bundle-payload.bin"), b"payload").unwrap();
    std::fs::write(dir.join("build-evidence.sev-snp-report.bin"), b"report").unwrap();
    std::fs::write(dir.join("database.manifest.sha256"), b"database-sha").unwrap();
    std::fs::write(dir.join("all-artifacts.manifest.sha256"), b"all-sha").unwrap();
    std::fs::create_dir(dir.join("server-db")).unwrap();
    std::fs::write(dir.join("server-db").join("MANIFEST.toml"), b"manifest").unwrap();
}

#[test]
fn load_database_proof_bundle_reads_all_sidecars() {
    let temp = TempDir::new().unwrap();
    write_fixture(temp.path());

    let bundle = load_database_proof_bundle(7, temp.path()).unwrap();

    assert_eq!(bundle.db_id, 7);
    assert_eq!(bundle.build_evidence, b"\x03\x00evidence");
    assert_eq!(bundle.root_bundle_payload, b"payload");
    assert_eq!(bundle.sev_snp_report, b"report");
    assert_eq!(bundle.database_manifest_sha256, b"database-sha");
    assert_eq!(bundle.all_artifacts_manifest_sha256, b"all-sha");
    assert_eq!(bundle.server_db_manifest_toml, b"manifest");
}

#[test]
fn load_database_proof_bundle_reports_missing_sidecar_path() {
    let temp = TempDir::new().unwrap();
    write_fixture(temp.path());
    std::fs::remove_file(temp.path().join("root-bundle-payload.bin")).unwrap();

    let err = load_database_proof_bundle(7, temp.path()).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("root-bundle-payload.bin"), "{msg}");
    assert!(
        msg.contains(temp.path().to_string_lossy().as_ref()),
        "{msg}"
    );
}

/// Evidence of a database with 20-byte script keys (versions 1 and 2), of
/// an unknown version, or too short to carry a version.
#[test]
fn load_database_proof_bundle_refuses_evidence_that_is_not_version_3() {
    for (evidence, shown) in [
        (&b"\x01\x00evidence"[..], "version 1,"),
        (b"\x02\x00evidence", "version 2,"),
        (b"\x04\x00evidence", "version 4,"),
        (b"\x03", "version <truncated>,"),
        (b"", "version <truncated>,"),
    ] {
        let temp = TempDir::new().unwrap();
        write_fixture(temp.path());
        std::fs::write(temp.path().join("build-evidence.bin"), evidence).unwrap();
        let err = load_database_proof_bundle(0, temp.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let msg = err.to_string();
        assert!(msg.contains("build-evidence.bin"), "{msg}");
        assert!(msg.contains(shown), "{msg}");
        assert!(msg.contains("not version 3 (DB V3)"), "{msg}");
    }
}
