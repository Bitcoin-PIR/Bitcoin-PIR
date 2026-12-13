//! Runtime-side loading for attested-builder database proof sidecars.
//!
//! This module packages the small proof files into a wire bundle so
//! clients/admin tooling can verify them with `pir-db-attest`. It verifies
//! none of the proof; it reads the version of the build evidence, because a
//! server serves the proof of a DB V3 database only.

use crate::protocol::DatabaseProofBundle;
use std::io;
use std::path::Path;

/// Version field of DB V3 build evidence: the first two bytes of
/// `build-evidence.bin`, little-endian (`pir_db_attest::EVIDENCE_VERSION_V3`).
pub const BUILD_EVIDENCE_VERSION_V3: u16 = 3;

/// Load the proof sidecars of `proof_dir`. Build evidence of any version
/// but 3 is refused: it describes a database this server does not serve.
pub fn load_database_proof_bundle(
    db_id: u8,
    proof_dir: impl AsRef<Path>,
) -> io::Result<DatabaseProofBundle> {
    let proof_dir = proof_dir.as_ref();
    let build_evidence = read(proof_dir, "build-evidence.bin")?;
    let version = build_evidence
        .get(..2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]));
    if version != Some(BUILD_EVIDENCE_VERSION_V3) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} is build evidence version {}, not version {BUILD_EVIDENCE_VERSION_V3} (DB V3)",
                proof_dir.join("build-evidence.bin").display(),
                version.map_or("<truncated>".to_owned(), |v| v.to_string()),
            ),
        ));
    }
    Ok(DatabaseProofBundle {
        db_id,
        build_evidence,
        root_bundle_payload: read(proof_dir, "root-bundle-payload.bin")?,
        sev_snp_report: read(proof_dir, "build-evidence.sev-snp-report.bin")?,
        database_manifest_sha256: read(proof_dir, "database.manifest.sha256")?,
        all_artifacts_manifest_sha256: read(proof_dir, "all-artifacts.manifest.sha256")?,
        server_db_manifest_toml: read(proof_dir, "server-db/MANIFEST.toml")?,
    })
}

fn read(proof_dir: &Path, rel: &str) -> io::Result<Vec<u8>> {
    let path = proof_dir.join(rel);
    std::fs::read(&path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to read {}: {}", path.display(), err),
        )
    })
}

#[cfg(test)]
mod tests;
