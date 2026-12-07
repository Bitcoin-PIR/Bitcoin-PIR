//! Runtime-side loading for attested-builder database proof sidecars.
//!
//! This module intentionally does not verify proof semantics. It only packages
//! the small proof files into a wire bundle so clients/admin tooling can verify
//! them with `pir-db-attest`.

use crate::protocol::DatabaseProofBundle;
use std::io;
use std::path::Path;

pub fn load_database_proof_bundle(
    db_id: u8,
    proof_dir: impl AsRef<Path>,
) -> io::Result<DatabaseProofBundle> {
    let proof_dir = proof_dir.as_ref();
    Ok(DatabaseProofBundle {
        db_id,
        build_evidence: read(proof_dir, "build-evidence.bin")?,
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
