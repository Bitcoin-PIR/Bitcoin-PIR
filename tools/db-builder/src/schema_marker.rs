//! Sidecar marker binding an intermediate artifact to DB V3.
//!
//! The intermediate files (flat UTXO set, INDEX records, grouped delta) are
//! headerless, and a length check cannot tell a file with 32-byte SHA-256
//! script keys from one with keys of another width: a file of 25 × 37 bytes
//! divides both ways. An artifact `<file>` therefore has a sidecar
//! `<file>.schema` holding `3`, and a stage refuses an input without it.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const V3: &[u8] = b"3\n";

/// `<artifact>.schema`.
pub fn sidecar(artifact: &Path) -> PathBuf {
    let mut name = artifact.as_os_str().to_owned();
    name.push(".schema");
    PathBuf::from(name)
}

/// Mark `artifact` as a DB V3 artifact.
pub fn record(artifact: &Path) -> Result<(), String> {
    let path = sidecar(artifact);
    std::fs::write(&path, V3).map_err(|error| format!("schema marker {}: {error}", path.display()))
}

/// Check that `artifact` is marked as a DB V3 artifact.
pub fn require(artifact: &Path) -> Result<(), String> {
    let path = sidecar(artifact);
    match std::fs::read(&path) {
        Ok(bytes) if bytes == V3 => Ok(()),
        Ok(_) => Err(format!("schema marker {} is not `3`", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(format!(
            "{} is not marked DB V3 ({} is missing): only DB V3 inputs can be built from",
            artifact.display(),
            path.display()
        )),
        Err(error) => Err(format!("schema marker {}: {error}", path.display())),
    }
}

/// [`record`], exiting with the error. For the stage binaries.
pub fn record_or_exit(artifact: impl AsRef<Path>) {
    exit_on_error(record(artifact.as_ref()));
}

/// [`require`], exiting with the error. For the stage binaries.
pub fn require_or_exit(artifact: impl AsRef<Path>) {
    exit_on_error(require(artifact.as_ref()));
}

fn exit_on_error(result: Result<(), String>) {
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
