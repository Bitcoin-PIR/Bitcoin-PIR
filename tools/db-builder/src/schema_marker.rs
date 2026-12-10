//! Sidecar marker binding an intermediate artifact to DB V3.
//!
//! The intermediate files (flat UTXO set, INDEX records, grouped delta) are
//! headerless and differ between schemas only in key width, which a length
//! check cannot tell apart: a file of 25 × 37 bytes divides both ways. A DB
//! V3 artifact `<file>` therefore has a sidecar `<file>.schema` holding `3`.
//! A DB V2 artifact has none, so DB V2 build directories are unchanged.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const V3: &[u8] = b"3\n";

/// `<artifact>.schema`.
pub fn sidecar(artifact: &Path) -> PathBuf {
    let mut name = artifact.as_os_str().to_owned();
    name.push(".schema");
    PathBuf::from(name)
}

/// Mark `artifact` as written for the given schema.
pub fn record(artifact: &Path, schema_v3: bool) -> Result<(), String> {
    let path = sidecar(artifact);
    let result = if schema_v3 {
        std::fs::write(&path, V3)
    } else {
        match std::fs::remove_file(&path) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    };
    result.map_err(|error| format!("schema marker {}: {error}", path.display()))
}

/// Check that `artifact` was written for the schema this stage runs with.
pub fn require(artifact: &Path, schema_v3: bool) -> Result<(), String> {
    let path = sidecar(artifact);
    let marked_v3 = match std::fs::read(&path) {
        Ok(bytes) if bytes == V3 => true,
        Ok(_) => return Err(format!("schema marker {} is not `3`", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => return Err(format!("schema marker {}: {error}", path.display())),
    };
    match (marked_v3, schema_v3) {
        (true, false) => Err(format!(
            "{} is a DB V3 artifact: run this stage with --schema-v3",
            artifact.display()
        )),
        (false, true) => Err(format!(
            "{} is not marked DB V3: --schema-v3 needs inputs built with --schema-v3",
            artifact.display()
        )),
        _ => Ok(()),
    }
}

/// [`record`], exiting with the error. For the stage binaries.
pub fn record_or_exit(artifact: impl AsRef<Path>, schema_v3: bool) {
    exit_on_error(record(artifact.as_ref(), schema_v3));
}

/// [`require`], exiting with the error. For the stage binaries.
pub fn require_or_exit(artifact: impl AsRef<Path>, schema_v3: bool) {
    exit_on_error(require(artifact.as_ref(), schema_v3));
}

fn exit_on_error(result: Result<(), String>) {
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
