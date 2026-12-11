//! OnionPIR tables derived from an attested database.
//!
//! The attested builder produces the raw OnionPIR tables and binds them:
//! packed entries, INDEX bins, Merkle sibling rows. An OnionPIR server reads
//! their NTT form, which depends on its FHE parameters as well. That form is
//! a deterministic function of the raw files, clients verify every answer
//! against the attested Merkle root, and the server that uses it is not a
//! TEE, so it is not attested: the serving host derives it with
//! `onion_prepare` into a directory of its own, next to a [`DERIVED_FILENAME`]
//! that records what it was derived from.
//!
//! ```toml
//! [derived]
//! version = 1
//! params_id = "onionpir;wire=2;N=4096;…"
//!
//! [inputs]
//! "onion_packed_entries.bin" = "<sha256>"
//! …
//!
//! [outputs]
//! "onion_shared_ntt.bin" = "<sha256>"
//! …
//! ```
//!
//! [`OnionDerived::load_and_check`] refuses tables derived from other raw
//! files or for other FHE parameters. That guards against a stale directory;
//! it is not a security boundary.

use crate::manifest::{hex_encode, sha256_file, DbManifest, MANIFEST_FILENAME};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Sidecar of a derived-table directory.
pub const DERIVED_FILENAME: &str = "DERIVED.toml";

/// The only sidecar version this build reads and writes.
pub const SUPPORTED_VERSION: u32 = 1;

pub const PACKED_ENTRIES_FILENAME: &str = "onion_packed_entries.bin";
pub const INDEX_BINS_FILENAME: &str = "onion_index_bins.bin";
pub const INDEX_META_FILENAME: &str = "onion_index_meta.bin";
pub const SIB_ROWS_INDEX_FILENAME: &str = "merkle_onion_sib_rows_index.bin";
pub const SIB_ROWS_DATA_FILENAME: &str = "merkle_onion_sib_rows_data.bin";

pub const SHARED_NTT_FILENAME: &str = "onion_shared_ntt.bin";
pub const INDEX_ALL_FILENAME: &str = "onion_index_all.bin";
pub const SIB_INDEX_FILENAME: &str = "merkle_onion_sib_index.bin";
pub const SIB_DATA_FILENAME: &str = "merkle_onion_sib_data.bin";

/// Raw files of the database directory the derived tables are a function of.
pub const INPUT_FILENAMES: [&str; 5] = [
    SIB_ROWS_DATA_FILENAME,
    SIB_ROWS_INDEX_FILENAME,
    INDEX_BINS_FILENAME,
    INDEX_META_FILENAME,
    PACKED_ENTRIES_FILENAME,
];

/// The derived tables.
pub const OUTPUT_FILENAMES: [&str; 4] = [
    SIB_DATA_FILENAME,
    SIB_INDEX_FILENAME,
    INDEX_ALL_FILENAME,
    SHARED_NTT_FILENAME,
];

/// The raw files and derived tables of a database, as `(inputs, outputs)`.
/// A DB V3 database has no Merkle sibling rows or tables: its siblings are
/// stored in the bins.
pub fn file_sets(schema_v3: bool) -> (&'static [&'static str], &'static [&'static str]) {
    if schema_v3 {
        (&INPUT_FILENAMES[2..], &OUTPUT_FILENAMES[2..])
    } else {
        (&INPUT_FILENAMES, &OUTPUT_FILENAMES)
    }
}

/// Default derived directory of a database directory: `<dir>.onion-derived`
/// next to it.
pub fn default_derived_dir(db_dir: &Path) -> PathBuf {
    let mut name = db_dir
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "db".into());
    name.push(".onion-derived");
    db_dir.with_file_name(name)
}

/// Parsed [`DERIVED_FILENAME`].
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OnionDerived {
    pub derived: DerivedMeta,
    /// Raw file name → hex SHA-256 of the bytes the tables were derived from.
    pub inputs: BTreeMap<String, String>,
    /// Derived file name → hex SHA-256.
    pub outputs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DerivedMeta {
    pub version: u32,
    /// `onionpir::params_id()` of the build that derived the tables.
    pub params_id: String,
}

impl OnionDerived {
    /// The sidecar for `params_id`, hashing the raw files in `db_dir` and
    /// the derived files in `derived_dir` (see [`file_sets`]).
    pub fn describe(
        db_dir: &Path,
        derived_dir: &Path,
        params_id: &str,
        schema_v3: bool,
    ) -> Result<Self, String> {
        let (input_names, output_names) = file_sets(schema_v3);
        let inputs = input_names.iter().map(|name| db_dir.join(name));
        let outputs = output_names.iter().map(|name| derived_dir.join(name));
        let mut hashes = hash_files(&inputs.chain(outputs).collect::<Vec<_>>()).into_iter();
        let mut section = |names: &[&str]| -> Result<BTreeMap<String, String>, String> {
            names
                .iter()
                .map(|name| Ok((name.to_string(), hashes.next().expect("one hash per file")?)))
                .collect()
        };
        Ok(Self {
            derived: DerivedMeta {
                version: SUPPORTED_VERSION,
                params_id: params_id.to_owned(),
            },
            inputs: section(input_names)?,
            outputs: section(output_names)?,
        })
    }

    /// Whether the tables are those of a DB V3 database: no sibling tables.
    pub fn schema_v3(&self) -> bool {
        !self.outputs.contains_key(SIB_INDEX_FILENAME)
    }

    /// The exact bytes of the sidecar: keys sorted, one per line.
    pub fn to_toml(&self) -> String {
        let mut out = String::from(
            "# Written by onion_prepare. OnionPIR tables derived from the raw files\n\
             # under [inputs] for the FHE parameters in params_id; do not hand-edit.\n\n\
             [derived]\n",
        );
        out.push_str(&format!("version = {}\n", self.derived.version));
        out.push_str(&format!("params_id = \"{}\"\n", self.derived.params_id));
        for (section, files) in [("inputs", &self.inputs), ("outputs", &self.outputs)] {
            out.push_str(&format!("\n[{section}]\n"));
            for (name, hash) in files {
                out.push_str(&format!("\"{name}\" = \"{hash}\"\n"));
            }
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let parsed: Self =
            toml::from_str(text).map_err(|e| format!("{DERIVED_FILENAME} is not valid: {e}"))?;
        if parsed.derived.version != SUPPORTED_VERSION {
            return Err(format!(
                "{DERIVED_FILENAME} has version {}, this build reads {SUPPORTED_VERSION}",
                parsed.derived.version
            ));
        }
        let (input_names, output_names) = file_sets(parsed.schema_v3());
        for (section, files, names) in [
            ("inputs", &parsed.inputs, input_names),
            ("outputs", &parsed.outputs, output_names),
        ] {
            let listed: Vec<&str> = files.keys().map(String::as_str).collect();
            let mut expected = names.to_vec();
            expected.sort_unstable();
            if listed != expected {
                return Err(format!(
                    "{DERIVED_FILENAME} [{section}] lists {listed:?}, expected {expected:?}"
                ));
            }
            for (name, hash) in files {
                if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "{DERIVED_FILENAME} [{section}] {name} is not 64 hexadecimal characters"
                    ));
                }
            }
        }
        Ok(parsed)
    }

    /// Load the sidecar of `derived_dir` and check that its tables belong to
    /// the raw files of `db_dir` and to the FHE parameters `params_id`.
    ///
    /// A raw file's hash is taken from the database's `MANIFEST.toml` when
    /// that lists it (the database load has verified the manifest against
    /// the files), and computed from the file otherwise. With
    /// `verify_outputs` every derived table is hashed as well; without it
    /// only its presence is checked.
    pub fn load_and_check(
        db_dir: &Path,
        derived_dir: &Path,
        params_id: &str,
        verify_outputs: bool,
    ) -> Result<Self, String> {
        let sidecar = derived_dir.join(DERIVED_FILENAME);
        let text = std::fs::read_to_string(&sidecar)
            .map_err(|e| format!("cannot read {}: {e}", sidecar.display()))?;
        let derived = Self::parse(&text)?;
        if derived.derived.params_id != params_id {
            return Err(format!(
                "{} was derived for other FHE parameters:\n  derived: {}\n  server:  {}",
                derived_dir.display(),
                derived.derived.params_id,
                params_id
            ));
        }

        let manifest_path = db_dir.join(MANIFEST_FILENAME);
        let manifest = match std::fs::read(&manifest_path) {
            Ok(raw) => Some(
                DbManifest::parse(&raw, &manifest_path.display().to_string())
                    .map_err(|e| e.to_string())?
                    .0,
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot read {}: {e}", manifest_path.display())),
        };
        for (name, expected) in &derived.inputs {
            let listed = manifest
                .as_ref()
                .and_then(|m| m.files.get(name))
                .filter(|hash| hash.bytes().any(|b| b != b'0'));
            let actual = match listed {
                Some(hash) => hash.to_ascii_lowercase(),
                None => hash_hex(&db_dir.join(name))?,
            };
            if !expected.eq_ignore_ascii_case(&actual) {
                return Err(format!(
                    "{} was derived from another {name}: derived from {expected}, database has {actual}",
                    derived_dir.display()
                ));
            }
        }
        let tables: Vec<PathBuf> = derived
            .outputs
            .keys()
            .map(|name| derived_dir.join(name))
            .collect();
        if let Some(missing) = tables.iter().find(|path| !path.is_file()) {
            return Err(format!("derived table is missing: {}", missing.display()));
        }
        if verify_outputs {
            for ((path, actual), expected) in tables
                .iter()
                .zip(hash_files(&tables))
                .zip(derived.outputs.values())
            {
                let actual = actual?;
                if !expected.eq_ignore_ascii_case(&actual) {
                    return Err(format!(
                        "{} does not match {DERIVED_FILENAME}: expected {expected}, got {actual}",
                        path.display()
                    ));
                }
            }
        }
        Ok(derived)
    }
}

fn hash_hex(path: &Path) -> Result<String, String> {
    sha256_file(path)
        .map(|digest| hex_encode(&digest))
        .map_err(|e| format!("cannot hash {}: {e}", path.display()))
}

/// The hex SHA-256 of every file, in order. One thread per file: the tables
/// are gigabytes each, and one hash cannot be split over threads.
fn hash_files(paths: &[PathBuf]) -> Vec<Result<String, String>> {
    std::thread::scope(|scope| {
        let workers: Vec<_> = paths
            .iter()
            .map(|path| scope.spawn(move || hash_hex(path)))
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("a hashing thread panicked"))
            .collect()
    })
}

#[cfg(test)]
mod tests;
