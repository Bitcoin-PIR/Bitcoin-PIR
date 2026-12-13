//! DB manifest format and verification.
//!
//! Every loaded DB directory contains a `MANIFEST.toml` listing the
//! SHA-256 of every file the server is expected to mmap. At startup,
//! [`MappedDatabase::try_load`](crate::table::MappedDatabase::try_load) verifies
//! the manifest before opening any cuckoo file. The manifest's own
//! SHA-256 ("manifest root") is returned and stored on the
//! [`MappedDatabase`](crate::table::MappedDatabase) so later attestation
//! code can fold it into REPORT_DATA.
//!
//! The producer side is `scripts/build_db_manifest.sh` in the repo root;
//! it walks the DB dir, hashes every file, and emits a deterministic TOML.
//! [`DbManifest::write_for_dir`] writes the same `[manifest]` and `[files]`
//! sections (without a `[direct_oram]` section).
//!
//! Format:
//! ```toml
//! [manifest]
//! version = 1
//! generated_at = "2026-05-02T13:50:00Z"
//!
//! [files]
//! "batch_pir_cuckoo.bin" = "abc123…"
//! "chunk_pir_cuckoo.bin" = "def456…"
//! ```
//!
//! Verification rules:
//! - Every file listed under `[files]` must exist and hash-match.
//! - Every regular file in the dir (recursively, excluding `MANIFEST.toml`)
//!   must appear under `[files]`. The only exception is a canonically named
//!   per-bucket Merkle sibling table in a typed Direct-ORAM manifest that
//!   already binds the complete root, ordered roots, and tree-top cache.
//!   Sibling rows are untrusted proof auxiliaries: clients verify them against
//!   that bound root.
//! - The version must match `SUPPORTED_VERSION`.
//!
//! An absent `MANIFEST.toml` is `Ok(None)` here;
//! [`MappedDatabase::try_load`](crate::table::MappedDatabase::try_load)
//! refuses such a directory.

use pir_core::merkle::{sha256, Hash256, HASH_SIZE};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;

/// Filename the verifier looks for in each DB dir.
pub const MANIFEST_FILENAME: &str = "MANIFEST.toml";

/// The only manifest schema version this build accepts.
pub const SUPPORTED_VERSION: u32 = 1;

/// Parsed `MANIFEST.toml`.
#[derive(Debug, Clone, Deserialize)]
pub struct DbManifest {
    pub manifest: ManifestMeta,
    /// Map of relative file path → hex SHA-256 (case-insensitive).
    pub files: BTreeMap<String, String>,
    /// Optional exact logical source binding for production Direct ORAM.
    /// The section is part of the manifest bytes and therefore of the
    /// attested `manifest_root`; it does not make the source files runtime DB
    /// artifacts or add them to `[files]`.
    #[serde(default)]
    pub direct_oram: Option<DirectOramManifestV1>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManifestMeta {
    pub version: u32,
    #[serde(default)]
    pub generated_at: Option<String>,
}

/// `version` of a `[direct_oram]` section: the Direct ORAM source of a DB V3
/// database, with 32-byte script keys.
pub const DIRECT_ORAM_VERSION: u32 = 2;

/// Typed `[direct_oram]` section committed by the attested builder.
#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectOramManifestV1 {
    pub version: u32,
    /// Bytes of a script key. A section without it is not a DB V3 section;
    /// [`DirectOramManifestV1::validate`] refuses it.
    #[serde(default)]
    pub script_hash_len: u32,
    pub index_sha256: String,
    pub index_bytes: u64,
    pub index_records: u64,
    pub chunk_sha256: String,
    pub chunk_bytes: u64,
    pub chunk_records: u64,
    pub index_slots_per_bin: u32,
    pub index_hash_fns: u32,
    pub index_load_factor_ppb: u32,
    pub index_seed: u64,
}

/// Hash-decoded direct section used by startup binding checks.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ValidatedDirectOramManifestV1 {
    pub script_hash_len: u32,
    pub index_sha256: [u8; 32],
    pub index_bytes: u64,
    pub index_records: u64,
    pub chunk_sha256: [u8; 32],
    pub chunk_bytes: u64,
    pub chunk_records: u64,
    pub index_slots_per_bin: u32,
    pub index_hash_fns: u32,
    pub index_load_factor_ppb: u32,
    pub index_seed: u64,
}

impl DirectOramManifestV1 {
    pub fn validate(&self) -> Result<ValidatedDirectOramManifestV1, ManifestError> {
        if self.version != DIRECT_ORAM_VERSION {
            return Err(ManifestError::InvalidDirectOram(format!(
                "unsupported direct_oram version {}: only version {DIRECT_ORAM_VERSION} (DB V3) is served",
                self.version
            )));
        }
        if self.script_hash_len != pir_core::params::SCRIPT_HASH_V3_SIZE as u32 {
            return Err(ManifestError::InvalidDirectOram(format!(
                "unsupported script_hash_len {}: a DB V3 script key is {} bytes",
                self.script_hash_len,
                pir_core::params::SCRIPT_HASH_V3_SIZE
            )));
        }
        let record_size = pir_core::params::INDEX_RECORD_V3_SIZE as u64;
        let index_sha256 = decode_direct_hash("direct_oram.index_sha256", &self.index_sha256)?;
        let chunk_sha256 = decode_direct_hash("direct_oram.chunk_sha256", &self.chunk_sha256)?;
        if index_sha256 == [0; 32] || chunk_sha256 == [0; 32] {
            return Err(ManifestError::InvalidDirectOram(
                "direct_oram source digests must not be all-zero".into(),
            ));
        }
        if self.index_bytes
            != self.index_records.checked_mul(record_size).ok_or_else(|| {
                ManifestError::InvalidDirectOram("direct_oram INDEX byte count overflow".into())
            })?
        {
            return Err(ManifestError::InvalidDirectOram(
                "direct_oram INDEX bytes/records mismatch".into(),
            ));
        }
        if self.chunk_bytes
            != self.chunk_records.checked_mul(40).ok_or_else(|| {
                ManifestError::InvalidDirectOram("direct_oram CHUNK byte count overflow".into())
            })?
        {
            return Err(ManifestError::InvalidDirectOram(
                "direct_oram CHUNK bytes/records mismatch".into(),
            ));
        }
        if self.index_slots_per_bin == 0
            || self.index_hash_fns == 0
            || self.index_load_factor_ppb == 0
            || self.index_load_factor_ppb >= 1_000_000_000
        {
            return Err(ManifestError::InvalidDirectOram(
                "direct_oram INDEX layout is invalid".into(),
            ));
        }
        Ok(ValidatedDirectOramManifestV1 {
            script_hash_len: self.script_hash_len,
            index_sha256,
            index_bytes: self.index_bytes,
            index_records: self.index_records,
            chunk_sha256,
            chunk_bytes: self.chunk_bytes,
            chunk_records: self.chunk_records,
            index_slots_per_bin: self.index_slots_per_bin,
            index_hash_fns: self.index_hash_fns,
            index_load_factor_ppb: self.index_load_factor_ppb,
            index_seed: self.index_seed,
        })
    }
}

fn decode_direct_hash(label: &str, value: &str) -> Result<[u8; 32], ManifestError> {
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ManifestError::InvalidDirectOram(format!(
            "{label} is not 64 hexadecimal characters"
        )));
    }
    let bytes = hex::decode(value).map_err(|_| {
        ManifestError::InvalidDirectOram(format!("{label} is not valid hexadecimal"))
    })?;
    Ok(bytes.try_into().expect("validated 32-byte digest"))
}

/// Errors produced when loading or verifying a manifest.
#[derive(Debug)]
pub enum ManifestError {
    UnsupportedVersion(u32),
    Io {
        path: String,
        err: std::io::Error,
    },
    InvalidUtf8 {
        path: String,
    },
    InvalidToml {
        path: String,
        err: toml::de::Error,
    },
    InvalidHashHex {
        path: String,
        value: String,
    },
    HashMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    MissingFile {
        path: String,
    },
    InvalidDirectOram(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(
                f,
                "unsupported manifest version {} (this build accepts only {})",
                v, SUPPORTED_VERSION
            ),
            Self::Io { path, err } => write!(f, "io error reading {}: {}", path, err),
            Self::InvalidUtf8 { path } => write!(f, "{} is not valid UTF-8", path),
            Self::InvalidToml { path, err } => write!(f, "{} is not valid TOML: {}", path, err),
            Self::InvalidHashHex { path, value } => write!(
                f,
                "manifest entry for {} is not 64 hex chars: {:?}",
                path, value
            ),
            Self::HashMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "hash mismatch for {}: expected {}, got {}",
                path, expected, actual
            ),
            Self::MissingFile { path } => {
                write!(f, "manifest references {} but file is not present", path)
            }
            Self::InvalidDirectOram(message) => {
                write!(f, "invalid [direct_oram] manifest section: {message}")
            }
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { err, .. } => Some(err),
            Self::InvalidToml { err, .. } => Some(err),
            _ => None,
        }
    }
}

impl DbManifest {
    /// Load and verify the manifest in `base_dir`.
    ///
    /// Returns:
    /// - `Ok(Some((manifest, root)))` if `MANIFEST.toml` is present and
    ///   verifies. `root` is `SHA-256(MANIFEST.toml bytes-on-disk)` and
    ///   identifies the DB content for attestation.
    /// - `Ok(None)` if `MANIFEST.toml` is absent.
    /// - `Err(_)` if `MANIFEST.toml` is present but verification fails.
    pub fn load_and_verify(
        base_dir: &Path,
    ) -> Result<Option<(DbManifest, Hash256)>, ManifestError> {
        let manifest_path = base_dir.join(MANIFEST_FILENAME);
        if !manifest_path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&manifest_path).map_err(|err| ManifestError::Io {
            path: manifest_path.display().to_string(),
            err,
        })?;
        let (manifest, root) = Self::parse(&raw, &manifest_path.display().to_string())?;
        manifest.verify_dir_contents(base_dir)?;
        Ok(Some((manifest, root)))
    }

    /// Write `MANIFEST.toml` into `base_dir` listing every regular file
    /// below it (recursively, excluding `MANIFEST.toml`), the way
    /// `scripts/build_db_manifest.sh` does without Direct ORAM options:
    /// paths with forward slashes in byte order, `*_cuckoo.bin` files with
    /// an all-zero hash (only their presence is verified), every other file
    /// with its SHA-256. Returns the manifest root.
    pub fn write_for_dir(base_dir: &Path, generated_at: &str) -> std::io::Result<Hash256> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) -> std::io::Result<()> {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    walk(root, &path, out)?;
                } else if kind.is_file() {
                    let rel = path
                        .strip_prefix(root)
                        .map_err(std::io::Error::other)?
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    if rel != MANIFEST_FILENAME {
                        out.push(rel);
                    }
                }
            }
            Ok(())
        }
        let mut files = Vec::new();
        walk(base_dir, base_dir, &mut files)?;
        files.sort();
        let mut text = format!(
            "[manifest]\nversion = {SUPPORTED_VERSION}\ngenerated_at = \"{generated_at}\"\n\n[files]\n"
        );
        for rel in files {
            let hash = if is_cuckoo_table(&rel) {
                [0u8; HASH_SIZE]
            } else {
                sha256_file(&base_dir.join(&rel))?
            };
            text.push_str(&format!("\"{}\" = \"{}\"\n", rel, hex_encode(&hash)));
        }
        fs::write(base_dir.join(MANIFEST_FILENAME), text.as_bytes())?;
        Ok(sha256(text.as_bytes()))
    }

    /// Parse and validate a manifest from its exact bytes, without checking
    /// any directory against it. Returns the manifest and its root
    /// (`SHA-256` of `raw`). `label` names the source in errors.
    pub fn parse(raw: &[u8], label: &str) -> Result<(DbManifest, Hash256), ManifestError> {
        let text = std::str::from_utf8(raw).map_err(|_| ManifestError::InvalidUtf8 {
            path: label.to_owned(),
        })?;
        let manifest: DbManifest =
            toml::from_str(text).map_err(|err| ManifestError::InvalidToml {
                path: label.to_owned(),
                err,
            })?;
        if manifest.manifest.version != SUPPORTED_VERSION {
            return Err(ManifestError::UnsupportedVersion(manifest.manifest.version));
        }
        if let Some(direct_oram) = manifest.direct_oram.as_ref() {
            direct_oram.validate()?;
        }
        Ok((manifest, sha256(raw)))
    }

    /// Verify every listed file exists and matches its expected SHA-256.
    ///
    /// Files ending in `_cuckoo.bin` are the multi-GB cuckoo table mmap
    /// files; hashing them would add about 50 s to startup, so only their
    /// presence is checked. Clients verify the bins they read against the
    /// bucket-Merkle roots, which the manifest hash-binds.
    pub fn verify_dir_contents(&self, base_dir: &Path) -> Result<(), ManifestError> {
        // Every listed file must exist; non-cuckoo files must also hash-match.
        for (rel, expected_hex) in &self.files {
            let full = base_dir.join(rel);
            if !full.exists() {
                return Err(ManifestError::MissingFile { path: rel.clone() });
            }
            if is_cuckoo_table(rel) {
                continue;
            }
            if expected_hex.len() != HASH_SIZE * 2
                || !expected_hex.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(ManifestError::InvalidHashHex {
                    path: rel.clone(),
                    value: expected_hex.clone(),
                });
            }
            let digest = sha256_file(&full).map_err(|err| ManifestError::Io {
                path: full.display().to_string(),
                err,
            })?;
            let actual = hex_encode(&digest);
            if !expected_hex.eq_ignore_ascii_case(&actual) {
                return Err(ManifestError::HashMismatch {
                    path: rel.clone(),
                    expected: expected_hex.clone(),
                    actual,
                });
            }
        }
        Ok(())
    }
}

/// Files ending in `_cuckoo.bin` are the large cuckoo table mmap files.
fn is_cuckoo_table(rel: &str) -> bool {
    rel.ends_with("_cuckoo.bin")
}

/// SHA-256 of a file, streamed through a fixed 1 MiB buffer. Hashed
/// files reach 13 GB (the derived `onion_shared_ntt.bin`), and reading one
/// whole held that much heap during startup verification.
pub(crate) fn sha256_file(path: &Path) -> std::io::Result<Hash256> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Lowercase hex of a byte slice (no extra deps).
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let hi = b >> 4;
        let lo = b & 0x0f;
        s.push(if hi < 10 {
            (b'0' + hi) as char
        } else {
            (b'a' + (hi - 10)) as char
        });
        s.push(if lo < 10 {
            (b'0' + lo) as char
        } else {
            (b'a' + (lo - 10)) as char
        });
    }
    s
}

#[cfg(test)]
mod tests;
