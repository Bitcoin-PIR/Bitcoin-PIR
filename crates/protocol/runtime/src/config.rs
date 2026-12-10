//! TOML-based server configuration: `databases.toml` declares every database,
//! its type, heights, and path.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Configuration for a single database (full checkpoint or delta).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DatabaseConfig {
    /// Human-readable name (e.g. "main", "delta_940611_944000").
    pub name: String,
    /// "full" for a complete UTXO snapshot, "delta" for a diff between heights.
    #[serde(rename = "type")]
    pub db_type: String,
    /// Path to the database directory (relative to the config file's parent).
    pub path: String,
    /// Optional attested-builder proof directory for this database.
    #[serde(default)]
    pub proof_dir: Option<PathBuf>,
    /// Optional proof v2 directory, served independently during migration.
    #[serde(default)]
    pub proof_v2_dir: Option<PathBuf>,
    /// Directory of the OnionPIR tables derived from this database by
    /// `onion_prepare` (see [`crate::onion_derived`]). Default:
    /// `<path>.onion-derived` next to the database directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion_derived_dir: Option<PathBuf>,
    /// Starting height (0 for full snapshots, start height for deltas).
    pub base_height: u32,
    /// Snapshot height (full) or end height (delta).
    pub height: u32,
}

/// Top-level server configuration loaded from a TOML file.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ServerConfig {
    /// Ordered list of databases. The first entry becomes db_id=0.
    #[serde(rename = "database")]
    pub databases: Vec<DatabaseConfig>,
}

impl ServerConfig {
    /// Load and parse a TOML config file.
    pub fn load(path: &Path) -> Self {
        let contents = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("Failed to read config {}: {}", path.display(), e));
        let mut config: ServerConfig = toml::from_str(&contents)
            .unwrap_or_else(|e| panic!("Failed to parse config {}: {}", path.display(), e));

        // Resolve relative paths against the config file's parent directory
        let base_dir = path.parent().unwrap_or(Path::new("."));
        for db in &mut config.databases {
            let p = Path::new(&db.path);
            if p.is_relative() {
                db.path = base_dir.join(p).to_string_lossy().into_owned();
            }
            if let Some(proof_dir) = db.proof_dir.as_mut() {
                if proof_dir.is_relative() {
                    *proof_dir = base_dir.join(&proof_dir);
                }
            }
            if let Some(proof_dir) = db.proof_v2_dir.as_mut() {
                if proof_dir.is_relative() {
                    *proof_dir = base_dir.join(&proof_dir);
                }
            }
            if let Some(derived_dir) = db.onion_derived_dir.as_mut() {
                if derived_dir.is_relative() {
                    *derived_dir = base_dir.join(&derived_dir);
                }
            }
        }

        config
    }

    /// Get the resolved path for a database entry.
    pub fn db_path(&self, index: usize) -> PathBuf {
        PathBuf::from(&self.databases[index].path)
    }

    /// Directory of the derived OnionPIR tables of a database entry.
    pub fn onion_derived_dir(&self, index: usize) -> PathBuf {
        self.databases[index]
            .onion_derived_dir
            .clone()
            .unwrap_or_else(|| crate::onion_derived::default_derived_dir(&self.db_path(index)))
    }
}

#[cfg(test)]
mod tests;
