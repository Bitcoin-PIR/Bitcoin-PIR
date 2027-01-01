//! Deriving the host-local NTT-form OnionPIR tables of a database catalog
//! via `unified_server prepare-onion`.

use crate::bundle::{Bundle, Job, Phase, Stop};
use pir_runtime_core::config::ServerConfig;
use pir_runtime_core::manifest::{DbManifest, MANIFEST_FILENAME};
use pir_runtime_core::onion_derived::{OnionDerived, DERIVED_FILENAME};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

const TICKS_PER_DB: usize = 1_000;
const MAX_ERROR_LINE_CHARS: usize = 500;

/// Fast, pure-Rust check that `derived_dir` holds a valid `DERIVED.toml`,
/// both derived output files exist, and its `[inputs]` hashes match
/// `db_dir/MANIFEST.toml` (when present and non-zero).
pub fn is_derived_ready(db_dir: &Path, derived_dir: &Path) -> bool {
    let sidecar_path = derived_dir.join(DERIVED_FILENAME);
    let Ok(text) = std::fs::read_to_string(&sidecar_path) else {
        return false;
    };
    let Ok(derived) = OnionDerived::parse(&text) else {
        return false;
    };
    if !derived
        .outputs
        .keys()
        .all(|name| derived_dir.join(name).is_file())
    {
        return false;
    }
    let manifest_path = db_dir.join(MANIFEST_FILENAME);
    let manifest = match std::fs::read(&manifest_path) {
        Ok(raw) => match DbManifest::parse(&raw, &manifest_path.display().to_string()) {
            Ok((parsed, _)) => Some(parsed),
            Err(_) => return false,
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return false,
    };
    if let Some(manifest) = manifest {
        for (name, expected) in &derived.inputs {
            if let Some(listed) = manifest
                .files
                .get(name)
                .filter(|hash| hash.bytes().any(|b| b != b'0'))
            {
                if !expected.eq_ignore_ascii_case(listed) {
                    return false;
                }
            }
        }
    }
    true
}

/// Whether every database in `catalog` has ready derived OnionPIR tables.
pub fn catalog_derived_ready(catalog: &ServerConfig) -> bool {
    !catalog.databases.is_empty()
        && (0..catalog.databases.len())
            .all(|idx| is_derived_ready(&catalog.db_path(idx), &catalog.onion_derived_dir(idx)))
}

/// Load a catalog from `path`, resolving relative paths against its parent when `resolve` is true.
pub fn load_catalog(path: &Path, resolve: bool) -> Result<ServerConfig, String> {
    let mut catalog = ServerConfig::try_load(path)?;
    if resolve {
        let parent = path.parent().unwrap_or(path);
        crate::config::make_paths_absolute(&mut catalog, parent);
    }
    Ok(catalog)
}

/// Whether the catalog at `path` parses cleanly and all of its databases have ready derived tables.
pub fn is_catalog_path_ready(path: &Path) -> bool {
    ServerConfig::try_load(path)
        .ok()
        .is_some_and(|catalog| catalog_derived_ready(&catalog))
}

/// Load `bundle`'s catalog resolved against `dir`.
pub fn bundle_catalog(bundle: &Bundle, dir: &Path) -> Result<ServerConfig, String> {
    let mut catalog = ServerConfig::from_toml(&bundle.catalog)
        .map_err(|error| format!("parse {}: {error}", bundle.generation))?;
    crate::config::make_paths_absolute(&mut catalog, dir);
    Ok(catalog)
}

/// Whether every database of `bundle` staged in `dir` has ready derived tables.
pub fn bundle_derived_ready(bundle: &Bundle, dir: &Path) -> bool {
    bundle_catalog(bundle, dir).is_ok_and(|catalog| catalog_derived_ready(&catalog))
}

/// Parse a `progress <stage> <done>/<total>` stdout line emitted by
/// `unified_server prepare-onion`.
pub fn parse_progress_line(line: &str) -> Option<(&str, usize, usize)> {
    let rest = line.trim().strip_prefix("progress ")?;
    let (stage, ratio) = rest.split_once(' ')?;
    let (done, total) = ratio.split_once('/')?;
    let done = done.parse::<usize>().ok()?;
    let total = total.parse::<usize>().ok()?;
    if total == 0 {
        return None;
    }
    Some((stage, done.min(total), total))
}

/// Map a stage progress update into `(ticks_in_0_to_1000, label)`.
fn stage_progress(
    db_name: &str,
    stage: &str,
    done: usize,
    total: usize,
) -> Option<(usize, String)> {
    let (start, span, display) = match stage {
        "shared_ntt" => (0, 450, "onion_shared_ntt.bin"),
        "index_all" => (450, 400, "onion_index_all.bin"),
        "verify" => (850, 70, "verifying queries"),
        "hash" => (920, 80, "hashing DERIVED.toml"),
        _ => return None,
    };
    let ticks = start + (span * done) / total;
    let label = format!("Preparing {db_name}: {display} ({done}/{total})");
    Some((ticks.min(TICKS_PER_DB), label))
}

fn staging_dir_for(derived_dir: &Path) -> PathBuf {
    let mut name = derived_dir
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "db.onion-derived".into());
    name.push(".preparing");
    derived_dir.with_file_name(name)
}

fn configure_command(binary: &Path) -> Command {
    let mut command = Command::new(binary);
    command.kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    command
}

async fn check_ready(binary: &Path, db_dir: &Path, derived_dir: &Path) -> bool {
    configure_command(binary)
        .args(["prepare-onion", "--check"])
        .arg(db_dir)
        .arg(derived_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

fn remove_dir_quiet(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

/// Prepare derived OnionPIR tables for every database in `catalog` using
/// `<binary> prepare-onion`, staging into `<derived_dir>.preparing` and
/// renaming into place only after success.
pub async fn prepare_catalog(
    catalog: &ServerConfig,
    binary: &Path,
    job: &Arc<Job>,
) -> Result<(), Stop> {
    let total_dbs = catalog.databases.len();
    if total_dbs == 0 {
        return Err(Stop::Failed("Catalog lists no databases".to_owned()));
    }
    let total_ticks = total_dbs * TICKS_PER_DB;
    job.update(|progress| {
        progress.phase = Phase::Preparing;
        progress.file = Some("Checking existing OnionPIR tables".to_owned());
        progress.files_done = 0;
        progress.files_total = total_ticks;
        progress.bytes_done = 0;
        progress.bytes_total = 0;
    });

    for (idx, db_cfg) in catalog.databases.iter().enumerate() {
        job.check_cancelled()?;
        let db_dir = catalog.db_path(idx);
        let derived_dir = catalog.onion_derived_dir(idx);
        if check_ready(binary, &db_dir, &derived_dir).await {
            job.update(|progress| {
                progress.phase = Phase::Preparing;
                progress.file = Some(format!("{}: already ready", db_cfg.name));
                progress.files_done = (idx + 1) * TICKS_PER_DB;
            });
            continue;
        }
        job.check_cancelled()?;
        let staging_dir = staging_dir_for(&derived_dir);
        if staging_dir.exists() {
            std::fs::remove_dir_all(&staging_dir)
                .map_err(|error| format!("remove {}: {error}", staging_dir.display()))?;
        }
        let base_ticks = idx * TICKS_PER_DB;
        job.update(|progress| {
            progress.phase = Phase::Preparing;
            progress.file = Some(format!("Preparing {}: starting", db_cfg.name));
            progress.files_done = base_ticks;
        });

        let mut child = configure_command(binary)
            .arg("prepare-onion")
            .arg(&db_dir)
            .arg(&staging_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                remove_dir_quiet(&staging_dir);
                format!("Failed to start {}: {error}", binary.display())
            })?;

        let stdout_task = child.stdout.take().map(|stdout| {
            let job = Arc::clone(job);
            let db_name = db_cfg.name.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some((stage, done, total)) = parse_progress_line(&line) {
                        if let Some((ticks, label)) = stage_progress(&db_name, stage, done, total) {
                            job.update(|progress| {
                                progress.phase = Phase::Preparing;
                                progress.file = Some(label);
                                progress.files_done = progress.files_done.max(base_ticks + ticks);
                            });
                        }
                    }
                }
            })
        });

        let last_stderr: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let stderr_task = child.stderr.take().map(|stderr| {
            let last_stderr = Arc::clone(&last_stderr);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        *last_stderr.lock().expect("stderr mutex") =
                            Some(trimmed.chars().take(MAX_ERROR_LINE_CHARS).collect());
                    }
                }
            })
        });

        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        let status = loop {
            tokio::select! {
                res = child.wait() => {
                    break res.map_err(|error| {
                        remove_dir_quiet(&staging_dir);
                        format!("wait for prepare-onion: {error}")
                    })?;
                }
                _ = ticker.tick() => {
                    if job.check_cancelled().is_err() {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        if let Some(task) = stdout_task {
                            let _ = task.await;
                        }
                        if let Some(task) = stderr_task {
                            let _ = task.await;
                        }
                        remove_dir_quiet(&staging_dir);
                        return Err(Stop::Cancelled);
                    }
                }
            }
        };

        if let Some(task) = stdout_task {
            let _ = task.await;
        }
        if let Some(task) = stderr_task {
            let _ = task.await;
        }

        if !status.success() {
            remove_dir_quiet(&staging_dir);
            let detail = last_stderr.lock().expect("stderr mutex").clone();
            let message = match detail {
                Some(line) => format!("prepare-onion exited with {status}: {line}"),
                None => format!("prepare-onion exited with {status}"),
            };
            return Err(Stop::Failed(message));
        }

        if derived_dir.exists() {
            std::fs::remove_dir_all(&derived_dir).map_err(|error| {
                remove_dir_quiet(&staging_dir);
                format!("remove old {}: {error}", derived_dir.display())
            })?;
        }
        std::fs::rename(&staging_dir, &derived_dir).map_err(|error| {
            remove_dir_quiet(&staging_dir);
            format!(
                "publish {} -> {}: {error}",
                staging_dir.display(),
                derived_dir.display()
            )
        })?;
        job.update(|progress| {
            progress.phase = Phase::Preparing;
            progress.file = Some(format!("{}: ready", db_cfg.name));
            progress.files_done = (idx + 1) * TICKS_PER_DB;
        });
    }
    Ok(())
}
