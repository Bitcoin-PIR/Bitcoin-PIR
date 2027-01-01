//! Published database bundles: the generations this build can install, the
//! hash of every file in them, and checking a directory against those hashes.
//!
//! A bundle is what `scripts/data-bundle.sh` publishes: the directories a
//! reference catalog (`databases.toml`) names, plus `SHA256SUMS`. Both files
//! of every published generation are compiled in from `deploy/data-bundles`.
//! The host a bundle is downloaded from is therefore not trusted: a file
//! counts only when its SHA-256 is the one in this binary.

use pir_runtime_core::config::{DatabaseConfig, ServerConfig};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SUMS_FILENAME: &str = "SHA256SUMS";
pub const CATALOG_FILENAME: &str = "databases.toml";

/// Suffix of a file that is still being downloaded.
pub const PARTIAL_SUFFIX: &str = ".part";

/// Shortest time between two progress reports of bytes alone.
const REPORT_INTERVAL: Duration = Duration::from_millis(200);

/// (generation, public URL, `SHA256SUMS`, `databases.toml`) of every
/// published generation, newest first.
const PUBLISHED: &[(&str, &str, &str, &str)] = &[(
    "976083",
    "https://data.bitcoinpir.org/976083",
    include_str!("../../../../deploy/data-bundles/976083/SHA256SUMS"),
    include_str!("../../../../deploy/data-bundles/976083/databases.toml"),
)];

/// One file of a bundle.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct BundleFile {
    /// Relative to the bundle directory, `/`-separated.
    pub path: String,
    pub sha256: String,
    /// `None` for a file the node reads: one of a database directory, or one
    /// directly in a proof directory. Otherwise the name of the optional
    /// part the file belongs to, such as `oram-direct-inputs`.
    pub part: Option<String>,
}

/// A published generation.
#[derive(Serialize, Clone, Debug)]
pub struct Bundle {
    pub generation: String,
    /// Public base of the generation; a file is at `<url>/<path>`.
    pub url: String,
    pub databases: Vec<DatabaseConfig>,
    pub files: Vec<BundleFile>,
    /// `SHA256SUMS` as published.
    #[serde(skip)]
    pub sums: String,
    /// `databases.toml` as published.
    #[serde(skip)]
    pub catalog: String,
}

impl Bundle {
    /// A bundle from the text of its `SHA256SUMS` and `databases.toml`.
    pub fn parse(generation: &str, url: &str, sums: &str, catalog: &str) -> Result<Self, String> {
        // A checkout with CRLF line endings compiles CRLF text in; the
        // published files have LF.
        let sums = sums.replace("\r\n", "\n");
        let catalog = catalog.replace("\r\n", "\n");
        let databases = ServerConfig::from_toml(&catalog)
            .map_err(|error| format!("{CATALOG_FILENAME} of {generation}: {error}"))?
            .databases;
        let mut files = Vec::new();
        for (index, line) in sums.lines().enumerate() {
            let entry = line
                .split_once("  ")
                .filter(|(sha256, path)| is_sha256(sha256) && is_relative_path(path));
            let Some((sha256, path)) = entry else {
                return Err(format!(
                    "{SUMS_FILENAME} of {generation}, line {}: expected `<sha256>  <relative path>`",
                    index + 1
                ));
            };
            files.push(BundleFile {
                path: path.to_owned(),
                sha256: sha256.to_owned(),
                part: part_of(path, &databases),
            });
        }
        if files.is_empty() {
            return Err(format!("{SUMS_FILENAME} of {generation} lists no file"));
        }
        Ok(Self {
            generation: generation.to_owned(),
            url: url.trim_end_matches('/').to_owned(),
            databases,
            files,
            sums,
            catalog,
        })
    }

    /// Where a node whose data directory is `data_dir` downloads this
    /// bundle unless told otherwise.
    pub fn default_dir(&self, data_dir: &Path) -> PathBuf {
        data_dir.join("bundles").join(&self.generation)
    }

    /// The optional parts, in the order of the files.
    pub fn parts(&self) -> Vec<&str> {
        let mut parts: Vec<&str> = Vec::new();
        for part in self.files.iter().filter_map(|file| file.part.as_deref()) {
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
        parts
    }

    /// The files the node reads, and those of the optional `parts` named.
    pub fn selected(&self, parts: &[String]) -> Vec<&BundleFile> {
        self.files
            .iter()
            .filter(|file| file.part.as_ref().is_none_or(|part| parts.contains(part)))
            .collect()
    }

    /// Refuse a part this bundle does not have.
    pub fn check_parts(&self, parts: &[String]) -> Result<(), String> {
        for part in parts {
            if !self
                .files
                .iter()
                .any(|file| file.part.as_ref() == Some(part))
            {
                return Err(format!("Bundle {} has no part `{part}`", self.generation));
            }
        }
        Ok(())
    }
}

/// Every generation compiled into this build, newest first.
pub fn published() -> Result<Vec<Bundle>, String> {
    PUBLISHED
        .iter()
        .map(|(generation, url, sums, catalog)| Bundle::parse(generation, url, sums, catalog))
        .collect()
}

pub fn find(generation: &str) -> Result<Bundle, String> {
    published()?
        .into_iter()
        .find(|bundle| bundle.generation == generation)
        .ok_or_else(|| format!("No published bundle `{generation}`"))
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A path that stays inside the directory it is joined to, on every platform.
fn is_relative_path(path: &str) -> bool {
    !path.contains(['\\', ':']) && path.split('/').all(|name| !matches!(name, "" | "." | ".."))
}

fn part_of(path: &str, databases: &[DatabaseConfig]) -> Option<String> {
    let mut part = path.split('/').next().map(str::to_owned);
    for database in databases {
        let directory = database.path.trim_end_matches('/');
        if path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
        {
            return None;
        }
        let proof = database
            .proof_v2_dir
            .as_ref()
            .map(|path| path.to_string_lossy());
        let below_proof = proof.as_deref().and_then(|proof| {
            path.strip_prefix(proof.trim_end_matches('/'))?
                .strip_prefix('/')
        });
        match below_proof.map(|rest| rest.split_once('/')) {
            Some(None) => return None,
            Some(Some((directory, _))) => part = Some(directory.to_owned()),
            None => {}
        }
    }
    part
}

/// Where the bundle file `path` is in `dir`, in the platform's separators.
pub fn file_path(dir: &Path, path: &str) -> PathBuf {
    path.split('/')
        .fold(dir.to_path_buf(), |joined, name| joined.join(name))
}

/// Where the file of `path` is while it is being downloaded.
pub fn partial_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(PARTIAL_SUFFIX);
    PathBuf::from(name)
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum FileState {
    Absent,
    /// A download of the file has started.
    Partial,
    /// The file is there; its content has not been looked at.
    Present,
}

/// What `dir` holds of each file of `bundle`, in the order of its files.
pub fn inspect(bundle: &Bundle, dir: &Path) -> Vec<FileState> {
    bundle
        .files
        .iter()
        .map(|file| {
            let path = file_path(dir, &file.path);
            if path.is_file() {
                FileState::Present
            } else if partial_path(&path).is_file() {
                FileState::Partial
            } else {
                FileState::Absent
            }
        })
        .collect()
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Task {
    Download,
    Verify,
    Prepare,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Asking the host for sizes, looking at the directory.
    Preparing,
    /// Hashing a file that is already in the directory.
    Checking,
    Downloading,
    Done,
    Failed,
    Cancelled,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProblemKind {
    Missing,
    /// The file's SHA-256 is not the published one.
    Different,
}

/// A file a verification did not accept.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Problem {
    pub path: String,
    pub kind: ProblemKind,
}

/// Where a download or a verification stands.
#[derive(Serialize, Clone, Debug)]
pub struct Progress {
    pub generation: String,
    pub dir: PathBuf,
    pub task: Task,
    pub phase: Phase,
    /// The file being hashed or downloaded.
    pub file: Option<String>,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    /// What a verification found; empty when every file matches.
    pub problems: Vec<Problem>,
    pub error: Option<String>,
}

impl Progress {
    pub fn finished(&self) -> bool {
        matches!(self.phase, Phase::Done | Phase::Failed | Phase::Cancelled)
    }
}

/// Receives the progress of a job.
pub trait BundleEvents: Send + Sync {
    fn progress(&self, progress: &Progress);
}

/// Why a job ended before it was done.
#[derive(Debug, PartialEq)]
pub enum Stop {
    Cancelled,
    Failed(String),
}

impl From<String> for Stop {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// One download or verification: its progress, and the way to cancel it.
pub struct Job {
    events: Arc<dyn BundleEvents>,
    cancelled: AtomicBool,
    state: Mutex<(Progress, Instant)>,
}

impl Job {
    pub fn new(
        events: Arc<dyn BundleEvents>,
        task: Task,
        bundle: &Bundle,
        dir: &Path,
    ) -> Arc<Self> {
        Self::new_custom(events, task, &bundle.generation, dir)
    }

    pub fn new_custom(
        events: Arc<dyn BundleEvents>,
        task: Task,
        generation: &str,
        dir: &Path,
    ) -> Arc<Self> {
        let progress = Progress {
            generation: generation.to_owned(),
            dir: dir.to_path_buf(),
            task,
            phase: Phase::Preparing,
            file: None,
            files_done: 0,
            files_total: 0,
            bytes_done: 0,
            bytes_total: 0,
            problems: Vec::new(),
            error: None,
        };
        events.progress(&progress);
        Arc::new(Self {
            events,
            cancelled: AtomicBool::new(false),
            state: Mutex::new((progress, Instant::now())),
        })
    }

    /// Ask the job to stop. Files a download has started stay, and the next
    /// download into the same directory continues them.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn progress(&self) -> Progress {
        self.state.lock().expect("job mutex").0.clone()
    }

    /// Record how the job ended and report it.
    pub fn finish(&self, result: Result<(), Stop>) -> Progress {
        self.update(|progress| {
            progress.file = None;
            match result {
                Ok(()) => progress.phase = Phase::Done,
                Err(Stop::Cancelled) => progress.phase = Phase::Cancelled,
                Err(Stop::Failed(error)) => {
                    progress.phase = Phase::Failed;
                    progress.error = Some(error);
                }
            }
        });
        self.progress()
    }

    pub(crate) fn check_cancelled(&self) -> Result<(), Stop> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(Stop::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Change the progress and report it.
    pub(crate) fn update(&self, change: impl FnOnce(&mut Progress)) {
        let mut state = self.state.lock().expect("job mutex");
        change(&mut state.0);
        state.1 = Instant::now();
        self.events.progress(&state.0);
    }

    /// Count bytes hashed or downloaded; reported at most every
    /// [`REPORT_INTERVAL`].
    pub(crate) fn count(&self, bytes: u64) {
        let mut state = self.state.lock().expect("job mutex");
        state.0.bytes_done += bytes;
        if state.1.elapsed() >= REPORT_INTERVAL {
            state.1 = Instant::now();
            self.events.progress(&state.0);
        }
    }

    /// Take back bytes counted for a file that starts over.
    pub(crate) fn uncount(&self, bytes: u64) {
        self.update(|progress| progress.bytes_done = progress.bytes_done.saturating_sub(bytes));
    }
}

/// Hash `path` on a blocking thread, counting its bytes into `job`. Returns
/// the hasher, so a download can continue it, and the number of bytes read.
pub(crate) async fn digest_file(job: &Arc<Job>, path: &Path) -> Result<(Sha256, u64), Stop> {
    let job = Arc::clone(job);
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(&path)
            .map_err(|error| format!("open {}: {error}", path.display()))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 1 << 20];
        let mut total = 0u64;
        loop {
            job.check_cancelled()?;
            let read = file
                .read(&mut buffer)
                .map_err(|error| format!("read {}: {error}", path.display()))?;
            if read == 0 {
                return Ok((hasher, total));
            }
            hasher.update(&buffer[..read]);
            total += read as u64;
            job.count(read as u64);
        }
    })
    .await
    .map_err(|error| Stop::Failed(format!("hashing task: {error}")))?
}

pub(crate) fn hex_digest(hasher: Sha256) -> String {
    hex::encode(hasher.finalize())
}

/// Hash every selected file of `bundle` in `dir` and compare with the
/// published hashes; `SHA256SUMS` and `databases.toml` are compared with the
/// published text. What does not match is in the job's `problems`. Nothing
/// is downloaded or changed.
pub async fn verify(
    bundle: &Bundle,
    dir: &Path,
    parts: &[String],
    job: &Arc<Job>,
) -> Result<(), Stop> {
    bundle.check_parts(parts)?;
    let files = bundle.selected(parts);
    let bytes_total = files
        .iter()
        .filter_map(|file| std::fs::metadata(file_path(dir, &file.path)).ok())
        .filter(|metadata| metadata.is_file())
        .map(|metadata| metadata.len())
        .sum();
    job.update(|progress| {
        progress.files_total = files.len() + 2;
        progress.bytes_total = bytes_total;
    });
    for file in files {
        job.check_cancelled()?;
        job.update(|progress| {
            progress.phase = Phase::Checking;
            progress.file = Some(file.path.clone());
        });
        let path = file_path(dir, &file.path);
        let kind = if !path.is_file() {
            Some(ProblemKind::Missing)
        } else if hex_digest(digest_file(job, &path).await?.0) != file.sha256 {
            Some(ProblemKind::Different)
        } else {
            None
        };
        record(job, &file.path, kind);
    }
    for (name, published) in [
        (SUMS_FILENAME, &bundle.sums),
        (CATALOG_FILENAME, &bundle.catalog),
    ] {
        let kind = match std::fs::read(dir.join(name)) {
            Ok(found) if found == published.as_bytes() => None,
            Ok(_) => Some(ProblemKind::Different),
            Err(_) => Some(ProblemKind::Missing),
        };
        record(job, name, kind);
    }
    Ok(())
}

fn record(job: &Job, path: &str, kind: Option<ProblemKind>) {
    job.update(|progress| {
        progress.files_done += 1;
        if let Some(kind) = kind {
            progress.problems.push(Problem {
                path: path.to_owned(),
                kind,
            });
        }
    });
}
