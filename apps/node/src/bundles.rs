//! `bpir-node bundles`, `download` and `verify`: the published database
//! bundles, from a terminal. The desktop app's Databases page over the same
//! `pir-node-manager` code.

use pir_node_manager::bundle::{
    self, Bundle, BundleEvents, Job, Phase, ProblemKind, Progress, Stop, Task,
};
use pir_node_manager::config::ConfigStore;
use pir_node_manager::fetch;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What a shell reports for a command stopped by Ctrl-C.
const INTERRUPTED: u8 = 130;

/// How long a window the download rate is measured over.
const RATE_WINDOW: Duration = Duration::from_secs(8);

/// A size in decimal units with three significant digits: `24.4 GB`.
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1000 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64 / 1000.0;
    let mut unit = 0;
    const UNITS: [&str; 4] = ["kB", "MB", "GB", "TB"];
    while value >= 999.5 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    let digits = if value >= 99.95 {
        0
    } else if value >= 9.995 {
        1
    } else {
        2
    };
    format!("{value:.digits$} {}", UNITS[unit])
}

fn format_duration(seconds: f64) -> String {
    let minutes = (seconds / 60.0).round() as u64;
    if seconds < 60.0 {
        format!("{} s", (seconds.round() as u64).max(1))
    } else if minutes < 60 {
        format!("{minutes} min")
    } else {
        format!("{} h {} min", minutes / 60, minutes % 60)
    }
}

/// Print the published generations; with `sizes`, ask their host how large
/// they are.
pub async fn list(sizes: bool) -> Result<ExitCode, String> {
    for bundle in bundle::published()? {
        let sizes = if sizes {
            Some(fetch::sizes(&bundle).await?)
        } else {
            None
        };
        let total = |part: Option<&str>| -> String {
            let files = bundle
                .files
                .iter()
                .enumerate()
                .filter(|(_, file)| file.part.as_deref() == part);
            let count = files.clone().count();
            match &sizes {
                Some(sizes) => {
                    let bytes = files.map(|(index, _)| sizes[index]).sum();
                    format!("{count} files, {}", format_bytes(bytes))
                }
                None => format!("{count} files"),
            }
        };
        println!("{}  {}", bundle.generation, bundle.url);
        for database in &bundle.databases {
            let heights = if database.base_height == 0 {
                format!("@{}", database.height)
            } else {
                format!("{}→{}", database.base_height, database.height)
            };
            println!(
                "  database  {} ({} {heights})",
                database.name, database.db_type
            );
        }
        println!("  node      {}", total(None));
        for part in bundle.parts() {
            println!("  --part {part}  {}", total(Some(part)));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Job progress as a terminal shows it: a line per file on stderr, and on a
/// terminal a line that is rewritten with bytes, rate and time left.
pub struct TerminalProgress {
    live: bool,
    state: Mutex<Shown>,
}

#[derive(Default)]
struct Shown {
    /// The phase and file of the last line printed.
    last: Option<(Phase, Option<String>)>,
    /// (when, bytes done) while downloading, for the rate.
    samples: Vec<(Instant, u64)>,
    /// A rewritten line is on screen.
    live_line: bool,
}

impl TerminalProgress {
    pub fn new() -> Self {
        Self {
            live: std::io::stderr().is_terminal(),
            state: Mutex::new(Shown::default()),
        }
    }

    /// Remove the rewritten line before something else is printed.
    pub fn clear(&self) {
        let mut shown = self.state.lock().expect("progress mutex");
        if std::mem::take(&mut shown.live_line) {
            eprint!("\r\x1b[K");
        }
    }
}

impl BundleEvents for TerminalProgress {
    fn progress(&self, progress: &Progress) {
        let mut shown = self.state.lock().expect("progress mutex");
        let now = Instant::now();
        if progress.phase == Phase::Downloading {
            let restarted = shown
                .samples
                .last()
                .is_some_and(|(_, bytes)| progress.bytes_done < *bytes);
            if restarted {
                shown.samples.clear();
            }
            shown
                .samples
                .retain(|(at, _)| now.duration_since(*at) <= RATE_WINDOW);
            shown.samples.push((now, progress.bytes_done));
        } else {
            shown.samples.clear();
        }

        let current = (progress.phase, progress.file.clone());
        if progress.task == Task::Prepare {
            if progress.phase != Phase::Preparing {
                return;
            }
            if shown.last.as_ref() != Some(&current) {
                if std::mem::take(&mut shown.live_line) {
                    eprint!("\r\x1b[K");
                }
                let pct = if progress.files_total > 0 {
                    format!(" ({}%)", progress.files_done * 100 / progress.files_total)
                } else {
                    String::new()
                };
                eprintln!(
                    "{}{pct}",
                    progress
                        .file
                        .as_deref()
                        .unwrap_or("Preparing OnionPIR tables")
                );
                shown.last = Some(current);
            }
            return;
        }
        let verb = match progress.phase {
            Phase::Checking => "checking",
            Phase::Downloading => "downloading",
            _ => return,
        };
        if shown.last.as_ref() != Some(&current) {
            if std::mem::take(&mut shown.live_line) {
                eprint!("\r\x1b[K");
            }
            eprintln!("{verb} {}", progress.file.as_deref().unwrap_or_default());
            shown.last = Some(current);
        }
        if !self.live || progress.bytes_total == 0 {
            return;
        }
        let rate = match (shown.samples.first(), shown.samples.last()) {
            (Some((first, from)), Some((last, to)))
                if last.duration_since(*first) >= Duration::from_secs(1) =>
            {
                Some((to - from) as f64 / last.duration_since(*first).as_secs_f64())
            }
            _ => None,
        };
        let mut line = format!(
            "  {} of {}  {}%",
            format_bytes(progress.bytes_done),
            format_bytes(progress.bytes_total),
            progress.bytes_done * 100 / progress.bytes_total
        );
        if let Some(rate) = rate.filter(|rate| *rate > 0.0) {
            let left = (progress.bytes_total - progress.bytes_done) as f64 / rate;
            line.push_str(&format!(
                "  {}/s  {} left",
                format_bytes(rate as u64),
                format_duration(left)
            ));
        }
        eprint!("\r\x1b[K{line}");
        let _ = std::io::stderr().flush();
        shown.live_line = true;
    }
}

/// The bundle, the folder and the parts a command names.
fn target(
    store: &ConfigStore,
    generation: &str,
    dir: Option<PathBuf>,
    parts: &[String],
) -> Result<(Bundle, PathBuf), String> {
    let bundle = bundle::find(generation)?;
    bundle.check_parts(parts)?;
    let dir = match dir {
        Some(dir) => {
            std::path::absolute(&dir).map_err(|error| format!("{}: {error}", dir.display()))?
        }
        None => bundle.default_dir(&store.settings().data_dir),
    };
    Ok((bundle, dir))
}

/// Run `work` to its end; Ctrl-C asks it to stop and waits for it.
pub async fn until_done(
    job: &Job,
    work: impl std::future::Future<Output = Result<(), Stop>>,
) -> Progress {
    let mut work = std::pin::pin!(work);
    let result = tokio::select! {
        result = &mut work => result,
        _ = crate::interrupted() => {
            job.cancel();
            work.await
        }
    };
    job.finish(result)
}

/// Download a bundle and, with `import`, make it that service's catalog.
pub async fn download(
    store: &ConfigStore,
    generation: &str,
    dir: Option<PathBuf>,
    parts: Vec<String>,
    import: Option<String>,
) -> Result<ExitCode, String> {
    let (bundle, dir) = target(store, generation, dir, &parts)?;
    if let Some(service) = &import {
        store.service(service)?;
    }
    eprintln!("{} into {}", bundle.generation, dir.display());
    let events = Arc::new(TerminalProgress::new());
    let job = Job::new(events.clone(), Task::Download, &bundle, &dir);
    let progress = until_done(&job, fetch::download(&bundle, &dir, &parts, &job)).await;
    events.clear();
    match progress.phase {
        Phase::Done => {
            println!(
                "Downloaded and checked: {} files, {}.",
                progress.files_total,
                format_bytes(progress.bytes_total)
            );
            match import {
                Some(service) => {
                    store.import_bundle(&service, dir)?;
                    let ready = store
                        .service(&service)
                        .ok()
                        .and_then(|s| s.active_catalog)
                        .is_some_and(|p| pir_node_manager::prepare::is_catalog_path_ready(&p));
                    if ready {
                        println!("`{service}` serves it. Next: bpir-node run {service}");
                    } else {
                        println!("`{service}` serves it. Next: bpir-node prepare {service} && bpir-node run {service}");
                    }
                }
                None => println!("Next: bpir-node import <service> {}", quoted(&dir)),
            }
            Ok(ExitCode::SUCCESS)
        }
        Phase::Cancelled => {
            eprintln!("bpir-node: cancelled; the same command continues where it stopped");
            Ok(ExitCode::from(INTERRUPTED))
        }
        _ => Err(progress
            .error
            .unwrap_or_else(|| "download failed".to_owned())),
    }
}

/// Hash a folder against the published hashes; fails when a file is missing
/// or different.
pub async fn verify(
    store: &ConfigStore,
    generation: &str,
    dir: Option<PathBuf>,
    parts: Vec<String>,
) -> Result<ExitCode, String> {
    let (bundle, dir) = target(store, generation, dir, &parts)?;
    eprintln!("{} in {}", bundle.generation, dir.display());
    let events = Arc::new(TerminalProgress::new());
    let job = Job::new(events.clone(), Task::Verify, &bundle, &dir);
    let progress = until_done(&job, bundle::verify(&bundle, &dir, &parts, &job)).await;
    events.clear();
    match progress.phase {
        Phase::Done if progress.problems.is_empty() => {
            println!(
                "All {} files match the published hashes.",
                progress.files_total
            );
            Ok(ExitCode::SUCCESS)
        }
        Phase::Done => {
            for problem in &progress.problems {
                let kind = match problem.kind {
                    ProblemKind::Missing => "missing  ",
                    ProblemKind::Different => "different",
                };
                println!("{kind} {}", problem.path);
            }
            println!(
                "{} of {} files are missing or differ from the published ones.",
                progress.problems.len(),
                progress.files_total
            );
            Ok(ExitCode::FAILURE)
        }
        Phase::Cancelled => {
            eprintln!("bpir-node: cancelled");
            Ok(ExitCode::from(INTERRUPTED))
        }
        _ => Err(progress
            .error
            .unwrap_or_else(|| "verification failed".to_owned())),
    }
}

/// `path` as one shell word.
fn quoted(path: &Path) -> String {
    let text = path.display().to_string();
    if text.contains(' ') {
        format!("\"{text}\"")
    } else {
        text
    }
}
