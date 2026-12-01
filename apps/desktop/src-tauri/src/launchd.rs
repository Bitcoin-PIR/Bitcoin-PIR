use crate::process::sidecar_candidates;
use pir_node_manager::config::{build_argv, write_atomic, ServiceSettings};
use pir_node_manager::process::{resolve_server_binary, ProcessSnapshot, ProcessStatus};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tokio::process::Command;
use tokio::sync::Mutex;

const MAX_LOG_LINES_PER_STREAM: usize = 500;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct LaunchdStatus {
    pid: Option<u32>,
    last_exit_code: Option<i32>,
    running: bool,
    starting: bool,
}

/// A macOS LaunchAgent. launchd owns the process and its logs; the desktop
/// app only writes the plist and issues launchctl commands.
pub struct LaunchdManager<R: Runtime = tauri::Wry> {
    app: AppHandle<R>,
    launchctl: PathBuf,
    domain: String,
    label: String,
    plist_path: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    configured_log_dir: Option<PathBuf>,
    settings: Mutex<ServiceSettings>,
    operation: Mutex<()>,
}

impl<R: Runtime> LaunchdManager<R> {
    pub fn new(app: AppHandle<R>, settings: &ServiceSettings) -> Result<Self, String> {
        let home = app.path().home_dir().map_err(|error| error.to_string())?;
        let log_dir = match &settings.log_dir {
            Some(path) => path.clone(),
            None => app
                .path()
                .app_log_dir()
                .map_err(|error| error.to_string())?
                .join("services"),
        };
        let uid = std::process::Command::new("id")
            .arg("-u")
            .output()
            .map_err(|error| format!("read the current uid: {error}"))?;
        if !uid.status.success() {
            return Err(format!(
                "id -u failed: {}",
                String::from_utf8_lossy(&uid.stderr)
            ));
        }
        let uid = String::from_utf8(uid.stdout)
            .map_err(|error| error.to_string())?
            .trim()
            .to_owned();
        let label = launchd_label(settings);
        let plist_path = home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{label}.plist"));
        Ok(Self::with_paths(
            app,
            settings,
            PathBuf::from("launchctl"),
            format!("gui/{uid}"),
            plist_path,
            log_dir,
        ))
    }

    /// Explicit command and file locations keep process tests independent of
    /// the account running them.
    pub fn with_paths(
        app: AppHandle<R>,
        settings: &ServiceSettings,
        launchctl: PathBuf,
        domain: String,
        plist_path: PathBuf,
        log_dir: PathBuf,
    ) -> Self {
        let label = launchd_label(settings);
        let stdout_path = log_dir.join(format!("{}.stdout.log", settings.name));
        let stderr_path = log_dir.join(format!("{}.stderr.log", settings.name));
        Self {
            app,
            launchctl,
            domain,
            label,
            plist_path,
            stdout_path,
            stderr_path,
            configured_log_dir: settings.log_dir.clone(),
            settings: Mutex::new(settings.clone()),
            operation: Mutex::new(()),
        }
    }

    pub fn matches_settings(&self, settings: &ServiceSettings) -> bool {
        self.label == launchd_label(settings) && self.configured_log_dir == settings.log_dir
    }

    pub async fn snapshot(&self) -> Result<ProcessSnapshot, String> {
        let settings = self.settings.lock().await.clone();
        let mut snapshot = ProcessSnapshot::stopped(&settings);
        let Some(status) = self.status().await? else {
            return Ok(snapshot);
        };
        snapshot.pid = status.pid;
        snapshot.exit_code = status.last_exit_code;
        if status.running {
            snapshot.status = ProcessStatus::Running;
        } else if status.starting {
            snapshot.status = ProcessStatus::Starting;
        } else if status.last_exit_code.is_some_and(|code| code != 0) {
            snapshot.status = ProcessStatus::Failed;
        }
        if status.last_exit_code.is_some_and(|code| code != 0) {
            snapshot.last_error = Some(format!(
                "LaunchAgent last exit code: {}",
                status.last_exit_code.unwrap()
            ));
        }
        Ok(snapshot)
    }

    pub async fn logs(&self) -> Vec<String> {
        let mut lines = read_log_tail(&self.stdout_path, "stdout");
        lines.extend(read_log_tail(&self.stderr_path, "stderr"));
        lines
    }

    pub async fn start(&self, settings: ServiceSettings) -> Result<ProcessSnapshot, String> {
        let _operation = self.operation.lock().await;
        let status = self.status().await?;
        if status.is_some_and(|status| status.running || status.starting) {
            return self.snapshot().await;
        }
        if status.is_some() {
            self.command(vec![
                OsString::from("bootout"),
                OsString::from(self.service_target()),
            ])
            .await?;
            self.wait_until_unregistered().await?;
        }
        let catalog = settings
            .active_catalog
            .as_ref()
            .ok_or_else(|| "Import a database bundle first".to_owned())?;
        if !catalog.exists() {
            return Err(format!("Catalog does not exist: {}", catalog.display()));
        }
        let binary = resolve_server_binary(&settings, &sidecar_candidates(&self.app));
        if !binary.exists() {
            return Err(format!(
                "unified_server does not exist: {}",
                binary.display()
            ));
        }
        if let Some(parent) = self.stdout_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create {}: {error}", parent.display()))?;
        }
        write_atomic(
            &self.plist_path,
            &render_launchd_plist(
                &settings,
                &binary,
                &self.label,
                &self.stdout_path,
                &self.stderr_path,
            ),
        )?;
        *self.settings.lock().await = settings;
        self.command(vec![
            OsString::from("bootstrap"),
            OsString::from(&self.domain),
            self.plist_path.as_os_str().to_owned(),
        ])
        .await?;
        let snapshot = self.snapshot().await?;
        self.emit_status(&snapshot);
        Ok(snapshot)
    }

    pub async fn stop(&self) -> Result<ProcessSnapshot, String> {
        let _operation = self.operation.lock().await;
        if self.status().await?.is_none() {
            return self.snapshot().await;
        }
        self.command(vec![
            OsString::from("bootout"),
            OsString::from(self.service_target()),
        ])
        .await?;
        self.wait_until_unregistered().await?;
        let snapshot = self.snapshot().await?;
        self.emit_status(&snapshot);
        Ok(snapshot)
    }

    pub async fn restart(&self, settings: ServiceSettings) -> Result<ProcessSnapshot, String> {
        self.stop().await?;
        self.start(settings).await
    }

    async fn wait_until_unregistered(&self) -> Result<(), String> {
        let wait = async {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            loop {
                interval.tick().await;
                if self.status().await?.is_none() {
                    return Ok::<(), String>(());
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(90), wait)
            .await
            .map_err(|_| "LaunchAgent did not unregister within 90 seconds".to_owned())?
    }

    fn service_target(&self) -> String {
        format!("{}/{}", self.domain, self.label)
    }

    async fn status(&self) -> Result<Option<LaunchdStatus>, String> {
        let output = self
            .raw_command(vec![
                OsString::from("print"),
                OsString::from(self.service_target()),
            ])
            .await?;
        if !output.status.success() {
            let text = output_text(&output);
            if text.contains("Could not find service")
                || text.contains("No such process")
                || text.contains("not found")
            {
                return Ok(None);
            }
            return Err(format!("launchctl print failed: {text}"));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut status = LaunchdStatus::default();
        for line in text.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("pid = ") {
                status.pid = value.trim().parse().ok();
            } else if let Some(value) = line.strip_prefix("last exit code = ") {
                status.last_exit_code = value.trim().parse().ok();
            } else if line == "state = running" {
                status.running = true;
            } else if line == "state = xpcproxy" {
                status.starting = true;
            }
        }
        Ok(Some(status))
    }

    async fn command(&self, args: Vec<OsString>) -> Result<(), String> {
        let output = self.raw_command(args).await?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("launchctl failed: {}", output_text(&output)))
        }
    }

    async fn raw_command(&self, args: Vec<OsString>) -> Result<Output, String> {
        Command::new(&self.launchctl)
            .args(args)
            .output()
            .await
            .map_err(|error| format!("run {}: {error}", self.launchctl.display()))
    }

    fn emit_status(&self, snapshot: &ProcessSnapshot) {
        let _ = self.app.emit("server-status", snapshot.clone());
    }
}

pub fn render_launchd_plist(
    settings: &ServiceSettings,
    binary: &Path,
    label: &str,
    stdout_path: &Path,
    stderr_path: &Path,
) -> String {
    let mut arguments = vec![binary.to_string_lossy().into_owned()];
    arguments.extend(build_argv(settings));
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n",
    );
    plist_key(&mut xml, "Label");
    plist_string(&mut xml, label);
    plist_key(&mut xml, "ProgramArguments");
    xml.push_str("<array>\n");
    for argument in arguments {
        plist_string(&mut xml, &argument);
    }
    xml.push_str("</array>\n");
    for (key, value) in [("RunAtLoad", true), ("KeepAlive", true)] {
        plist_key(&mut xml, key);
        xml.push_str(if value { "<true/>\n" } else { "<false/>\n" });
    }
    plist_key(&mut xml, "ThrottleInterval");
    xml.push_str("<integer>30</integer>\n");
    for (key, path) in [
        ("StandardOutPath", stdout_path),
        ("StandardErrorPath", stderr_path),
    ] {
        plist_key(&mut xml, key);
        plist_string(&mut xml, &path.to_string_lossy());
    }
    xml.push_str("</dict></plist>\n");
    xml
}

fn launchd_label(settings: &ServiceSettings) -> String {
    settings
        .launchd_label
        .clone()
        .unwrap_or_else(|| format!("org.bitcoinpir.node.{}", settings.name))
}

fn read_log_tail(path: &Path, stream: &str) -> Vec<String> {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<_> = contents
        .lines()
        .rev()
        .take(MAX_LOG_LINES_PER_STREAM)
        .collect();
    lines
        .into_iter()
        .rev()
        .map(|line| format!("[{stream}] {line}"))
        .collect()
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn plist_key(xml: &mut String, key: &str) {
    let _ = write!(xml, "<key>{}</key>\n", xml_escape(key));
}

fn plist_string(xml: &mut String, value: &str) {
    let _ = write!(xml, "<string>{}</string>\n", xml_escape(value));
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
