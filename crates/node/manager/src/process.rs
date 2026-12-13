use crate::config::{build_argv, local_endpoint, ServiceSettings};
use serde::Serialize;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

const MAX_LOG_LINES: usize = 1_000;

/// The server's file name; found through `PATH` when given alone.
pub const SERVER_BINARY: &str = if cfg!(windows) {
    "unified_server.exe"
} else {
    "unified_server"
};

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProcessStatus {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Serialize, Clone, Debug)]
pub struct ProcessSnapshot {
    /// The service this process belongs to.
    pub service: String,
    pub status: ProcessStatus,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub last_error: Option<String>,
    pub endpoint: String,
    pub active_catalog: Option<PathBuf>,
}

impl ProcessSnapshot {
    pub fn stopped(settings: &ServiceSettings) -> Self {
        Self {
            service: settings.name.clone(),
            status: ProcessStatus::Stopped,
            pid: None,
            exit_code: None,
            last_error: None,
            endpoint: local_endpoint(settings),
            active_catalog: settings.active_catalog.clone(),
        }
    }
}

struct ProcessInner {
    child: Option<Child>,
    snapshot: ProcessSnapshot,
    logs: VecDeque<String>,
}

/// One log line of a service's process, as the `server-log` event carries it.
#[derive(Serialize, Clone, Debug)]
pub struct LogLine {
    pub service: String,
    pub line: String,
}

/// Where a process manager reports what its service does: a window, a
/// terminal.
pub trait Events: Send + Sync + 'static {
    fn status(&self, snapshot: &ProcessSnapshot);
    fn log(&self, line: &LogLine);
}

/// The process of one service.
pub struct ProcessManager {
    events: Arc<dyn Events>,
    /// Where to look for `unified_server` when neither the service nor
    /// `BPIR_UNIFIED_SERVER` names one, in order.
    binaries: Vec<PathBuf>,
    inner: Mutex<ProcessInner>,
}

impl ProcessManager {
    pub fn new(
        events: Arc<dyn Events>,
        binaries: Vec<PathBuf>,
        settings: &ServiceSettings,
    ) -> Self {
        Self {
            events,
            binaries,
            inner: Mutex::new(ProcessInner {
                child: None,
                snapshot: ProcessSnapshot::stopped(settings),
                logs: VecDeque::new(),
            }),
        }
    }

    pub async fn snapshot(&self) -> Result<ProcessSnapshot, String> {
        let mut inner = self.inner.lock().await;
        refresh_exit(&mut inner);
        Ok(inner.snapshot.clone())
    }

    pub async fn logs(&self) -> Vec<String> {
        self.inner.lock().await.logs.iter().cloned().collect()
    }

    pub async fn start(
        self: &Arc<Self>,
        settings: ServiceSettings,
    ) -> Result<ProcessSnapshot, String> {
        let mut inner = self.inner.lock().await;
        refresh_exit(&mut inner);
        if inner.child.is_some() {
            return Ok(inner.snapshot.clone());
        }
        let catalog = settings
            .active_catalog
            .as_ref()
            .ok_or_else(|| "Import a database bundle first".to_owned())?;
        if !catalog.exists() {
            return Err(format!("Catalog does not exist: {}", catalog.display()));
        }
        let binary = resolve_server_binary(&settings, &self.binaries);
        let argv = build_argv(&settings);
        let mut command = Command::new(&binary);
        command
            .args(argv)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        let mut child = command
            .spawn()
            .map_err(|error| format!("Failed to start {}: {error}", binary.display()))?;
        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        inner.snapshot = ProcessSnapshot {
            service: settings.name.clone(),
            status: ProcessStatus::Starting,
            pid,
            exit_code: None,
            last_error: None,
            endpoint: local_endpoint(&settings),
            active_catalog: settings.active_catalog.clone(),
        };
        inner.child = Some(child);
        let snapshot = inner.snapshot.clone();
        drop(inner);
        self.emit_status(&snapshot);
        if let Some(stdout) = stdout {
            self.spawn_log_reader(stdout, "stdout");
        }
        if let Some(stderr) = stderr {
            self.spawn_log_reader(stderr, "stderr");
        }
        Ok(snapshot)
    }

    pub async fn stop(&self) -> Result<ProcessSnapshot, String> {
        let mut inner = self.inner.lock().await;
        refresh_exit(&mut inner);
        inner.snapshot.status = ProcessStatus::Stopping;
        let snapshot = inner.snapshot.clone();
        self.emit_status(&snapshot);
        match inner.child.take() {
            Some(mut child) => {
                let _ = child.kill().await;
                let status = child.wait().await.map_err(|error| error.to_string())?;
                inner.snapshot.exit_code = status.code();
            }
            // Nothing runs. After a failure this is the reset: the exit code
            // and the error of the run that failed go with it.
            None => inner.snapshot.exit_code = None,
        }
        inner.snapshot.last_error = None;
        inner.snapshot.status = ProcessStatus::Stopped;
        inner.snapshot.pid = None;
        let snapshot = inner.snapshot.clone();
        drop(inner);
        self.emit_status(&snapshot);
        Ok(snapshot)
    }

    pub async fn restart(
        self: &Arc<Self>,
        settings: ServiceSettings,
    ) -> Result<ProcessSnapshot, String> {
        self.stop().await?;
        self.start(settings).await
    }

    fn spawn_log_reader(
        self: &Arc<Self>,
        stream: impl tokio::io::AsyncRead + Unpin + Send + 'static,
        label: &'static str,
    ) {
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                manager.append_log(label, line).await;
            }
        });
    }

    async fn append_log(&self, label: &str, line: String) {
        let listening = line.contains("Listening on");
        let entry = format!("[{label}] {line}");
        let snapshot = {
            let mut inner = self.inner.lock().await;
            inner.logs.push_back(entry.clone());
            while inner.logs.len() > MAX_LOG_LINES {
                inner.logs.pop_front();
            }
            if listening && inner.child.is_some() {
                inner.snapshot.status = ProcessStatus::Running;
            }
            inner.snapshot.clone()
        };
        self.events.log(&LogLine {
            service: snapshot.service.clone(),
            line: entry,
        });
        if listening {
            self.emit_status(&snapshot);
        }
    }

    fn emit_status(&self, snapshot: &ProcessSnapshot) {
        self.events.status(snapshot);
    }
}

fn refresh_exit(inner: &mut ProcessInner) {
    let Some(child) = inner.child.as_mut() else {
        return;
    };
    match child.try_wait() {
        Ok(Some(status)) => {
            inner.child = None;
            inner.snapshot.pid = None;
            inner.snapshot.exit_code = status.code();
            inner.snapshot.status = if status.success() {
                ProcessStatus::Stopped
            } else {
                ProcessStatus::Failed
            };
            if !status.success() {
                inner.snapshot.last_error = Some(format!("unified_server exited with {status}"));
            }
        }
        Ok(None) => {}
        Err(error) => {
            inner.child = None;
            inner.snapshot.pid = None;
            inner.snapshot.status = ProcessStatus::Failed;
            inner.snapshot.last_error = Some(format!("Failed to read child status: {error}"));
        }
    }
}

/// The executable a service runs: its own `server_binary`, else
/// `BPIR_UNIFIED_SERVER`, else the first of `binaries` that exists. With none
/// present the first is returned, so the failed start names it.
pub fn resolve_server_binary(settings: &ServiceSettings, binaries: &[PathBuf]) -> PathBuf {
    if let Some(path) = &settings.server_binary {
        return path.clone();
    }
    if let Some(path) = std::env::var_os("BPIR_UNIFIED_SERVER") {
        return PathBuf::from(path);
    }
    binaries
        .iter()
        .find(|path| path.exists())
        .or(binaries.first())
        .cloned()
        .unwrap_or_else(|| PathBuf::from(SERVER_BINARY))
}
