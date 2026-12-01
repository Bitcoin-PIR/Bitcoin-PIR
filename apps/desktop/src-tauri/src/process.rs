use pir_node_manager::config::ServiceSettings;
use pir_node_manager::process::{Events, LogLine, ProcessManager, ProcessSnapshot};
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, Runtime};

/// Process events as the window receives them.
struct WindowEvents<R: Runtime>(AppHandle<R>);

impl<R: Runtime> Events for WindowEvents<R> {
    fn status(&self, snapshot: &ProcessSnapshot) {
        let _ = self.0.emit("server-status", snapshot.clone());
    }

    fn log(&self, line: &LogLine) {
        let _ = self.0.emit("server-log", line.clone());
    }
}

/// The process manager of one service, reporting to the window and running
/// the bundled sidecar.
pub fn manager<R: Runtime>(app: &AppHandle<R>, settings: &ServiceSettings) -> ProcessManager {
    ProcessManager::new(
        Arc::new(WindowEvents(app.clone())),
        sidecar_candidates(app),
        settings,
    )
}

/// Where the app looks for its `unified_server` sidecar, in order: the bundle's
/// resources, beside the executable, then a development checkout.
pub(crate) fn sidecar_candidates<R: Runtime>(app: &AppHandle<R>) -> Vec<PathBuf> {
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let plain_filename = format!("unified_server{suffix}");
    let filename = format!("unified_server-{}{}", env!("BPIR_TARGET_TRIPLE"), suffix);
    let mut candidates = Vec::new();
    if let Ok(resource_dir) = app.path().resource_dir() {
        candidates.push(resource_dir.join(&plain_filename));
        candidates.push(resource_dir.join("binaries").join(&filename));
        candidates.push(resource_dir.join(&filename));
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(parent) = current.parent() {
            candidates.push(parent.join(&plain_filename));
            candidates.push(parent.join("binaries").join(&filename));
            candidates.push(parent.join(&filename));
        }
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    candidates.push(manifest.join("binaries").join(&filename));
    // Three levels up: apps/desktop/src-tauri -> the workspace root.
    let workspace = manifest.join("../../..");
    candidates.push(
        workspace
            .join("target")
            .join(if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            })
            .join(format!("unified_server{suffix}")),
    );
    candidates
}
