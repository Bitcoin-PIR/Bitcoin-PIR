use pir_node_manager::config::{local_endpoint, ConfigSnapshot, ConfigStore, DesktopSettings};
use pir_node_manager::health::{probe, HealthReport};
use pir_node_manager::process::{ProcessManager, ProcessSnapshot};
use pir_runtime_core::config::ServerConfig;
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State};

pub struct DesktopState {
    pub config: ConfigStore,
    /// One process manager per service that has been looked at, by name.
    pub processes: Mutex<HashMap<String, Arc<ProcessManager>>>,
}

impl DesktopState {
    pub fn new(config: ConfigStore) -> Self {
        Self {
            config,
            processes: Mutex::new(HashMap::new()),
        }
    }

    /// The process manager of a configured service.
    fn process(&self, app: &AppHandle, service: &str) -> Result<Arc<ProcessManager>, String> {
        let settings = self.config.service(service)?;
        let mut processes = self.processes.lock().expect("process map mutex");
        Ok(Arc::clone(
            processes
                .entry(service.to_owned())
                .or_insert_with(|| Arc::new(crate::process::manager(app, &settings))),
        ))
    }

    /// Every process manager created so far.
    pub fn all_processes(&self) -> Vec<Arc<ProcessManager>> {
        self.processes
            .lock()
            .expect("process map mutex")
            .values()
            .cloned()
            .collect()
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct DesktopError {
    pub code: String,
    pub message: String,
}

impl DesktopError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            code: "desktop_error".to_owned(),
            message: message.into(),
        }
    }
}

type CommandResult<T> = Result<T, DesktopError>;

fn result<T>(value: Result<T, String>) -> CommandResult<T> {
    value.map_err(DesktopError::new)
}

#[tauri::command]
pub fn get_config(
    service: String,
    state: State<'_, DesktopState>,
) -> CommandResult<ConfigSnapshot> {
    result(state.config.snapshot(&service))
}

#[tauri::command]
pub fn import_bundle(
    service: String,
    path: PathBuf,
    state: State<'_, DesktopState>,
) -> CommandResult<ConfigSnapshot> {
    result(
        state
            .config
            .import_bundle(&service, path)
            .and_then(|()| state.config.snapshot(&service)),
    )
}

/// Save the whole of `node.toml`; `service` picks what the returned
/// snapshot describes.
#[tauri::command]
pub fn save_settings(
    service: String,
    settings: DesktopSettings,
    state: State<'_, DesktopState>,
) -> CommandResult<ConfigSnapshot> {
    result(
        state
            .config
            .save_settings(settings)
            .and_then(|()| state.config.snapshot(&service)),
    )
}

#[tauri::command]
pub fn save_raw_settings(
    service: String,
    raw: String,
    state: State<'_, DesktopState>,
) -> CommandResult<ConfigSnapshot> {
    result(
        state
            .config
            .save_raw_settings(raw)
            .and_then(|()| state.config.snapshot(&service)),
    )
}

#[tauri::command]
pub fn save_catalog(
    service: String,
    catalog: ServerConfig,
    state: State<'_, DesktopState>,
) -> CommandResult<ConfigSnapshot> {
    result(
        state
            .config
            .save_catalog(&service, catalog)
            .and_then(|()| state.config.snapshot(&service)),
    )
}

#[tauri::command]
pub fn save_raw_catalog(
    service: String,
    raw: String,
    state: State<'_, DesktopState>,
) -> CommandResult<ConfigSnapshot> {
    result(
        state
            .config
            .save_raw_catalog(&service, raw)
            .and_then(|()| state.config.snapshot(&service)),
    )
}

#[tauri::command]
pub async fn get_process_state(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<ProcessSnapshot> {
    let process = result(state.process(&app, &service))?;
    result(process.snapshot().await)
}

#[tauri::command]
pub async fn start_server(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<ProcessSnapshot> {
    let process = result(state.process(&app, &service))?;
    let settings = result(state.config.service(&service))?;
    result(process.start(settings).await)
}

#[tauri::command]
pub async fn stop_server(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<ProcessSnapshot> {
    let process = result(state.process(&app, &service))?;
    result(process.stop().await)
}

#[tauri::command]
pub async fn restart_server(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<ProcessSnapshot> {
    let process = result(state.process(&app, &service))?;
    let settings = result(state.config.service(&service))?;
    result(process.restart(settings).await)
}

#[tauri::command]
pub async fn read_logs(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<Vec<String>> {
    let process = result(state.process(&app, &service))?;
    Ok(process.logs().await)
}

#[tauri::command]
pub async fn probe_endpoint(
    service: String,
    endpoint: Option<String>,
    state: State<'_, DesktopState>,
) -> CommandResult<HealthReport> {
    let endpoint = match endpoint {
        Some(endpoint) => endpoint,
        None => local_endpoint(&result(state.config.service(&service))?),
    };
    result(probe(endpoint).await)
}
