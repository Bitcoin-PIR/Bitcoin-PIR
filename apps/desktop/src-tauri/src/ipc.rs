use crate::service::ServiceManager;
use pir_node_manager::bundle::{self, Bundle, BundleEvents, FileState, Job, Progress, Stop, Task};
use pir_node_manager::config::{local_endpoint, ConfigSnapshot, ConfigStore, DesktopSettings};
use pir_node_manager::fetch;
use pir_node_manager::health::{probe, HealthReport};
use pir_node_manager::prepare;
use pir_node_manager::process::{resolve_server_binary, ProcessSnapshot, ProcessStatus};
use pir_runtime_core::config::ServerConfig;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

pub struct DesktopState {
    pub config: ConfigStore,
    /// One service manager per service that has been looked at, by name.
    pub processes: Mutex<HashMap<String, Arc<ServiceManager>>>,
    /// The last bundle download or verification; one runs at a time.
    pub bundle_job: Mutex<Option<Arc<Job>>>,
}

impl DesktopState {
    pub fn new(config: ConfigStore) -> Self {
        Self {
            config,
            processes: Mutex::new(HashMap::new()),
            bundle_job: Mutex::new(None),
        }
    }

    /// Start a job on `bundle` in `dir`, unless one is running.
    fn begin_bundle_job(
        &self,
        app: &AppHandle,
        task: Task,
        bundle: &Bundle,
        dir: &Path,
    ) -> Result<Arc<Job>, String> {
        self.begin_job(app, task, &bundle.generation, dir)
    }

    fn begin_job(
        &self,
        app: &AppHandle,
        task: Task,
        generation: &str,
        dir: &Path,
    ) -> Result<Arc<Job>, String> {
        if !dir.is_absolute() {
            return Err("Choose a folder: an absolute path".to_owned());
        }
        let mut current = self.bundle_job.lock().expect("bundle job mutex");
        if current
            .as_ref()
            .is_some_and(|job| !job.progress().finished())
        {
            return Err("Another download, verification, or preparation is running".to_owned());
        }
        let job = Job::new_custom(
            Arc::new(WindowBundleEvents(app.clone())),
            task,
            generation,
            dir,
        );
        *current = Some(Arc::clone(&job));
        Ok(job)
    }

    /// The process manager of a configured service.
    async fn process(&self, app: &AppHandle, service: &str) -> Result<Arc<ServiceManager>, String> {
        let settings = self.config.service(service)?;
        let existing = self
            .processes
            .lock()
            .expect("process map mutex")
            .get(service)
            .cloned();
        if let Some(manager) = existing {
            if manager.configuration_matches(&settings) {
                return Ok(manager);
            }
            let status = manager.snapshot().await?.status;
            if matches!(
                status,
                ProcessStatus::Starting | ProcessStatus::Running | ProcessStatus::Stopping
            ) {
                return Err("Stop the running service before changing its supervisor".to_owned());
            }
        }
        let manager = Arc::new(ServiceManager::new(app.clone(), &settings)?);
        self.processes
            .lock()
            .expect("process map mutex")
            .insert(service.to_owned(), Arc::clone(&manager));
        Ok(manager)
    }

    fn existing_process(&self, service: &str) -> Option<Arc<ServiceManager>> {
        self.processes
            .lock()
            .expect("process map mutex")
            .get(service)
            .cloned()
    }

    /// Every service manager created so far.
    pub fn all_processes(&self) -> Vec<Arc<ServiceManager>> {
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
    let process = match state.existing_process(&service) {
        Some(process) => process,
        None => result(state.process(&app, &service).await)?,
    };
    result(process.snapshot().await)
}

#[tauri::command]
pub async fn start_server(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<ProcessSnapshot> {
    let process = result(state.process(&app, &service).await)?;
    let settings = result(state.config.service(&service))?;
    result(process.start(settings).await)
}

#[tauri::command]
pub async fn stop_server(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<ProcessSnapshot> {
    let process = match state.existing_process(&service) {
        Some(process) => process,
        None => result(state.process(&app, &service).await)?,
    };
    result(process.stop().await)
}

#[tauri::command]
pub async fn restart_server(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<ProcessSnapshot> {
    let settings = result(state.config.service(&service))?;
    if let Some(process) = state.existing_process(&service) {
        if !process.configuration_matches(&settings) {
            result(process.stop().await)?;
            state
                .processes
                .lock()
                .expect("process map mutex")
                .remove(&service);
            let process = result(state.process(&app, &service).await)?;
            return result(process.start(settings).await);
        }
    }
    let process = result(state.process(&app, &service).await)?;
    result(process.restart(settings).await)
}

#[tauri::command]
pub async fn read_logs(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<Vec<String>> {
    let process = match state.existing_process(&service) {
        Some(process) => process,
        None => result(state.process(&app, &service).await)?,
    };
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

/// Bundle progress as the window receives it.
struct WindowBundleEvents(AppHandle);

impl BundleEvents for WindowBundleEvents {
    fn progress(&self, progress: &Progress) {
        let _ = self.0.emit("bundle-progress", progress.clone());
    }
}

/// A published bundle, and where this node downloads it by default.
#[derive(Serialize)]
pub struct BundleEntry {
    #[serde(flatten)]
    pub bundle: Bundle,
    pub default_dir: PathBuf,
}

#[tauri::command]
pub fn list_bundles(state: State<'_, DesktopState>) -> CommandResult<Vec<BundleEntry>> {
    let data_dir = state.config.settings().data_dir;
    Ok(result(bundle::published())?
        .into_iter()
        .map(|bundle| BundleEntry {
            default_dir: bundle.default_dir(&data_dir),
            bundle,
        })
        .collect())
}

/// The size of every file of a bundle, asked of its host.
#[tauri::command]
pub async fn bundle_sizes(generation: String) -> CommandResult<Vec<u64>> {
    let bundle = result(bundle::find(&generation))?;
    result(fetch::sizes(&bundle).await)
}

#[tauri::command]
pub fn inspect_bundle(generation: String, dir: PathBuf) -> CommandResult<Vec<FileState>> {
    let bundle = result(bundle::find(&generation))?;
    Ok(bundle::inspect(&bundle, &dir))
}

/// Download a bundle into `dir` and make it `service`'s catalog. Returns at
/// once; `bundle-progress` events follow until the job has finished.
#[tauri::command]
pub fn start_bundle_download(
    service: String,
    generation: String,
    dir: PathBuf,
    parts: Vec<String>,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<Progress> {
    result(state.config.service(&service))?;
    let bundle = result(bundle::find(&generation))?;
    let job = result(state.begin_bundle_job(&app, Task::Download, &bundle, &dir))?;
    let progress = job.progress();
    tauri::async_runtime::spawn(async move {
        let downloaded = fetch::download(&bundle, &dir, &parts, &job).await;
        let imported = downloaded.and_then(|()| {
            let state = app.state::<DesktopState>();
            state
                .config
                .import_bundle(&service, dir)
                .map_err(Stop::Failed)
        });
        job.finish(imported);
    });
    Ok(progress)
}

/// Hash the files of a bundle in `dir` against the published hashes.
#[tauri::command]
pub fn start_bundle_verify(
    generation: String,
    dir: PathBuf,
    parts: Vec<String>,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<Progress> {
    let bundle = result(bundle::find(&generation))?;
    let job = result(state.begin_bundle_job(&app, Task::Verify, &bundle, &dir))?;
    let progress = job.progress();
    tauri::async_runtime::spawn(async move {
        let verified = bundle::verify(&bundle, &dir, &parts, &job).await;
        job.finish(verified);
    });
    Ok(progress)
}

#[tauri::command]
pub fn is_bundle_prepared(generation: String, dir: PathBuf) -> CommandResult<bool> {
    let bundle = result(bundle::find(&generation))?;
    Ok(prepare::bundle_derived_ready(&bundle, &dir))
}

#[tauri::command]
pub fn start_bundle_prepare(
    service: String,
    generation: String,
    dir: PathBuf,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<Progress> {
    let settings = result(state.config.service(&service))?;
    let bundle = result(bundle::find(&generation))?;
    let catalog = result(prepare::bundle_catalog(&bundle, &dir))?;
    let binary = resolve_server_binary(&settings, &crate::process::sidecar_candidates(&app));
    let job = result(state.begin_bundle_job(&app, Task::Prepare, &bundle, &dir))?;
    let progress = job.progress();
    tauri::async_runtime::spawn(async move {
        let prepared = prepare::prepare_catalog(&catalog, &binary, &job).await;
        job.finish(prepared);
    });
    Ok(progress)
}

#[tauri::command]
pub fn start_service_prepare(
    service: String,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> CommandResult<Progress> {
    let settings = result(state.config.service(&service))?;
    let catalog_path = result(
        settings
            .active_catalog
            .clone()
            .ok_or_else(|| "Import a database bundle first".to_owned()),
    )?;
    let catalog = result(ServerConfig::try_load(&catalog_path))?;
    let binary = resolve_server_binary(&settings, &crate::process::sidecar_candidates(&app));
    let job = result(state.begin_job(&app, Task::Prepare, &service, &catalog_path))?;
    let progress = job.progress();
    tauri::async_runtime::spawn(async move {
        let prepared = prepare::prepare_catalog(&catalog, &binary, &job).await;
        job.finish(prepared);
    });
    Ok(progress)
}

#[tauri::command]
pub fn cancel_bundle_job(state: State<'_, DesktopState>) {
    if let Some(job) = state.bundle_job.lock().expect("bundle job mutex").as_ref() {
        job.cancel();
    }
}

/// The last download or verification of this run of the app, if any.
#[tauri::command]
pub fn get_bundle_job(state: State<'_, DesktopState>) -> Option<Progress> {
    state
        .bundle_job
        .lock()
        .expect("bundle job mutex")
        .as_ref()
        .map(|job| job.progress())
}
