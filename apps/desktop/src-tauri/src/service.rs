use crate::launchd::LaunchdManager;
use pir_node_manager::config::{ServiceSettings, Supervisor};
use pir_node_manager::process::{ProcessManager, ProcessSnapshot};
use std::sync::Arc;
use tauri::{AppHandle, Runtime};

/// The per-service process owner selected in node.toml.
pub enum ServiceManager<R: Runtime = tauri::Wry> {
    App(Arc<ProcessManager>),
    Launchd(Arc<LaunchdManager<R>>),
}

impl<R: Runtime> ServiceManager<R> {
    pub fn new(app: AppHandle<R>, settings: &ServiceSettings) -> Result<Self, String> {
        match settings.supervisor {
            Supervisor::App => Ok(Self::App(Arc::new(crate::process::manager(&app, settings)))),
            Supervisor::Launchd => {
                #[cfg(target_os = "macos")]
                {
                    Ok(Self::Launchd(Arc::new(LaunchdManager::new(app, settings)?)))
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = app;
                    Err("The launchd supervisor is available only on macOS".to_owned())
                }
            }
        }
    }

    pub fn configuration_matches(&self, settings: &ServiceSettings) -> bool {
        match self {
            Self::App(_) => settings.supervisor == Supervisor::App,
            Self::Launchd(manager) => {
                settings.supervisor == Supervisor::Launchd && manager.matches_settings(settings)
            }
        }
    }

    pub fn stops_on_quit(&self) -> bool {
        matches!(self, Self::App(_))
    }

    pub async fn snapshot(&self) -> Result<ProcessSnapshot, String> {
        match self {
            Self::App(manager) => manager.snapshot().await,
            Self::Launchd(manager) => manager.snapshot().await,
        }
    }

    pub async fn logs(&self) -> Vec<String> {
        match self {
            Self::App(manager) => manager.logs().await,
            Self::Launchd(manager) => manager.logs().await,
        }
    }

    pub async fn start(&self, settings: ServiceSettings) -> Result<ProcessSnapshot, String> {
        match self {
            Self::App(manager) => manager.start(settings).await,
            Self::Launchd(manager) => manager.start(settings).await,
        }
    }

    pub async fn stop(&self) -> Result<ProcessSnapshot, String> {
        match self {
            Self::App(manager) => manager.stop().await,
            Self::Launchd(manager) => manager.stop().await,
        }
    }

    pub async fn restart(&self, settings: ServiceSettings) -> Result<ProcessSnapshot, String> {
        match self {
            Self::App(manager) => manager.restart(settings).await,
            Self::Launchd(manager) => manager.restart(settings).await,
        }
    }
}
