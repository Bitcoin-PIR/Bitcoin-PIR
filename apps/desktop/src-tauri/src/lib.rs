pub mod ipc;
pub mod launchd;
pub mod process;
pub mod service;

use ipc::DesktopState;
use pir_node_manager::config::{ConfigStore, NodeDirs};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, WindowEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dirs = NodeDirs::platform()?;
            let config = ConfigStore::load(dirs.config, dirs.data)?;
            app.manage(DesktopState::new(config));
            setup_tray(app.handle())?;
            setup_close_to_tray(app.handle())?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ipc::get_config,
            ipc::import_bundle,
            ipc::save_settings,
            ipc::save_raw_settings,
            ipc::save_catalog,
            ipc::save_raw_catalog,
            ipc::get_process_state,
            ipc::start_server,
            ipc::stop_server,
            ipc::restart_server,
            ipc::read_logs,
            ipc::probe_endpoint,
            ipc::list_bundles,
            ipc::bundle_sizes,
            ipc::inspect_bundle,
            ipc::start_bundle_download,
            ipc::start_bundle_verify,
            ipc::is_bundle_prepared,
            ipc::start_bundle_prepare,
            ipc::start_service_prepare,
            ipc::cancel_bundle_job,
            ipc::get_bundle_job,
        ])
        .run(tauri::generate_context!())
        .expect("error while running BitcoinPIR Node");
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, "show", "Show BitcoinPIR Node", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit BitcoinPIR Node", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    TrayIconBuilder::new()
        .title("BPIR")
        .tooltip("BitcoinPIR Node")
        .icon(Image::from_bytes(include_bytes!("../icons/icon.png"))?)
        .menu(&menu)
        .show_menu_on_left_click(true)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "quit" => {
                let processes = app.state::<DesktopState>().all_processes();
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    for process in processes {
                        if process.stops_on_quit() {
                            let _ = process.stop().await;
                        }
                    }
                    app.exit(0);
                });
            }
            _ => {}
        })
        .build(app)?;
    Ok(())
}

fn setup_close_to_tray(app: &AppHandle) -> tauri::Result<()> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| tauri::Error::WindowNotFound)?;
    let event_window = window.clone();
    let event_app = app.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            let close_to_tray = event_app
                .state::<DesktopState>()
                .config
                .settings()
                .close_to_tray;
            if close_to_tray {
                api.prevent_close();
                let _ = event_window.hide();
            }
        }
    });
    Ok(())
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}
