#![cfg(unix)]

use bpir_desktop_lib::config::{ServiceSettings, Supervisor};
use bpir_desktop_lib::launchd::LaunchdManager;
use bpir_desktop_lib::process::ProcessStatus;
use bpir_desktop_lib::service::ServiceManager;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

#[tokio::test]
async fn launchd_backend_writes_persistent_configuration_and_owns_the_service() {
    let temporary = tempfile::tempdir().unwrap();
    let state = temporary.path().join("loaded");
    let launchctl = temporary.path().join("fake launchctl.sh");
    std::fs::write(
        &launchctl,
        format!(
            "#!/bin/sh\n\
             state='{}'\n\
             case \"$1\" in\n\
               print)\n\
                 if [ -f \"$state\" ]; then\n\
                   if [ \"$(cat \"$state\")\" = starting ]; then\n\
                     echo 'state = xpcproxy'\n\
                   else\n\
                     echo 'state = running'\n\
                   fi\n\
                   echo 'pid = 4242'\n\
                   echo 'last exit code = 0'\n\
                 else\n\
                   echo 'Could not find service' >&2\n\
                   exit 113\n\
                 fi ;;\n\
               bootstrap) echo starting > \"$state\" ;;\n\
               kickstart) echo running > \"$state\" ;;\n\
               bootout) rm -f \"$state\" ;;\n\
               *) exit 2 ;;\n\
             esac\n",
            state.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let binary = temporary.path().join("current unified server");
    std::fs::write(&binary, "same binary").unwrap();
    let catalog = temporary.path().join("databases.toml");
    std::fs::write(&catalog, "").unwrap();
    let logs = temporary.path().join("logs");
    let mut settings = ServiceSettings::new("pir2", 8092);
    settings.supervisor = Supervisor::Launchd;
    settings.launchd_label = Some("org.bitcoinpir.pir2-macbook".into());
    settings.log_dir = Some(logs.clone());
    settings.server_binary = Some(binary.clone());
    settings.active_catalog = Some(catalog);
    settings.role = bpir_desktop_lib::config::NodeRole::Secondary;
    settings.serve_queries = true;
    settings.extra_args = vec!["--identity-server-id".into(), "node & one".into()];

    let app = tauri::test::mock_app();
    let manager = Arc::new(LaunchdManager::with_paths(
        app.handle().clone(),
        &settings,
        launchctl,
        "gui/501".into(),
        temporary.path().join("org.bitcoinpir.pir2-macbook.plist"),
        logs.clone(),
    ));
    let service = ServiceManager::Launchd(manager);
    assert!(!service.stops_on_quit());
    let started = service.start(settings.clone()).await.unwrap();
    assert_eq!(started.status, ProcessStatus::Starting);
    assert_eq!(started.pid, Some(4242));
    assert!(state.exists());
    std::fs::write(&state, "running\n").unwrap();
    assert_eq!(
        service.snapshot().await.unwrap().status,
        ProcessStatus::Running
    );

    let plist_path = temporary.path().join("org.bitcoinpir.pir2-macbook.plist");
    let plist = std::fs::read_to_string(&plist_path).unwrap();
    assert!(plist.contains("<key>RunAtLoad</key>\n<true/>"));
    assert!(plist.contains("<key>KeepAlive</key>\n<true/>"));
    assert!(plist.contains("<integer>30</integer>"));
    assert!(plist.contains("current unified server"));
    assert!(plist.contains("node &amp; one"));
    assert!(plist.contains("pir2.stdout.log"));
    let mut changed = settings.clone();
    changed.port = 8093;
    service.start(changed).await.unwrap();
    assert_eq!(std::fs::read_to_string(&plist_path).unwrap(), plist);
    #[cfg(target_os = "macos")]
    assert!(std::process::Command::new("plutil")
        .arg("-lint")
        .arg(&plist_path)
        .status()
        .unwrap()
        .success());

    std::fs::write(
        logs.join("pir2.stdout.log"),
        "Listening on ws://127.0.0.1:8092\n",
    )
    .unwrap();
    assert!(service
        .logs()
        .await
        .iter()
        .any(|line| line.contains("Listening on")));
    let stopped = service.stop().await.unwrap();
    assert_eq!(stopped.status, ProcessStatus::Stopped);
    assert!(!state.exists());
}
