#![cfg(unix)]

use pir_node_manager::config::ServiceSettings;
use pir_node_manager::process::{Events, LogLine, ProcessManager, ProcessSnapshot, ProcessStatus};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

struct NoEvents;

impl Events for NoEvents {
    fn status(&self, _: &ProcessSnapshot) {}
    fn log(&self, _: &LogLine) {}
}

/// Start `settings`, retrying while Linux reports the script as busy: a
/// test thread that forks while another one still holds a freshly written
/// script open for writing gives the child that descriptor, and exec of
/// the script fails with ETXTBSY until the child has exec'd itself.
async fn start_retrying(
    manager: &Arc<ProcessManager>,
    settings: ServiceSettings,
) -> Result<ProcessSnapshot, String> {
    for _ in 0..100 {
        match manager.start(settings.clone()).await {
            Err(error) if error.contains("Text file busy") => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
    manager.start(settings).await
}

#[tokio::test]
async fn fake_sidecar_reports_listening_and_stops_cleanly() {
    let temporary = tempfile::tempdir().unwrap();
    let script = temporary.path().join("fake unified server.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\necho 'Manifest verified: 1 files'\necho 'Listening on ws://127.0.0.1:8091'\nwhile true; do sleep 1; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let catalog = temporary.path().join("databases.toml");
    std::fs::write(&catalog, "").unwrap();
    let mut settings = ServiceSettings::new("node", 8091);
    settings.server_binary = Some(script);
    settings.active_catalog = Some(catalog);

    let manager = Arc::new(ProcessManager::new(
        Arc::new(NoEvents),
        Vec::new(),
        &settings,
    ));
    let started = start_retrying(&manager, settings).await.unwrap();
    assert_eq!(started.status, ProcessStatus::Starting);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if manager.snapshot().await.unwrap().status == ProcessStatus::Running {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(manager
        .logs()
        .await
        .iter()
        .any(|line| line.contains("Listening on")));
    let stopped = manager.stop().await.unwrap();
    assert_eq!(stopped.status, ProcessStatus::Stopped);
    assert!(stopped.pid.is_none());
}

#[tokio::test]
async fn stop_clears_a_failure_back_to_stopped() {
    let temporary = tempfile::tempdir().unwrap();
    let script = temporary.path().join("failing server.sh");
    std::fs::write(&script, "#!/bin/sh\necho 'cannot serve' >&2\nexit 3\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let catalog = temporary.path().join("databases.toml");
    std::fs::write(&catalog, "").unwrap();
    let mut settings = ServiceSettings::new("node", 8091);
    settings.server_binary = Some(script);
    settings.active_catalog = Some(catalog);

    let manager = Arc::new(ProcessManager::new(
        Arc::new(NoEvents),
        Vec::new(),
        &settings,
    ));
    start_retrying(&manager, settings.clone()).await.unwrap();
    let failed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = manager.snapshot().await.unwrap();
            if snapshot.status == ProcessStatus::Failed {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(failed.exit_code, Some(3));
    assert!(failed.last_error.is_some());
    assert!(failed.pid.is_none());

    let stopped = manager.stop().await.unwrap();
    assert_eq!(stopped.status, ProcessStatus::Stopped);
    assert_eq!(stopped.exit_code, None);
    assert_eq!(stopped.last_error, None);
    assert_eq!(
        manager.snapshot().await.unwrap().status,
        ProcessStatus::Stopped
    );

    // Stopping what is stopped changes nothing.
    let again = manager.stop().await.unwrap();
    assert_eq!(again.status, ProcessStatus::Stopped);
    assert_eq!((again.exit_code, again.last_error), (None, None));
}

/// A child that stops with an error line on stderr: the failure quotes the
/// last non-empty stderr line after the exit status, bounded in length.
#[tokio::test]
async fn a_failure_quotes_the_last_stderr_line() {
    let temporary = tempfile::tempdir().unwrap();
    let script = temporary.path().join("refusing server.sh");
    let long = "x".repeat(600);
    std::fs::write(
        &script,
        "#!/bin/sh\necho 'Loading'\necho 'first' >&2\necho 'ERROR: [DB:main] no MANIFEST.toml in /data' >&2\necho '' >&2\nexit 2\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let long_script = temporary.path().join("long error server.sh");
    std::fs::write(
        &long_script,
        format!("#!/bin/sh\necho '{long}' >&2\nexit 1\n"),
    )
    .unwrap();
    std::fs::set_permissions(&long_script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let silent_script = temporary.path().join("silent server.sh");
    std::fs::write(&silent_script, "#!/bin/sh\nexit 4\n").unwrap();
    std::fs::set_permissions(&silent_script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let catalog = temporary.path().join("databases.toml");
    std::fs::write(&catalog, "").unwrap();

    for (binary, expected) in [
        (
            script,
            "unified_server exited with exit status: 2: ERROR: [DB:main] no MANIFEST.toml in /data"
                .to_owned(),
        ),
        (
            long_script,
            format!(
                "unified_server exited with exit status: 1: {}",
                "x".repeat(500)
            ),
        ),
        (
            silent_script,
            "unified_server exited with exit status: 4".to_owned(),
        ),
    ] {
        let mut settings = ServiceSettings::new("node", 8091);
        settings.server_binary = Some(binary);
        settings.active_catalog = Some(catalog.clone());
        let manager = Arc::new(ProcessManager::new(
            Arc::new(NoEvents),
            Vec::new(),
            &settings,
        ));
        start_retrying(&manager, settings).await.unwrap();
        // The exit and the last stderr lines can be seen in either order.
        let failed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = manager.snapshot().await.unwrap();
                if snapshot.status == ProcessStatus::Failed
                    && snapshot.last_error.as_deref() == Some(expected.as_str())
                {
                    break snapshot;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no failure quoting {expected:?}"));
        assert!(failed.pid.is_none());
    }
}

#[tokio::test]
async fn memory_pressure_log_lines_toggle_paused_reason() {
    let temporary = tempfile::tempdir().unwrap();
    let script = temporary.path().join("pressure server.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         echo 'Listening on ws://127.0.0.1:8091'\n\
         sleep 0.1\n\
         echo '[memory-pressure] host memory pressure (Warn): pausing queries and releasing memory'\n\
         sleep 0.2\n\
         echo '[memory-pressure] host memory pressure cleared: resuming queries'\n\
         while true; do sleep 1; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let catalog = temporary.path().join("databases.toml");
    std::fs::write(&catalog, "").unwrap();
    let mut settings = ServiceSettings::new("node", 8091);
    settings.server_binary = Some(script);
    settings.active_catalog = Some(catalog);

    let manager = Arc::new(ProcessManager::new(
        Arc::new(NoEvents),
        Vec::new(),
        &settings,
    ));
    start_retrying(&manager, settings).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snap = manager.snapshot().await.unwrap();
            if snap.status == ProcessStatus::Running
                && snap.paused_reason.as_deref() == Some("memory_pressure")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let snap = manager.snapshot().await.unwrap();
            if snap.status == ProcessStatus::Running && snap.paused_reason.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let stopped = manager.stop().await.unwrap();
    assert_eq!(stopped.paused_reason, None);
}
