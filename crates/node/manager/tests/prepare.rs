use pir_node_manager::bundle::{BundleEvents, Job, Phase, Progress, Stop, Task};
use pir_node_manager::prepare::{
    catalog_derived_ready, is_derived_ready, parse_progress_line, prepare_catalog,
};
use pir_runtime_core::config::ServerConfig;
use pir_runtime_core::onion_derived::{
    DERIVED_FILENAME, INDEX_ALL_FILENAME, INDEX_BINS_FILENAME, INDEX_META_FILENAME,
    PACKED_ENTRIES_FILENAME, SHARED_NTT_FILENAME,
};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Recorder(Mutex<Vec<Progress>>);

impl BundleEvents for Recorder {
    fn progress(&self, progress: &Progress) {
        self.0.lock().unwrap().push(progress.clone());
    }
}

fn write_derived(derived_dir: &Path, input_hash: &str, write_outputs: bool) {
    std::fs::create_dir_all(derived_dir).unwrap();
    if write_outputs {
        std::fs::write(derived_dir.join(SHARED_NTT_FILENAME), b"ntt").unwrap();
        std::fs::write(derived_dir.join(INDEX_ALL_FILENAME), b"idx").unwrap();
    }
    let toml = format!(
        "[derived]\n\
         version = 1\n\
         params_id = \"test\"\n\n\
         [inputs]\n\
         \"{INDEX_BINS_FILENAME}\" = \"{input_hash}\"\n\
         \"{INDEX_META_FILENAME}\" = \"{input_hash}\"\n\
         \"{PACKED_ENTRIES_FILENAME}\" = \"{input_hash}\"\n\n\
         [outputs]\n\
         \"{INDEX_ALL_FILENAME}\" = \"{input_hash}\"\n\
         \"{SHARED_NTT_FILENAME}\" = \"{input_hash}\"\n"
    );
    std::fs::write(derived_dir.join(DERIVED_FILENAME), toml).unwrap();
}

#[test]
fn parses_valid_progress_lines_only() {
    assert_eq!(
        parse_progress_line("progress shared_ntt 3/10"),
        Some(("shared_ntt", 3, 10))
    );
    assert_eq!(
        parse_progress_line("progress index_all 80/75\n"),
        Some(("index_all", 75, 75))
    );
    assert_eq!(parse_progress_line("progress verify 0/0"), None);
    assert_eq!(parse_progress_line("database: /tmp/db"), None);
}

#[test]
fn readiness_check_requires_valid_sidecar_outputs_and_matching_manifest_hashes() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("server-db");
    let derived = tmp.path().join("server-db.onion-derived");
    std::fs::create_dir_all(&db).unwrap();
    let h = "a".repeat(64);
    let other = "b".repeat(64);
    std::fs::write(
        db.join("MANIFEST.toml"),
        format!(
            "[manifest]\nversion = 1\n\n[files]\n\
             \"{INDEX_BINS_FILENAME}\" = \"{h}\"\n\
             \"{INDEX_META_FILENAME}\" = \"{h}\"\n\
             \"{PACKED_ENTRIES_FILENAME}\" = \"{h}\"\n"
        ),
    )
    .unwrap();
    assert!(!is_derived_ready(&db, &derived));

    write_derived(&derived, &h, false);
    assert!(!is_derived_ready(&db, &derived));

    write_derived(&derived, &other, true);
    assert!(!is_derived_ready(&db, &derived));

    write_derived(&derived, &h, true);
    assert!(is_derived_ready(&db, &derived));

    let catalog = ServerConfig::from_toml(&format!(
        "[[database]]\nname = \"main\"\ntype = \"full\"\npath = '{}'\nbase_height = 0\nheight = 1\n",
        db.display()
    ))
    .unwrap();
    assert!(catalog_derived_ready(&catalog));
}

#[cfg(unix)]
#[tokio::test]
async fn prepare_catalog_stages_reports_progress_skips_ready_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("server-db");
    let derived = tmp.path().join("server-db.onion-derived");
    std::fs::create_dir_all(&db).unwrap();
    let catalog = ServerConfig::from_toml(&format!(
        "[[database]]\nname = \"main\"\ntype = \"full\"\npath = '{}'\nbase_height = 0\nheight = 1\n",
        db.display()
    ))
    .unwrap();
    let write_script = |name: &str, body: &str| {
        let path = tmp.path().join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    };

    // 1. Success: stages into .preparing, parses progress, renames into place.
    let ok_bin = write_script(
        "ok-server.sh",
        "#!/bin/sh\n\
         if [ \"$2\" = \"--check\" ]; then\n\
           [ -f \"$4/DERIVED.toml\" ]\n\
           exit $?\n\
         fi\n\
         mkdir -p \"$3\"\n\
         echo 'progress shared_ntt 1/2'\n\
         echo 'progress index_all 1/1'\n\
         echo 'progress verify 1/1'\n\
         echo 'progress hash 1/1'\n\
         touch \"$3/DERIVED.toml\"\n",
    );
    let recorder = Arc::new(Recorder::default());
    let job = Job::new_custom(recorder.clone(), Task::Prepare, "main", &db);
    let result = prepare_catalog(&catalog, &ok_bin, &job).await;
    let progress = job.finish(result);
    assert_eq!(progress.phase, Phase::Done);
    assert!(derived.join("DERIVED.toml").is_file());
    assert!(!tmp
        .path()
        .join("server-db.onion-derived.preparing")
        .exists());
    assert!(recorder.0.lock().unwrap().iter().any(|p| p
        .file
        .as_deref()
        .is_some_and(|s| s.contains("onion_shared_ntt.bin (1/2)"))));

    // 2. Skip when --check succeeds.
    let check_only = write_script(
        "check-only.sh",
        "#!/bin/sh\nif [ \"$2\" = \"--check\" ]; then exit 0; fi\nexit 99\n",
    );
    let job = Job::new_custom(Arc::new(Recorder::default()), Task::Prepare, "main", &db);
    assert_eq!(
        job.finish(prepare_catalog(&catalog, &check_only, &job).await)
            .phase,
        Phase::Done
    );

    // 3. Failure cleans up staging directory and quotes stderr.
    let fail_bin = write_script(
        "fail-server.sh",
        "#!/bin/sh\nif [ \"$2\" = \"--check\" ]; then exit 1; fi\n\
         mkdir -p \"$3\"\necho 'boom disk full' >&2\nexit 2\n",
    );
    let job = Job::new_custom(Arc::new(Recorder::default()), Task::Prepare, "main", &db);
    let failed = job.finish(prepare_catalog(&catalog, &fail_bin, &job).await);
    assert_eq!(failed.phase, Phase::Failed);
    assert!(failed
        .error
        .as_deref()
        .is_some_and(|msg| msg.contains("boom disk full")));
    assert!(!tmp
        .path()
        .join("server-db.onion-derived.preparing")
        .exists());

    // 4. Cancellation kills the child and removes staging directory.
    let slow_bin = write_script(
        "slow-server.sh",
        "#!/bin/sh\nif [ \"$2\" = \"--check\" ]; then exit 1; fi\n\
         mkdir -p \"$3\"\nwhile true; do sleep 1; done\n",
    );
    let job = Job::new_custom(Arc::new(Recorder::default()), Task::Prepare, "main", &db);
    let cancel_job = Arc::clone(&job);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        cancel_job.cancel();
    });
    assert_eq!(
        prepare_catalog(&catalog, &slow_bin, &job).await,
        Err(Stop::Cancelled)
    );
    assert!(!tmp
        .path()
        .join("server-db.onion-derived.preparing")
        .exists());
}
