//! `bpir-node` end to end, against a scratch `--config-dir`.

use pir_node_manager::config::{ConfigStore, Supervisor};
use std::path::Path;
use std::process::{Command, Output};

fn bpir_node(config_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bpir-node"))
        .arg("--config-dir")
        .arg(config_dir)
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn services_are_edited_in_the_node_toml_the_desktop_reads() {
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("conf");

    // The first command creates node.toml with the desktop's default service.
    assert!(stdout(&bpir_node(&config, &["show"])).contains("ws://127.0.0.1:8091"));

    assert!(bpir_node(&config, &["add", "backup"]).status.success());
    let set = bpir_node(
        &config,
        &[
            "set",
            "backup",
            "--serve-queries",
            "true",
            "--",
            "--max-connections",
            "16",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));

    let store = ConfigStore::load(config.clone(), config.join("data")).unwrap();
    let backup = store.service("backup").unwrap();
    assert_eq!(backup.port, 8092);
    assert!(backup.serve_queries);
    assert_eq!(backup.extra_args, ["--max-connections", "16"]);
    assert_eq!(store.settings().data_dir, config.join("data"));

    let rejected = bpir_node(&config, &["add", "Not A Name"]);
    assert!(!rejected.status.success());
    assert!(stderr(&rejected).contains("a-z, 0-9"));
    let twice = bpir_node(&config, &["add", "backup"]);
    assert!(stderr(&twice).contains("used twice"));

    assert!(bpir_node(&config, &["remove", "node"]).status.success());
    let last = bpir_node(&config, &["remove", "backup"]);
    assert!(stderr(&last).contains("at least one"));
    let store = ConfigStore::load(config.clone(), config.join("data")).unwrap();
    assert_eq!(store.settings().services.len(), 1);
}

#[test]
fn run_refuses_a_service_without_a_catalog() {
    let temporary = tempfile::tempdir().unwrap();
    let run = bpir_node(temporary.path(), &["run"]);
    assert!(!run.status.success());
    assert!(stderr(&run).contains("bpir-node import node <bundle>"));
}

#[test]
fn run_refuses_a_service_launchd_runs() {
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path();
    let bundle = config.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(
        bundle.join("databases.toml"),
        "[[database]]\nname = \"main\"\ntype = \"full\"\npath = \"main\"\nbase_height = 0\nheight = 1\n",
    )
    .unwrap();
    let imported = bpir_node(config, &["import", "node", bundle.to_str().unwrap()]);
    assert!(imported.status.success(), "{}", stderr(&imported));
    let store = ConfigStore::load(config.to_path_buf(), config.join("data")).unwrap();
    let mut settings = store.settings();
    settings.services[0].supervisor = Supervisor::Launchd;
    store.save_settings(settings).unwrap();

    assert!(stdout(&bpir_node(config, &["show"])).contains("run by    launchd"));
    let run = bpir_node(config, &["run"]);
    assert!(!run.status.success());
    assert!(stderr(&run).contains("`node` is run by launchd"));
}

#[cfg(unix)]
#[test]
fn run_prints_a_service_log_under_its_name_and_stops_it_on_sigterm() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("conf");
    let bundle = temporary.path().join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(
        bundle.join("databases.toml"),
        "[[database]]\nname = \"main\"\ntype = \"full\"\npath = \"main\"\nbase_height = 0\nheight = 1\n",
    )
    .unwrap();
    let pid_file = temporary.path().join("server.pid");
    let script = temporary.path().join("fake unified server.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho $$ > '{}'\necho 'Listening on ws://127.0.0.1:8091'\nwhile true; do sleep 1; done\n",
            pid_file.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let imported = bpir_node(&config, &["import", "node", bundle.to_str().unwrap()]);
    assert!(imported.status.success(), "{}", stderr(&imported));
    let set = bpir_node(
        &config,
        &["set", "node", "--server-binary", script.to_str().unwrap()],
    );
    assert!(set.status.success(), "{}", stderr(&set));

    let mut run = Command::new(env!("CARGO_BIN_EXE_bpir-node"))
        .arg("--config-dir")
        .arg(&config)
        .arg("run")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(run.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "node [stdout] Listening on ws://127.0.0.1:8091\n");
    let server_pid = std::fs::read_to_string(&pid_file).unwrap();

    let term = Command::new("kill")
        .args(["-TERM", &run.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    assert!(run.wait().unwrap().success());
    // Signal 0 only asks whether the process is still there.
    let alive = Command::new("kill")
        .args(["-0", server_pid.trim()])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!alive.success(), "the service outlived bpir-node");
}

#[test]
fn bundles_lists_what_can_be_downloaded_without_asking_the_host() {
    let temporary = tempfile::tempdir().unwrap();
    let listed = bpir_node(temporary.path(), &["bundles"]);
    assert!(listed.status.success(), "{}", stderr(&listed));
    let listed = stdout(&listed);
    assert!(listed.contains("976083  https://data.bitcoinpir.org/976083"));
    assert!(listed.contains("database  main (full @976083)"));
    assert!(listed.contains("node      17 files\n"));
    assert!(listed.contains("--part oram-direct-inputs  4 files\n"));
}

#[test]
fn verify_fails_and_names_what_a_folder_lacks() {
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("conf");
    let folder = temporary.path().join("a bundle");
    std::fs::create_dir_all(&folder).unwrap();
    let folder_text = folder.to_str().unwrap();

    let empty = bpir_node(&config, &["verify", "976083", "--dir", folder_text]);
    assert_eq!(empty.status.code(), Some(1));
    let listed = stdout(&empty);
    assert!(listed.contains("missing   generations/976083/db0/server-db/MANIFEST.toml\n"));
    assert!(listed.contains("missing   SHA256SUMS\n"));
    assert!(!listed.contains("oram-direct-inputs"));
    assert!(listed.ends_with("19 of 19 files are missing or differ from the published ones.\n"));

    // The two text files as published, one file with other bytes, and the optional part asked for.
    let published = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/data-bundles/976083");
    for name in ["SHA256SUMS", "databases.toml"] {
        let text = std::fs::read_to_string(published.join(name)).unwrap();
        std::fs::write(folder.join(name), text.replace("\r\n", "\n")).unwrap();
    }
    let proof = folder.join("generations/976083/db0");
    std::fs::create_dir_all(&proof).unwrap();
    std::fs::write(proof.join("ark.pem"), "not the certificate").unwrap();
    let partial = bpir_node(
        &config,
        &[
            "verify",
            "976083",
            "--dir",
            folder_text,
            "--part",
            "oram-direct-inputs",
        ],
    );
    assert_eq!(partial.status.code(), Some(1));
    let listed = stdout(&partial);
    assert!(listed.contains("different generations/976083/db0/ark.pem\n"));
    assert!(listed
        .contains("missing   generations/976083/db0/oram-direct-inputs/direct-inputs.sha256\n"));
    assert!(!listed.contains("SHA256SUMS") && !listed.contains("databases.toml"));
    assert!(listed.ends_with("21 of 23 files are missing or differ from the published ones.\n"));

    // Without --dir the folder is the node's own.
    let default = bpir_node(&config, &["verify", "976083"]);
    assert!(stderr(&default).contains(&format!(
        "976083 in {}",
        config.join("data").join("bundles").join("976083").display()
    )));
}

#[test]
fn download_refuses_what_it_cannot_do_before_asking_the_host() {
    let temporary = tempfile::tempdir().unwrap();
    for (args, message) in [
        (&["download", "948454"][..], "No published bundle `948454`"),
        (
            &["download", "976083", "--part", "server-db"][..],
            "Bundle 976083 has no part `server-db`",
        ),
        (
            &["download", "976083", "--import", "nosuch"][..],
            "No service named `nosuch`",
        ),
    ] {
        let refused = bpir_node(temporary.path(), args);
        assert_eq!(refused.status.code(), Some(1));
        assert!(stderr(&refused).contains(message), "{}", stderr(&refused));
    }
    assert!(!temporary.path().join("data").join("bundles").exists());
}

#[cfg(unix)]
#[test]
fn prepare_runs_unified_server_prepare_onion_and_reports_progress() {
    use std::os::unix::fs::PermissionsExt;

    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("conf");
    let bundle = temporary.path().join("bundle");
    std::fs::create_dir_all(bundle.join("server-db")).unwrap();
    std::fs::write(
        bundle.join("databases.toml"),
        "[[database]]\nname = \"main\"\ntype = \"full\"\npath = \"server-db\"\nbase_height = 0\nheight = 1\n",
    )
    .unwrap();
    let script = temporary.path().join("fake-prepare.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         if [ \"$2\" = \"--check\" ]; then exit 1; fi\n\
         mkdir -p \"$3\"\n\
         echo 'progress shared_ntt 1/1'\n\
         echo 'progress index_all 1/1'\n\
         echo 'progress verify 1/1'\n\
         echo 'progress hash 1/1'\n\
         touch \"$3/DERIVED.toml\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        bpir_node(&config, &["import", "node", bundle.to_str().unwrap()])
            .status
            .success()
    );
    assert!(bpir_node(
        &config,
        &["set", "node", "--server-binary", script.to_str().unwrap()]
    )
    .status
    .success());
    let out = bpir_node(&config, &["prepare", "node"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("OnionPIR tables ready."));
    assert!(stderr(&out).contains("onion_shared_ntt.bin (1/1)"));
    assert!(bundle
        .join("server-db.onion-derived/DERIVED.toml")
        .is_file());
}
