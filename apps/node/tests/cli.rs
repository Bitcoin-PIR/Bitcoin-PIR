//! `bpir-node` end to end, against a scratch `--config-dir`.

use pir_node_manager::config::{ConfigStore, NodeRole, Supervisor};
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

    assert!(bpir_node(&config, &["add", "dpf"]).status.success());
    let set = bpir_node(
        &config,
        &[
            "set",
            "dpf",
            "--role",
            "secondary",
            "--serve-queries",
            "true",
            "--",
            "--max-connections",
            "16",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));

    let store = ConfigStore::load(config.clone(), config.join("data")).unwrap();
    let dpf = store.service("dpf").unwrap();
    assert_eq!(dpf.port, 8092);
    assert_eq!(dpf.role, NodeRole::Secondary);
    assert!(dpf.serve_queries && !dpf.serve_hints);
    assert_eq!(dpf.extra_args, ["--max-connections", "16"]);
    assert_eq!(store.settings().data_dir, config.join("data"));

    let rejected = bpir_node(&config, &["add", "Not A Name"]);
    assert!(!rejected.status.success());
    assert!(stderr(&rejected).contains("a-z, 0-9"));
    let twice = bpir_node(&config, &["add", "dpf"]);
    assert!(stderr(&twice).contains("used twice"));

    assert!(bpir_node(&config, &["remove", "node"]).status.success());
    let last = bpir_node(&config, &["remove", "dpf"]);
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
