//! `bpir-node`: configure and run the BitcoinPIR services of this machine
//! from a terminal.
//!
//! It is the desktop app without the window. Both read and write the same
//! `node.toml` and run one `unified_server` per `[[service]]` through
//! `pir-node-manager`, so a node set up in one can be run from the other.

mod bundles;

use clap::{Parser, Subcommand};
use pir_node_manager::bundle::{Job, Phase, Task};
use pir_node_manager::config::{
    build_argv, local_endpoint, ConfigStore, NodeDirs, ServiceSettings, Supervisor, DEFAULT_SERVICE,
};
use pir_node_manager::health::probe;
use pir_node_manager::prepare::{is_catalog_path_ready, load_catalog, prepare_catalog};
use pir_node_manager::process::{
    resolve_server_binary, Events, LogLine, ProcessManager, ProcessSnapshot, ProcessStatus,
    SERVER_BINARY,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// How long `run` waits before starting a service again after it exited.
const RESTART_DELAY: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(
    name = "bpir-node",
    version,
    about = "Configure and run the BitcoinPIR services of this machine",
    after_help = "Settings live in node.toml, shared with the desktop app; `bpir-node show` prints where."
)]
struct Cli {
    /// Directory holding node.toml; a new one keeps its data in DIR/data [default: the desktop app's]
    #[arg(long, global = true, value_name = "DIR")]
    config_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print where node.toml is and what each service runs
    Show,
    /// Add a service
    Add {
        name: String,
        /// Listening port [default: one above the highest in use]
        #[arg(long)]
        port: Option<u16>,
    },
    /// Remove a service; its catalog file stays in the data directory
    Remove { name: String },
    /// Change a service's settings
    Set {
        name: String,
        #[arg(long, value_name = "ADDR")]
        bind_address: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, value_name = "BOOL")]
        serve_queries: Option<bool>,
        #[arg(long, value_name = "BOOL")]
        yield_on_memory_pressure: Option<bool>,
        /// unified_server to run; an empty value goes back to the default
        #[arg(long, value_name = "FILE")]
        server_binary: Option<PathBuf>,
        /// Replace the extra unified_server flags with what follows `--`
        #[arg(last = true, value_name = "FLAGS")]
        extra_args: Option<Vec<String>>,
    },
    /// Use a database bundle (a directory with databases.toml) as a service's catalog
    Import { name: String, bundle: PathBuf },
    /// List the published database bundles this build can download
    Bundles {
        /// Ask the download host how large they are
        #[arg(long)]
        sizes: bool,
    },
    /// Download a published bundle, checking every file against the hashes in this build
    ///
    /// Fetches the files the node reads. An unfinished download continues
    /// where it stopped, also after Ctrl-C.
    Download {
        /// A generation `bpir-node bundles` lists
        generation: String,
        /// Folder to download into [default: <data>/bundles/<generation>]
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Also fetch an optional part `bpir-node bundles` lists; repeatable
        #[arg(long = "part", value_name = "PART")]
        parts: Vec<String>,
        /// Make the bundle this service's catalog when it is complete
        #[arg(long, value_name = "SERVICE")]
        import: Option<String>,
    },
    /// Verify a downloaded bundle against the hashes in this build; fails when a file is missing or different
    Verify {
        generation: String,
        /// Folder holding the bundle [default: <data>/bundles/<generation>]
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Also check an optional part; repeatable
        #[arg(long = "part", value_name = "PART")]
        parts: Vec<String>,
    },
    /// Derive host-local NTT-form OnionPIR tables for a service or bundle directory
    Prepare {
        /// Service whose active catalog (and server_binary) to prepare [default: node]
        service: Option<String>,
        /// Prepare the bundle in DIR instead of the service's active catalog
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
    },
    /// Run services in the foreground until interrupted
    ///
    /// Without names, every service. A service that exits is started again
    /// after 5 seconds; the others keep running. A service whose supervisor
    /// is launchd is refused: launchd runs it.
    Run { services: Vec<String> },
    /// Ask services for GET_INFO_JSON; fails when one does not answer
    Status { services: Vec<String> },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("bpir-node: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    // A directory given on the command line is self-contained: a node.toml
    // created there keeps its data beside it.
    let dirs = match cli.config_dir {
        Some(config) => NodeDirs {
            data: config.join("data"),
            config,
        },
        None => NodeDirs::platform()?,
    };
    let store = ConfigStore::load(dirs.config, dirs.data)?;
    match cli.command {
        Command::Show => show(&store),
        Command::Add { name, port } => {
            let mut settings = store.settings();
            let port = match port {
                Some(port) => port,
                None => settings
                    .services
                    .iter()
                    .map(|service| service.port)
                    .max()
                    .and_then(|port| port.checked_add(1))
                    .ok_or("No free port above the highest in use; pass --port")?,
            };
            settings
                .services
                .push(ServiceSettings::new(name.as_str(), port));
            store.save_settings(settings)?;
            println!("Added `{name}` on port {port}. Next: bpir-node import {name} <bundle>");
            Ok(ExitCode::SUCCESS)
        }
        Command::Remove { name } => {
            let mut settings = store.settings();
            settings.service(&name)?;
            settings.services.retain(|service| service.name != name);
            store.save_settings(settings)?;
            println!("Removed `{name}`.");
            Ok(ExitCode::SUCCESS)
        }
        Command::Set {
            name,
            bind_address,
            port,
            serve_queries,
            yield_on_memory_pressure,
            server_binary,
            extra_args,
        } => {
            let mut settings = store.settings();
            settings.service(&name)?;
            for service in &mut settings.services {
                if service.name != name {
                    continue;
                }
                if let Some(value) = &bind_address {
                    service.bind_address = value.clone();
                }
                if let Some(value) = port {
                    service.port = value;
                }
                if let Some(value) = serve_queries {
                    service.serve_queries = value;
                }
                if let Some(value) = yield_on_memory_pressure {
                    service.yield_on_memory_pressure = value;
                }
                if let Some(value) = &server_binary {
                    service.server_binary = (!value.as_os_str().is_empty()).then(|| value.clone());
                }
                if let Some(value) = &extra_args {
                    service.extra_args = value.clone();
                }
            }
            store.save_settings(settings)?;
            show_service(&store.service(&name)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Import { name, bundle } => {
            // Catalog paths are made absolute against the bundle, so the
            // bundle itself must be.
            let bundle = std::path::absolute(&bundle)
                .map_err(|error| format!("{}: {error}", bundle.display()))?;
            store.import_bundle(&name, bundle)?;
            show_service(&store.service(&name)?);
            Ok(ExitCode::SUCCESS)
        }
        Command::Bundles { sizes } => runtime()?.block_on(bundles::list(sizes)),
        Command::Download {
            generation,
            dir,
            parts,
            import,
        } => runtime()?.block_on(bundles::download(&store, &generation, dir, parts, import)),
        Command::Verify {
            generation,
            dir,
            parts,
        } => runtime()?.block_on(bundles::verify(&store, &generation, dir, parts)),
        Command::Prepare { service, dir } => {
            let service_name = service.unwrap_or_else(|| DEFAULT_SERVICE.to_owned());
            runtime()?.block_on(prepare(&store, &service_name, dir))
        }
        Command::Run { services } => {
            let services = select(&store, &services)?;
            runtime()?.block_on(supervise(services))
        }
        Command::Status { services } => {
            let services = select(&store, &services)?;
            runtime()?.block_on(status(services))
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|error| format!("start the async runtime: {error}"))
}

/// The named services, or all of them.
fn select(store: &ConfigStore, names: &[String]) -> Result<Vec<ServiceSettings>, String> {
    let settings = store.settings();
    if names.is_empty() {
        return Ok(settings.services);
    }
    names
        .iter()
        .map(|name| settings.service(name).cloned())
        .collect()
}

fn show(store: &ConfigStore) -> Result<ExitCode, String> {
    let snapshot = store.snapshot("")?;
    println!("node.toml  {}", store.settings_path().display());
    println!("data       {}", snapshot.settings.data_dir.display());
    for service in &snapshot.settings.services {
        println!();
        show_service(service);
    }
    Ok(ExitCode::SUCCESS)
}

fn show_service(service: &ServiceSettings) {
    println!("{}", service.name);
    println!("  endpoint  {}", local_endpoint(service));
    match &service.active_catalog {
        Some(path) => {
            println!("  catalog   {}", path.display());
            if is_catalog_path_ready(path) {
                println!("  onion     ready");
            } else {
                println!(
                    "  onion     not prepared: bpir-node prepare {}",
                    service.name
                );
            }
        }
        None => println!(
            "  catalog   none: bpir-node import {} <bundle>",
            service.name
        ),
    }
    let binary = match &service.server_binary {
        Some(path) => path.display().to_string(),
        None => SERVER_BINARY.to_owned(),
    };
    println!("  runs      {} {}", binary, build_argv(service).join(" "));
    if service.supervisor == Supervisor::Launchd {
        println!("  run by    launchd");
    }
}

/// Where `bpir-node` looks for `unified_server` when the service names
/// none: beside itself, then on `PATH`.
fn server_binaries() -> Vec<PathBuf> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|path| Some(path.parent()?.join(SERVER_BINARY)))
        .filter(|path| path.exists());
    vec![beside.unwrap_or_else(|| PathBuf::from(SERVER_BINARY))]
}

/// Process events as a terminal shows them: every line under its service's
/// name.
struct Terminal;

impl Events for Terminal {
    fn status(&self, _: &ProcessSnapshot) {}

    fn log(&self, line: &LogLine) {
        println!("{} {}", line.service, line.line);
    }
}

struct Supervised {
    settings: ServiceSettings,
    process: Arc<ProcessManager>,
    /// Set while the service is down and due to start again.
    restart_at: Option<Instant>,
}

async fn supervise(services: Vec<ServiceSettings>) -> Result<ExitCode, String> {
    for service in &services {
        if service.active_catalog.is_none() {
            return Err(format!(
                "`{0}` has no catalog: bpir-node import {0} <bundle>",
                service.name
            ));
        }
        // launchd keeps that process itself; a second one could not bind.
        if service.supervisor == Supervisor::Launchd {
            return Err(format!(
                "`{}` is run by launchd, not by bpir-node",
                service.name
            ));
        }
    }
    let events: Arc<dyn Events> = Arc::new(Terminal);
    let mut supervised = Vec::new();
    for settings in services {
        let process = Arc::new(ProcessManager::new(
            Arc::clone(&events),
            server_binaries(),
            &settings,
        ));
        supervised.push(Supervised {
            settings,
            process,
            restart_at: Some(Instant::now()),
        });
    }

    let mut interrupted = std::pin::pin!(interrupted());
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = &mut interrupted => break,
            _ = tick.tick() => {}
        }
        for entry in &mut supervised {
            let name = &entry.settings.name;
            match entry.restart_at {
                Some(at) if at <= Instant::now() => {
                    entry.restart_at = match entry.process.start(entry.settings.clone()).await {
                        Ok(snapshot) => {
                            eprintln!(
                                "bpir-node: {name} started (pid {}), {}",
                                snapshot.pid.unwrap_or_default(),
                                snapshot.endpoint
                            );
                            None
                        }
                        Err(error) => {
                            eprintln!("bpir-node: {name}: {error}");
                            Some(Instant::now() + RESTART_DELAY)
                        }
                    };
                }
                Some(_) => {}
                None => {
                    let snapshot = entry.process.snapshot().await?;
                    if matches!(
                        snapshot.status,
                        ProcessStatus::Stopped | ProcessStatus::Failed
                    ) {
                        eprintln!(
                            "bpir-node: {name} exited ({}); starting it again in {} s",
                            match snapshot.exit_code {
                                Some(code) => format!("code {code}"),
                                None => "killed by a signal".to_owned(),
                            },
                            RESTART_DELAY.as_secs()
                        );
                        entry.restart_at = Some(Instant::now() + RESTART_DELAY);
                    }
                }
            }
        }
    }

    eprintln!("bpir-node: stopping");
    for entry in &supervised {
        entry.process.stop().await?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Resolves on Ctrl-C and, on Unix, on SIGTERM (what `systemctl stop`
/// sends).
pub(crate) async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn prepare(
    store: &ConfigStore,
    service_name: &str,
    dir: Option<PathBuf>,
) -> Result<ExitCode, String> {
    let settings = store.service(service_name)?;
    let (catalog_path, catalog) = match dir {
        Some(dir) => {
            let dir =
                std::path::absolute(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
            let path = if dir.is_dir() {
                dir.join("databases.toml")
            } else {
                dir
            };
            let catalog = load_catalog(&path, true)?;
            (path, catalog)
        }
        None => {
            let path = settings
                .active_catalog
                .clone()
                .ok_or_else(|| format!("`{service_name}` has no catalog: pass --dir or run bpir-node import {service_name} <bundle>"))?;
            let catalog = load_catalog(&path, false)?;
            (path, catalog)
        }
    };
    let binary = resolve_server_binary(&settings, &server_binaries());
    let events = Arc::new(bundles::TerminalProgress::new());
    let job = Job::new_custom(events.clone(), Task::Prepare, service_name, &catalog_path);
    let progress = bundles::until_done(&job, prepare_catalog(&catalog, &binary, &job)).await;
    events.clear();
    match progress.phase {
        Phase::Done => {
            println!("OnionPIR tables ready. Next: bpir-node run {service_name}");
            Ok(ExitCode::SUCCESS)
        }
        Phase::Cancelled => {
            eprintln!("bpir-node: preparation cancelled");
            Ok(ExitCode::from(130))
        }
        _ => Err(progress
            .error
            .unwrap_or_else(|| "preparation failed".to_owned())),
    }
}

async fn status(services: Vec<ServiceSettings>) -> Result<ExitCode, String> {
    let mut code = ExitCode::SUCCESS;
    for service in services {
        let endpoint = local_endpoint(&service);
        match probe(endpoint.clone()).await {
            Ok(report) => {
                let role = report.info["role"].as_str().unwrap_or("?");
                if let Some(reason) = report.info.get("busy_reason").and_then(|v| v.as_str()) {
                    println!(
                        "{}  {endpoint}  paused ({reason}) (role {role})",
                        service.name
                    );
                } else {
                    println!("{}  {endpoint}  answering (role {role})", service.name);
                }
            }
            Err(error) => {
                println!("{}  {endpoint}  not answering: {error}", service.name);
                code = ExitCode::FAILURE;
            }
        }
    }
    Ok(code)
}
