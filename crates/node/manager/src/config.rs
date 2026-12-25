use pir_runtime_core::config::ServerConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The application identifier: names the per-user directories below.
pub const APP_IDENTIFIER: &str = "org.bitcoinpir.node";

/// Where `node.toml` lives, and where a new `node.toml` puts its data.
pub struct NodeDirs {
    pub config: PathBuf,
    pub data: PathBuf,
}

impl NodeDirs {
    /// The per-user directories of [`APP_IDENTIFIER`], computed the way
    /// Tauri computes an app's configuration and local data directories.
    ///
    /// Data is the local directory: on Windows `AppData\Local`, not the
    /// `AppData\Roaming` that follows the user between machines, because
    /// it holds database bundles of tens of gigabytes and catalogs with
    /// this machine's paths. Elsewhere the two are the same directory.
    pub fn platform() -> Result<Self, String> {
        let config = dirs::config_dir().ok_or("No per-user configuration directory")?;
        let data = dirs::data_local_dir().ok_or("No per-user data directory")?;
        Ok(Self {
            config: config.join(APP_IDENTIFIER),
            data: data.join(APP_IDENTIFIER).join("data"),
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    Primary,
    Secondary,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Supervisor {
    #[default]
    App,
    Launchd,
}

/// One managed server process: its listener, role, catalog and binary.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ServiceSettings {
    /// Names the service in the UI, in events and in its catalog file.
    pub name: String,
    pub active_catalog: Option<PathBuf>,
    pub server_binary: Option<PathBuf>,
    pub bind_address: String,
    pub port: u16,
    pub role: NodeRole,
    pub serve_queries: bool,
    pub serve_hints: bool,
    pub extra_args: Vec<String>,
    #[serde(default)]
    pub supervisor: Supervisor,
    #[serde(default)]
    pub launchd_label: Option<String>,
    #[serde(default)]
    pub log_dir: Option<PathBuf>,
}

/// The service a fresh install starts with, and the one a version 1
/// `node.toml` becomes.
pub const DEFAULT_SERVICE: &str = "node";

impl ServiceSettings {
    pub fn new(name: impl Into<String>, port: u16) -> Self {
        Self {
            name: name.into(),
            active_catalog: None,
            server_binary: None,
            bind_address: "127.0.0.1".to_owned(),
            port,
            role: NodeRole::Primary,
            serve_queries: false,
            serve_hints: false,
            extra_args: Vec::new(),
            supervisor: Supervisor::App,
            launchd_label: None,
            log_dir: None,
        }
    }
}

/// `node.toml`: the desktop settings and one `[[service]]` per managed
/// process.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DesktopSettings {
    pub schema_version: u32,
    pub data_dir: PathBuf,
    pub close_to_tray: bool,
    #[serde(rename = "service")]
    pub services: Vec<ServiceSettings>,
}

impl DesktopSettings {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            schema_version: 2,
            data_dir,
            close_to_tray: true,
            services: vec![ServiceSettings::new(DEFAULT_SERVICE, 8091)],
        }
    }

    pub fn service(&self, name: &str) -> Result<&ServiceSettings, String> {
        self.services
            .iter()
            .find(|service| service.name == name)
            .ok_or_else(|| format!("No service named `{name}`"))
    }
}

/// `node.toml` as version 1 wrote it: one server, its fields at the top
/// level.
#[derive(Deserialize)]
struct SettingsV1 {
    data_dir: PathBuf,
    active_catalog: Option<PathBuf>,
    server_binary: Option<PathBuf>,
    bind_address: String,
    port: u16,
    role: NodeRole,
    serve_queries: bool,
    serve_hints: bool,
    extra_args: Vec<String>,
    close_to_tray: bool,
}

/// Parse `node.toml`, reading a version 1 file as one service.
fn parse_settings(raw: &str) -> Result<DesktopSettings, String> {
    #[derive(Deserialize)]
    struct Version {
        schema_version: u32,
    }
    let version: Version = toml::from_str(raw).map_err(|error| error.to_string())?;
    let settings = if version.schema_version == 1 {
        let old: SettingsV1 = toml::from_str(raw).map_err(|error| error.to_string())?;
        DesktopSettings {
            schema_version: 2,
            data_dir: old.data_dir,
            close_to_tray: old.close_to_tray,
            services: vec![ServiceSettings {
                name: DEFAULT_SERVICE.to_owned(),
                active_catalog: old.active_catalog,
                server_binary: old.server_binary,
                bind_address: old.bind_address,
                port: old.port,
                role: old.role,
                serve_queries: old.serve_queries,
                serve_hints: old.serve_hints,
                extra_args: old.extra_args,
                supervisor: Supervisor::App,
                launchd_label: None,
                log_dir: None,
            }],
        }
    } else {
        toml::from_str(raw).map_err(|error| error.to_string())?
    };
    let mut seen = std::collections::BTreeSet::new();
    for service in &settings.services {
        let name = &service.name;
        if name.is_empty()
            || name.len() > 32
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(format!(
                "Service name `{name}` must be 1-32 characters of a-z, 0-9 and `-`"
            ));
        }
        if !seen.insert(name) {
            return Err(format!("Service name `{name}` is used twice"));
        }
        if let Some(label) = &service.launchd_label {
            if label.is_empty()
                || label.len() > 128
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            {
                return Err(format!(
                    "LaunchAgent label `{label}` must use only letters, digits, `.`, `-` and `_`"
                ));
            }
        }
    }
    if settings.services.is_empty() {
        return Err("node.toml needs at least one [[service]]".to_owned());
    }
    Ok(settings)
}

/// The settings, and everything derived from them for one service.
#[derive(Serialize, Clone, Debug)]
pub struct ConfigSnapshot {
    pub settings: DesktopSettings,
    pub raw_settings: String,
    /// The service the fields below describe.
    pub service: String,
    pub catalog: Option<ServerConfig>,
    pub available_catalog: Option<ServerConfig>,
    pub raw_catalog: String,
    pub argv: Vec<String>,
}

pub struct ConfigStore {
    settings_path: PathBuf,
    settings: Mutex<DesktopSettings>,
}

impl ConfigStore {
    pub fn load(config_dir: PathBuf, default_data_dir: PathBuf) -> Result<Self, String> {
        std::fs::create_dir_all(&config_dir)
            .map_err(|error| format!("create {}: {error}", config_dir.display()))?;
        let settings_path = config_dir.join("node.toml");
        let settings = if settings_path.exists() {
            let raw = std::fs::read_to_string(&settings_path)
                .map_err(|error| format!("read {}: {error}", settings_path.display()))?;
            let settings = parse_settings(&raw)
                .map_err(|error| format!("parse {}: {error}", settings_path.display()))?;
            if !raw.contains("schema_version = 2") {
                write_atomic(&settings_path, &serialize(&settings)?)?;
            }
            settings
        } else {
            let settings = DesktopSettings::new(default_data_dir);
            write_atomic(&settings_path, &serialize(&settings)?)?;
            settings
        };
        Ok(Self {
            settings_path,
            settings: Mutex::new(settings),
        })
    }

    /// The path of `node.toml`.
    pub fn settings_path(&self) -> &Path {
        &self.settings_path
    }

    pub fn settings(&self) -> DesktopSettings {
        self.settings.lock().expect("settings mutex").clone()
    }

    pub fn service(&self, name: &str) -> Result<ServiceSettings, String> {
        self.settings().service(name).cloned()
    }

    pub fn save_settings(&self, settings: DesktopSettings) -> Result<(), String> {
        self.save_raw_settings(serialize(&settings)?)
    }

    pub fn save_raw_settings(&self, raw: String) -> Result<(), String> {
        let settings = parse_settings(&raw)?;
        write_atomic(&self.settings_path, &raw)?;
        *self.settings.lock().expect("settings mutex") = settings;
        Ok(())
    }

    pub fn save_catalog(&self, service: &str, catalog: ServerConfig) -> Result<(), String> {
        let path = self.active_catalog(service)?;
        let raw = toml::to_string_pretty(&catalog).map_err(|error| error.to_string())?;
        write_atomic(&path, &raw)
    }

    pub fn save_raw_catalog(&self, service: &str, raw: String) -> Result<(), String> {
        let path = self.active_catalog(service)?;
        ServerConfig::from_toml(&raw)?;
        write_atomic(&path, &raw)
    }

    /// Record a bundle's `databases.toml` under the data directory and make
    /// it `service`'s catalog. Each service edits its own copy.
    pub fn import_bundle(&self, service: &str, input: PathBuf) -> Result<(), String> {
        let source = if input.is_dir() {
            input.join("databases.toml")
        } else {
            input
        };
        let raw = std::fs::read_to_string(&source)
            .map_err(|error| format!("read {}: {error}", source.display()))?;
        let mut catalog = ServerConfig::from_toml(&raw)
            .map_err(|error| format!("parse {}: {error}", source.display()))?;
        let parent = source.parent().unwrap_or(Path::new("."));
        make_paths_absolute(&mut catalog, parent);

        let digest = Sha256::new()
            .chain_update(raw.as_bytes())
            .chain_update(source.to_string_lossy().as_bytes())
            .finalize();
        let suffix = hex::encode(digest)[..12].to_owned();
        let generation = catalog
            .databases
            .iter()
            .map(|database| database.height)
            .max()
            .map(|height| format!("{height}-{suffix}"))
            .unwrap_or(suffix);
        let mut settings = self.settings();
        settings.service(service)?;
        let directory = settings.data_dir.join("generations").join(generation);
        std::fs::create_dir_all(&directory)
            .map_err(|error| format!("create {}: {error}", directory.display()))?;
        let serialized = toml::to_string_pretty(&catalog).map_err(|error| error.to_string())?;
        write_atomic(&directory.join("upstream-databases.toml"), &serialized)?;
        // The first service keeps the file name version 1 used.
        let active = directory.join(if service == DEFAULT_SERVICE {
            "databases.toml".to_owned()
        } else {
            format!("{service}.databases.toml")
        });
        if !active.exists() {
            write_atomic(&active, &serialized)?;
        }

        for entry in &mut settings.services {
            if entry.name == service {
                entry.active_catalog = Some(active.clone());
            }
        }
        self.save_settings(settings)
    }

    /// `service` empty means the first one.
    pub fn snapshot(&self, service: &str) -> Result<ConfigSnapshot, String> {
        let settings = self.settings();
        let current = if service.is_empty() {
            settings.services[0].clone()
        } else {
            settings.service(service)?.clone()
        };
        let service = current.name.as_str();
        let raw_settings = std::fs::read_to_string(&self.settings_path)
            .map_err(|error| format!("read {}: {error}", self.settings_path.display()))?;
        let active = current.active_catalog.clone();
        let catalog = active.as_deref().map(read_catalog).transpose()?;
        let available_path = active.as_deref().map(|path| {
            let upstream = path
                .parent()
                .unwrap_or(Path::new("."))
                .join("upstream-databases.toml");
            if upstream.exists() {
                upstream
            } else {
                path.to_path_buf()
            }
        });
        let available_catalog = available_path.as_deref().map(read_catalog).transpose()?;
        let raw_catalog = active
            .as_deref()
            .map(std::fs::read_to_string)
            .transpose()
            .map_err(|error| format!("read active catalog: {error}"))?
            .unwrap_or_default();
        let argv = build_argv(&current);
        Ok(ConfigSnapshot {
            settings,
            raw_settings,
            service: service.to_owned(),
            catalog,
            available_catalog,
            raw_catalog,
            argv,
        })
    }

    fn active_catalog(&self, service: &str) -> Result<PathBuf, String> {
        self.service(service)?
            .active_catalog
            .ok_or_else(|| "Import a database bundle first".to_owned())
    }
}

fn serialize(settings: &DesktopSettings) -> Result<String, String> {
    toml::to_string_pretty(settings).map_err(|error| error.to_string())
}

pub fn build_argv(settings: &ServiceSettings) -> Vec<String> {
    let mut argv = vec![
        "--bind-address".to_owned(),
        settings.bind_address.clone(),
        "--port".to_owned(),
        settings.port.to_string(),
        "--role".to_owned(),
        match settings.role {
            NodeRole::Primary => "primary",
            NodeRole::Secondary => "secondary",
        }
        .to_owned(),
    ];
    if let Some(path) = &settings.active_catalog {
        argv.push("--config".to_owned());
        argv.push(path.to_string_lossy().into_owned());
    }
    if settings.serve_queries {
        argv.push("--serve-queries".to_owned());
    }
    if settings.serve_hints {
        argv.push("--serve-hints".to_owned());
    }
    argv.extend(settings.extra_args.iter().cloned());
    argv
}

pub fn local_endpoint(settings: &ServiceSettings) -> String {
    let host = match settings.bind_address.as_str() {
        "0.0.0.0" | "::" | "[::]" => "127.0.0.1".to_owned(),
        value if value.contains(':') => format!("[{}]", value.trim_matches(['[', ']'])),
        value => value.to_owned(),
    };
    format!("ws://{}:{}", host, settings.port)
}

fn read_catalog(path: &Path) -> Result<ServerConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    ServerConfig::from_toml(&raw).map_err(|error| format!("parse {}: {error}", path.display()))
}

fn make_paths_absolute(catalog: &mut ServerConfig, parent: &Path) {
    for database in &mut catalog.databases {
        database.path = absolute_string(parent, Path::new(&database.path));
        if let Some(path) = &database.proof_v2_dir {
            database.proof_v2_dir = Some(PathBuf::from(absolute_string(parent, path)));
        }
    }
}

fn absolute_string(parent: &Path, path: &Path) -> String {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        parent.join(path)
    }
    .to_string_lossy()
    .into_owned()
}

pub fn write_atomic(path: &Path, contents: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create {}: {error}", parent.display()))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("create temporary file in {}: {error}", parent.display()))?;
    temporary
        .write_all(contents.as_bytes())
        .map_err(|error| format!("write {}: {error}", path.display()))?;
    temporary
        .persist(path)
        .map_err(|error| format!("replace {}: {}", path.display(), error.error))?;
    Ok(())
}
