import { invoke } from "@tauri-apps/api/core";

export interface DatabaseConfig {
  name: string;
  type: string;
  path: string;
  proof_v2_dir: string | null;
  base_height: number;
  height: number;
}

export interface ServerConfig {
  database: DatabaseConfig[];
}

/** One managed server process. */
export interface ServiceSettings {
  name: string;
  active_catalog: string | null;
  server_binary: string | null;
  bind_address: string;
  port: number;
  serve_queries: boolean;
  yield_on_memory_pressure: boolean;
  extra_args: string[];
  supervisor: "app" | "launchd";
  launchd_label: string | null;
  log_dir: string | null;
}

/** node.toml. */
export interface DesktopSettings {
  schema_version: number;
  data_dir: string;
  close_to_tray: boolean;
  service: ServiceSettings[];
}

/** The settings, and what is derived from them for `service`. */
export interface ConfigSnapshot {
  settings: DesktopSettings;
  raw_settings: string;
  service: string;
  catalog: ServerConfig | null;
  available_catalog: ServerConfig | null;
  raw_catalog: string;
  derived_ready: boolean;
  argv: string[];
}

export type ProcessStatus = "stopped" | "starting" | "running" | "stopping" | "failed";

export interface ProcessSnapshot {
  service: string;
  status: ProcessStatus;
  pid: number | null;
  exit_code: number | null;
  last_error: string | null;
  paused_reason: string | null;
  endpoint: string;
  active_catalog: string | null;
}

export interface LogLine {
  service: string;
  line: string;
}

export interface HealthReport {
  endpoint: string;
  checked_at_unix: number;
  info: unknown;
}

/** One file of a published bundle. `part` is null for a file the node reads. */
export interface BundleFile {
  path: string;
  sha256: string;
  part: string | null;
}

/** A database generation this build can download. */
export interface Bundle {
  generation: string;
  url: string;
  databases: DatabaseConfig[];
  files: BundleFile[];
  default_dir: string;
}

export type FileState = "absent" | "partial" | "present";

export interface BundleProblem {
  path: string;
  kind: "missing" | "different";
}

/** Where a download or a verification stands. */
export interface BundleProgress {
  generation: string;
  dir: string;
  task: "download" | "verify" | "prepare";
  phase: "preparing" | "checking" | "downloading" | "done" | "failed" | "cancelled";
  file: string | null;
  files_done: number;
  files_total: number;
  bytes_done: number;
  bytes_total: number;
  problems: BundleProblem[];
  error: string | null;
}

interface DesktopError {
  code: string;
  message: string;
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    const desktopError = error as DesktopError;
    throw new Error(desktopError?.message ?? String(error));
  }
}

export const getConfig = (service: string) => call<ConfigSnapshot>("get_config", { service });
export const importBundle = (service: string, path: string) => call<ConfigSnapshot>("import_bundle", { service, path });
export const saveSettings = (service: string, settings: DesktopSettings) =>
  call<ConfigSnapshot>("save_settings", { service, settings });
export const saveRawSettings = (service: string, raw: string) => call<ConfigSnapshot>("save_raw_settings", { service, raw });
export const saveCatalog = (service: string, catalog: ServerConfig) =>
  call<ConfigSnapshot>("save_catalog", { service, catalog });
export const saveRawCatalog = (service: string, raw: string) => call<ConfigSnapshot>("save_raw_catalog", { service, raw });
export const getProcessState = (service: string) => call<ProcessSnapshot>("get_process_state", { service });
export const startServer = (service: string) => call<ProcessSnapshot>("start_server", { service });
export const stopServer = (service: string) => call<ProcessSnapshot>("stop_server", { service });
export const restartServer = (service: string) => call<ProcessSnapshot>("restart_server", { service });
export const readLogs = (service: string) => call<string[]>("read_logs", { service });
export const probeEndpoint = (service: string, endpoint: string) =>
  call<HealthReport>("probe_endpoint", { service, endpoint: endpoint || null });
export const listBundles = () => call<Bundle[]>("list_bundles");
export const bundleSizes = (generation: string) => call<number[]>("bundle_sizes", { generation });
export const inspectBundle = (generation: string, dir: string) => call<FileState[]>("inspect_bundle", { generation, dir });
export const startBundleDownload = (service: string, generation: string, dir: string, parts: string[]) =>
  call<BundleProgress>("start_bundle_download", { service, generation, dir, parts });
export const startBundleVerify = (generation: string, dir: string, parts: string[]) =>
  call<BundleProgress>("start_bundle_verify", { generation, dir, parts });
export const isBundlePrepared = (generation: string, dir: string) =>
  call<boolean>("is_bundle_prepared", { generation, dir });
export const startBundlePrepare = (service: string, generation: string, dir: string) =>
  call<BundleProgress>("start_bundle_prepare", { service, generation, dir });
export const startServicePrepare = (service: string) =>
  call<BundleProgress>("start_service_prepare", { service });
export const cancelBundleJob = () => call<void>("cancel_bundle_job");
export const getBundleJob = () => call<BundleProgress | null>("get_bundle_job");
