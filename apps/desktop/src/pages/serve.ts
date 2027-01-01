import type { DatabaseConfig, DesktopSettings, ProcessStatus, ServerConfig, ServiceSettings } from "../ipc";

/** Which of Start, Stop and Restart are greyed out. Stop stays available
 * after a failure: nothing runs then, and it clears the failure back to
 * "stopped". */
export function disabledControls(
  status: ProcessStatus,
  hasCatalog: boolean,
): { start: boolean; stop: boolean; restart: boolean } {
  return {
    start: !hasCatalog || ["starting", "running", "stopping"].includes(status),
    stop: ["stopped", "stopping"].includes(status),
    restart: !hasCatalog || ["starting", "stopping"].includes(status),
  };
}

export function databaseKey(database: DatabaseConfig): string {
  return `${database.name}\0${database.path}`;
}

export function makeDatabaseDraft(
  available: ServerConfig | null,
  active: ServerConfig | null,
): { draft: DatabaseConfig[]; selected: Set<string> } {
  const all = available?.database ?? [];
  const current = active?.database ?? [];
  const currentKeys = new Set(current.map(databaseKey));
  const currentByKey = new Map(current.map((database) => [databaseKey(database), database]));
  const activeRows = current
    .map((database) => all.find((candidate) => databaseKey(candidate) === databaseKey(database)) ?? database);
  const remaining = all.filter((database) => !currentKeys.has(databaseKey(database)));
  return {
    draft: [...activeRows, ...remaining],
    selected: new Set([...currentByKey.keys()]),
  };
}

export function moveDatabase(draft: DatabaseConfig[], index: number, offset: number): DatabaseConfig[] {
  const destination = index + offset;
  if (index < 0 || index >= draft.length || destination < 0 || destination >= draft.length) {
    return draft;
  }
  const next = [...draft];
  [next[index], next[destination]] = [next[destination], next[index]];
  return next;
}

export function selectedDatabases(draft: DatabaseConfig[], selected: Set<string>): ServerConfig {
  return { database: draft.filter((database) => selected.has(databaseKey(database))) };
}

export function formatProcessStatus(
  status: ProcessStatus,
  pausedReason?: string | null,
): { label: string; pillClass: string } {
  if (status === "running" && pausedReason === "memory_pressure") {
    return { label: "Paused (memory pressure)", pillClass: "paused" };
  }
  if (status === "starting") {
    return { label: "Verifying / starting", pillClass: "starting" };
  }
  return { label: status, pillClass: status };
}

/** A service with the defaults of a fresh one, on the first port above every existing one. */
export function newService(settings: DesktopSettings, name: string): ServiceSettings {
  return {
    name,
    active_catalog: null,
    server_binary: null,
    bind_address: "127.0.0.1",
    port: Math.max(8090, ...settings.service.map((service) => service.port)) + 1,
    serve_queries: false,
    yield_on_memory_pressure: true,
    extra_args: [],
    supervisor: "app",
    launchd_label: null,
    log_dir: null,
  };
}

/** `settings` with `service` in place of the entry of the same name. */
export function withService(settings: DesktopSettings, service: ServiceSettings): DesktopSettings {
  return { ...settings, service: settings.service.map((entry) => (entry.name === service.name ? service : entry)) };
}
