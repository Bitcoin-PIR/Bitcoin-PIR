import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import {
  bundleSizes,
  cancelBundleJob,
  getBundleJob,
  getConfig,
  getProcessState,
  importBundle,
  inspectBundle,
  isBundlePrepared,
  listBundles,
  probeEndpoint,
  readLogs,
  restartServer,
  saveCatalog,
  saveRawCatalog,
  saveRawSettings,
  saveSettings,
  startBundleDownload,
  startBundlePrepare,
  startBundleVerify,
  startServer,
  startServicePrepare,
  stopServer,
  type Bundle,
  type BundleProgress,
  type ConfigSnapshot,
  type DatabaseConfig,
  type DesktopSettings,
  type FileState,
  type LogLine,
  type ProcessSnapshot,
  type ServiceSettings,
} from "./ipc";
import {
  addSample,
  bytesPerSecond,
  describeProgress,
  disabledJobControls,
  folderLabel,
  formatBytes,
  isRunning,
  optionalParts,
  problemLines,
  progressFraction,
  selectedBytes,
  selectedFiles,
  type Sample,
} from "./pages/databases";
import {
  databaseKey,
  disabledControls,
  formatProcessStatus,
  makeDatabaseDraft,
  moveDatabase,
  newService,
  selectedDatabases,
  withService,
} from "./pages/serve";

function byId<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing UI element #${id}`);
  return element as T;
}

const pageMetadata: Record<string, [string, string]> = {
  overview: ["Overview", "Your node at a glance"],
  databases: ["Databases", "Download a published database, or check one"],
  serve: ["Serve", "Choose databases and map directly to unified_server"],
  diagnostics: ["Diagnostics", "Process output and startup verification"],
  settings: ["Settings", "Paths and desktop behavior"],
  advanced: ["Advanced", "Edit the actual TOML configuration"],
};

// The service every page shows and every action applies to; set by the
// first snapshot.
let current = "";
let config: ConfigSnapshot | null = null;
let processSnapshot: ProcessSnapshot | null = null;
let draft: DatabaseConfig[] = [];
let selected = new Set<string>();
let logLines: string[] = [];
let healthDirty = false;
let probedBusyReason: string | null = null;
let refreshTick = 0;

// The Databases page: what can be downloaded, and the one job that runs.
let bundles: Bundle[] = [];
let chosenBundle = "";
/** Per generation: file sizes once the host has answered, the folder, what it holds, the optional parts wanted. */
const bundleSizeLists = new Map<string, number[]>();
const bundleDirs = new Map<string, string>();
const bundleStates = new Map<string, FileState[]>();
const bundlePrepared = new Map<string, boolean>();
const bundleParts = new Map<string, Set<string>>();
let bundleJob: BundleProgress | null = null;
let rateSamples: Sample[] = [];

function notify(message: string, error = false): void {
  const notice = byId("notice");
  notice.textContent = message;
  notice.classList.toggle("error", error);
  notice.classList.remove("hidden");
}

function notifyError(error: unknown): void {
  notify(error instanceof Error ? error.message : String(error), true);
}

function clearNotice(): void {
  byId("notice").classList.add("hidden");
}

async function perform(action: () => Promise<void>, success: string): Promise<void> {
  clearNotice();
  try {
    await action();
    notify(success);
  } catch (error) {
    notify(error instanceof Error ? error.message : String(error), true);
  }
}

function currentService(): ServiceSettings {
  const service = config?.settings.service.find((entry) => entry.name === current);
  if (!service) throw new Error(`No service named ${current}`);
  return service;
}

function applyConfig(snapshot: ConfigSnapshot): void {
  config = snapshot;
  current = snapshot.service;
  const next = makeDatabaseDraft(snapshot.available_catalog, snapshot.catalog);
  draft = next.draft;
  selected = next.selected;
  healthDirty = false;
  renderConfig();
}

function localEndpoint(settings: ServiceSettings): string {
  let host = settings.bind_address;
  if (["0.0.0.0", "::", "[::]"].includes(host)) host = "127.0.0.1";
  else if (host.includes(":")) host = `[${host.replaceAll("[", "").replaceAll("]", "")}]`;
  return `ws://${host}:${settings.port}`;
}

function renderConfig(): void {
  if (!config) return;
  const settings = currentService();
  const select = byId<HTMLSelectElement>("service-select");
  select.replaceChildren(
    ...config.settings.service.map((service) => {
      const option = document.createElement("option");
      option.value = service.name;
      option.textContent = `${service.name} · ${service.port}`;
      return option;
    }),
  );
  select.value = current;
  byId<HTMLButtonElement>("remove-service").disabled = config.settings.service.length < 2;
  byId<HTMLInputElement>("serve-bind").value = settings.bind_address;
  byId<HTMLInputElement>("serve-port").value = String(settings.port);
  byId<HTMLInputElement>("serve-queries").checked = settings.serve_queries;
  byId<HTMLInputElement>("serve-yield-memory").checked = settings.yield_on_memory_pressure;
  byId<HTMLTextAreaElement>("extra-args").value = settings.extra_args.join("\n");
  byId<HTMLInputElement>("settings-data-dir").value = config.settings.data_dir;
  byId<HTMLInputElement>("settings-server-binary").value = settings.server_binary ?? "";
  byId<HTMLInputElement>("settings-close-tray").checked = config.settings.close_to_tray;
  byId<HTMLTextAreaElement>("raw-settings").value = config.raw_settings;
  byId<HTMLTextAreaElement>("raw-catalog").value = config.raw_catalog;
  byId("settings-active-catalog").textContent = settings.active_catalog ?? "No active catalog";
  byId("settings-active-catalog").title = settings.active_catalog ?? "";
  byId("overview-generation").textContent = settings.active_catalog ?? "None";
  byId("overview-generation").title = settings.active_catalog ?? "";
  const count = config.catalog?.database.length ?? 0;
  const prepState = count ? (config.derived_ready ? " · OnionPIR ready" : " · needs preparation") : "";
  byId("overview-databases").textContent = count
    ? `${count} database${count === 1 ? "" : "s"} configured${prepState}`
    : "Download or import a database to begin";
  byId<HTMLButtonElement>("prepare-node").classList.toggle("hidden", !(count > 0 && !config.derived_ready));
  byId("argv-preview").textContent = config.argv.length
    ? config.argv.map((argument) => JSON.stringify(argument)).join(" \\\n  ")
    : "No arguments yet.";
  if (!healthDirty) byId<HTMLInputElement>("health-endpoint").value = localEndpoint(settings);
  renderDatabases();
  renderProcess();
  renderOverviewPrepare();
}

function renderOverviewPrepare(): void {
  const bar = byId<HTMLProgressElement>("overview-prepare-progress");
  const status = byId("overview-prepare-status");
  const btn = byId<HTMLButtonElement>("prepare-node");
  const preparing = bundleJob?.task === "prepare" && isRunning(bundleJob);
  btn.disabled = isRunning(bundleJob);
  const show = bundleJob?.task === "prepare" && (preparing || bundleJob.phase === "failed");
  bar.classList.toggle("hidden", !preparing);
  status.classList.toggle("hidden", !show);
  if (bundleJob && show) {
    bar.value = progressFraction(bundleJob);
    status.textContent = describeProgress(bundleJob, null);
    status.classList.toggle("error", bundleJob.phase === "failed");
  }
}

function renderProcess(): void {
  const status = processSnapshot?.status ?? "stopped";
  if (status !== "running") probedBusyReason = null;
  const { label, pillClass } = formatProcessStatus(
    status,
    processSnapshot?.paused_reason ?? probedBusyReason,
  );
  const pill = byId("status-pill");
  pill.className = `status-pill ${pillClass}`;
  pill.textContent = label;
  byId("overview-status").textContent = label;
  const exitCode = processSnapshot?.exit_code;
  byId("overview-pid").textContent = processSnapshot?.pid
    ? `PID ${processSnapshot.pid}${exitCode !== null ? ` · exit ${exitCode}` : ""}`
    : exitCode !== null && exitCode !== undefined
      ? `Last exit code ${exitCode}`
      : "No child process";
  byId("overview-endpoint").textContent = processSnapshot?.endpoint ?? (config ? localEndpoint(currentService()) : "—");
  byId("process-error").textContent = processSnapshot?.last_error ?? "";
  byId("process-error").classList.toggle("hidden", !processSnapshot?.last_error);
  const hasCatalog = Boolean(config && currentService().active_catalog);
  const disabled = disabledControls(status, hasCatalog);
  byId<HTMLButtonElement>("start-node").disabled = disabled.start;
  byId<HTMLButtonElement>("stop-node").disabled = disabled.stop;
  byId<HTMLButtonElement>("restart-node").disabled = disabled.restart;
  if (!healthDirty && processSnapshot) byId<HTMLInputElement>("health-endpoint").value = processSnapshot.endpoint;
}

function renderDatabases(): void {
  const list = byId("database-list");
  list.replaceChildren();
  if (!draft.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "Download a database from Databases, or import one from Overview, to configure the catalog.";
    list.append(empty);
    return;
  }
  const selectedOrder = new Map(
    draft.filter((database) => selected.has(databaseKey(database))).map((database, index) => [databaseKey(database), index]),
  );
  draft.forEach((database, index) => {
    const key = databaseKey(database);
    const row = document.createElement("div");
    row.className = `database-row${selected.has(key) ? "" : " unselected"}`;

    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = selected.has(key);
    checkbox.setAttribute("aria-label", `Serve ${database.name}`);
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) selected.add(key);
      else selected.delete(key);
      renderDatabases();
    });

    const dbId = document.createElement("span");
    dbId.className = "db-id mono";
    dbId.textContent = selectedOrder.has(key) ? `#${selectedOrder.get(key)}` : "—";

    const name = document.createElement("div");
    const strong = document.createElement("strong");
    strong.textContent = database.name;
    const type = document.createElement("small");
    type.textContent = database.type;
    name.append(strong, type);

    const path = document.createElement("div");
    path.className = "database-path mono";
    path.textContent = database.path;
    path.title = database.path;

    const height = document.createElement("span");
    height.className = "db-height mono";
    height.textContent = database.base_height ? `${database.base_height}→${database.height}` : `@${database.height}`;

    const actions = document.createElement("div");
    actions.className = "database-actions";
    const up = document.createElement("button");
    up.textContent = "Up";
    up.disabled = index === 0;
    up.addEventListener("click", () => {
      draft = moveDatabase(draft, index, -1);
      renderDatabases();
    });
    const down = document.createElement("button");
    down.textContent = "Down";
    down.disabled = index === draft.length - 1;
    down.addEventListener("click", () => {
      draft = moveDatabase(draft, index, 1);
      renderDatabases();
    });
    actions.append(up, down);
    row.append(checkbox, dbId, name, path, height, actions);
    list.append(row);
  });
}

function partsOf(generation: string): Set<string> {
  let parts = bundleParts.get(generation);
  if (!parts) {
    parts = new Set();
    bundleParts.set(generation, parts);
  }
  return parts;
}

function renderBundles(): void {
  const running = isRunning(bundleJob);
  const list = byId("bundle-list");
  list.replaceChildren(
    ...bundles.map((bundle) => {
      const parts = partsOf(bundle.generation);
      const sizes = bundleSizeLists.get(bundle.generation) ?? null;
      const row = document.createElement("label");
      row.className = `bundle-row${bundle.generation === chosenBundle ? " selected" : ""}`;

      const radio = document.createElement("input");
      radio.type = "radio";
      radio.name = "bundle";
      radio.checked = bundle.generation === chosenBundle;
      radio.disabled = running;
      radio.addEventListener("change", () => {
        chosenBundle = bundle.generation;
        renderBundles();
      });

      const generation = document.createElement("strong");
      generation.className = "mono";
      generation.textContent = bundle.generation;

      const databases = document.createElement("span");
      databases.textContent = bundle.databases
        .map((database) => `${database.name} · ${database.type} ${database.base_height ? `${database.base_height}→${database.height}` : `@${database.height}`}`)
        .join(", ");

      const size = document.createElement("span");
      const bytes = selectedBytes(bundle, sizes, parts);
      size.textContent = `${bytes === null ? "" : `${formatBytes(bytes)} · `}${selectedFiles(bundle, parts).length} files`;

      const state = document.createElement("span");
      state.className = "bundle-state";
      state.textContent = running && bundleJob?.generation === bundle.generation
        ? `${bundleJob.task === "verify" ? "Verifying" : bundleJob.task === "prepare" ? "Preparing" : bundleJob.phase === "downloading" ? "Downloading" : "Checking"} ${Math.floor(progressFraction(bundleJob) * 100)}%`
        : folderLabel(bundle, bundleStates.get(bundle.generation) ?? null, parts, bundlePrepared.get(bundle.generation));

      row.append(radio, generation, databases, size, state);
      return row;
    }),
  );

  const bundle = bundles.find((entry) => entry.generation === chosenBundle);
  const dir = byId<HTMLInputElement>("bundle-dir");
  dir.value = bundle ? bundleDirs.get(bundle.generation) ?? "" : "";
  dir.disabled = running || !bundle;
  byId<HTMLButtonElement>("browse-bundle-dir").disabled = running || !bundle;
  byId("bundle-parts").replaceChildren(
    ...(bundle ? optionalParts(bundle, bundleSizeLists.get(bundle.generation) ?? null) : []).map((part) => {
      const label = document.createElement("label");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = partsOf(chosenBundle).has(part.name);
      checkbox.disabled = running;
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) partsOf(chosenBundle).add(part.name);
        else partsOf(chosenBundle).delete(part.name);
        renderBundles();
      });
      const size = part.bytes === null ? "" : `${formatBytes(part.bytes)}, `;
      label.append(checkbox, ` Also ${part.name} (${size}${part.files} files; this node does not read them)`);
      return label;
    }),
  );
  const selectedStates = bundle ? bundleStates.get(bundle.generation) ?? null : null;
  const canPrepare = Boolean(
    bundle
      && selectedStates
      && selectedFiles(bundle, new Set()).every((index) => selectedStates[index] === "present")
      && !bundlePrepared.get(bundle.generation),
  );
  const disabled = disabledJobControls(bundleJob, Boolean(bundle && dir.value), canPrepare);
  byId<HTMLButtonElement>("download-bundle").disabled = disabled.download;
  byId<HTMLButtonElement>("verify-bundle").disabled = disabled.verify;
  byId<HTMLButtonElement>("prepare-bundle").disabled = disabled.prepare;
  byId<HTMLButtonElement>("cancel-bundle").disabled = disabled.cancel;

  const bar = byId<HTMLProgressElement>("bundle-progress");
  const status = byId("bundle-status");
  const problems = byId("bundle-problems");
  bar.classList.toggle("hidden", !running);
  if (bundleJob) bar.value = progressFraction(bundleJob);
  status.textContent = bundleJob ? describeProgress(bundleJob, bytesPerSecond(rateSamples)) : "";
  status.classList.toggle("error", bundleJob?.phase === "failed");
  const lines = bundleJob ? problemLines(bundleJob) : [];
  problems.textContent = lines.join("\n");
  problems.classList.toggle("hidden", lines.length === 0);
}

/** Look again at what the folder of each bundle holds. */
async function inspectBundles(): Promise<void> {
  await Promise.all(bundles.map(async (bundle) => {
    const dir = bundleDirs.get(bundle.generation);
    if (dir) {
      const [states, prepared] = await Promise.all([
        inspectBundle(bundle.generation, dir),
        isBundlePrepared(bundle.generation, dir),
      ]);
      bundleStates.set(bundle.generation, states);
      bundlePrepared.set(bundle.generation, prepared);
    } else {
      bundleStates.delete(bundle.generation);
      bundlePrepared.delete(bundle.generation);
    }
  }));
  renderBundles();
}

/** Show the Databases page: the list at once, then the sizes its host reports. */
async function openDatabases(): Promise<void> {
  bundles = await listBundles();
  if (!bundles.some((bundle) => bundle.generation === chosenBundle)) chosenBundle = bundles[0]?.generation ?? "";
  for (const bundle of bundles) {
    if (!bundleDirs.has(bundle.generation)) bundleDirs.set(bundle.generation, bundle.default_dir);
  }
  bundleJob = await getBundleJob() ?? bundleJob;
  await inspectBundles();
  await Promise.all(bundles.filter((bundle) => !bundleSizeLists.has(bundle.generation)).map(async (bundle) => {
    bundleSizeLists.set(bundle.generation, await bundleSizes(bundle.generation));
    renderBundles();
  }));
}

async function showBundleProgress(progress: BundleProgress): Promise<void> {
  bundleJob = progress;
  rateSamples = addSample(rateSamples, progress, Date.now());
  renderBundles();
  renderOverviewPrepare();
  if (isRunning(progress)) return;
  await inspectBundles();
  if (progress.task === "download" && progress.phase === "done") {
    const snapshot = await getConfig(current);
    applyConfig(snapshot);
    notify(
      snapshot.derived_ready
        ? "Database downloaded and ready. Review Serve, then start the node."
        : "Database downloaded. Click Prepare to derive OnionPIR tables before starting the node.",
    );
  } else if (progress.task === "prepare" && progress.phase === "done") {
    applyConfig(await getConfig(current));
    notify("OnionPIR tables ready. You can start the node.");
  }
}

function settingsFromServeForm(): DesktopSettings {
  if (!config) throw new Error("Configuration is not loaded");
  return withService(config.settings, {
    ...currentService(),
    bind_address: byId<HTMLInputElement>("serve-bind").value,
    port: Number(byId<HTMLInputElement>("serve-port").value),
    serve_queries: byId<HTMLInputElement>("serve-queries").checked,
    yield_on_memory_pressure: byId<HTMLInputElement>("serve-yield-memory").checked,
    extra_args: byId<HTMLTextAreaElement>("extra-args").value.split("\n").filter((line) => line.length > 0),
  });
}

async function refreshProcess(): Promise<void> {
  try {
    const service = current;
    const snapshot = await getProcessState(service);
    if (snapshot.service !== current) return;
    processSnapshot = snapshot;
    refreshTick += 1;
    if (
      snapshot.status === "running" &&
      config &&
      currentService().supervisor === "launchd" &&
      refreshTick % 5 === 0
    ) {
      try {
        const report = await probeEndpoint(service, "");
        if (service === current) {
          const info = report.info as { busy_reason?: unknown } | null;
          probedBusyReason = typeof info?.busy_reason === "string" ? info.busy_reason : null;
        }
      } catch {
        // Silent best-effort check for launchd-managed services.
      }
    }
    renderProcess();
  } catch (error) {
    notify(error instanceof Error ? error.message : String(error), true);
  }
}

function showLogs(): void {
  const output = byId("logs-output");
  output.textContent = logLines.join("\n") || "No logs yet.";
  output.scrollTop = output.scrollHeight;
}

/** Show `service` on every page: its settings, catalog, process and logs. */
async function showService(service: string): Promise<void> {
  const nextConfig = await getConfig(service);
  const [nextProcess, nextLogs] = await Promise.all([
    getProcessState(nextConfig.service),
    readLogs(nextConfig.service),
  ]);
  applyConfig(nextConfig);
  probedBusyReason = null;
  processSnapshot = nextProcess;
  logLines = nextLogs;
  showLogs();
  renderProcess();
}

byId<HTMLSelectElement>("service-select").addEventListener("change", (event) => perform(async () => {
  await showService((event.target as HTMLSelectElement).value);
}, "Service selected."));
byId("add-service").addEventListener("click", () => perform(async () => {
  if (!config) return;
  const input = byId<HTMLInputElement>("new-service-name");
  const name = input.value.trim();
  const settings = { ...config.settings, service: [...config.settings.service, newService(config.settings, name)] };
  await saveSettings(current, settings);
  input.value = "";
  await showService(name);
}, "Service added. Import a bundle for it, then start it."));
byId("remove-service").addEventListener("click", () => perform(async () => {
  if (!config) return;
  const removed = current;
  await stopServer(removed);
  const settings = { ...config.settings, service: config.settings.service.filter((entry) => entry.name !== removed) };
  const next = settings.service[0].name;
  await saveSettings(next, settings);
  await showService(next);
}, "Service stopped and removed. Its catalog file stays in the data directory."));

for (const button of document.querySelectorAll<HTMLButtonElement>(".nav-item")) {
  button.addEventListener("click", () => {
    const page = button.dataset.page ?? "overview";
    document.querySelectorAll(".nav-item").forEach((item) => item.classList.toggle("active", item === button));
    document.querySelectorAll(".page").forEach((section) => section.classList.remove("active"));
    byId(`page-${page}`).classList.add("active");
    const [title, subtitle] = pageMetadata[page];
    byId("page-title").textContent = title;
    byId("page-subtitle").textContent = subtitle;
    if (page === "databases") void openDatabases().catch(notifyError);
  });
}

byId("bundle-dir").addEventListener("input", () => {
  bundleDirs.set(chosenBundle, byId<HTMLInputElement>("bundle-dir").value.trim());
});
byId("bundle-dir").addEventListener("change", () => void inspectBundles().catch(notifyError));
byId("browse-bundle-dir").addEventListener("click", () => perform(async () => {
  const path = await open({ directory: true, multiple: false, title: "Select the folder to download into" });
  if (typeof path !== "string") return;
  bundleDirs.set(chosenBundle, path);
  await inspectBundles();
}, "Folder updated."));

/** Show the job just started. Its reports can arrive before the command's answer, so ask for the latest. */
async function showStartedJob(): Promise<void> {
  const job = await getBundleJob();
  if (job) await showBundleProgress(job);
}
byId("download-bundle").addEventListener("click", () => perform(async () => {
  await startBundleDownload(current, chosenBundle, bundleDirs.get(chosenBundle) ?? "", [...partsOf(chosenBundle)]);
  await showStartedJob();
}, "Download started. It continues while this window is closed to the tray."));
byId("verify-bundle").addEventListener("click", () => perform(async () => {
  await startBundleVerify(chosenBundle, bundleDirs.get(chosenBundle) ?? "", [...partsOf(chosenBundle)]);
  await showStartedJob();
}, "Verification started."));
byId("prepare-bundle").addEventListener("click", () => perform(async () => {
  await startBundlePrepare(current, chosenBundle, bundleDirs.get(chosenBundle) ?? "");
  await showStartedJob();
}, "Preparation started."));
byId("prepare-node").addEventListener("click", () => perform(async () => {
  await startServicePrepare(current);
  await showStartedJob();
}, "Preparation started."));
byId("cancel-bundle").addEventListener("click", () => perform(cancelBundleJob, "Cancelling."));

byId("start-node").addEventListener("click", () => perform(async () => {
  processSnapshot = await startServer(current);
  renderProcess();
}, "Node start requested. Manifest verification may take several minutes."));
byId("stop-node").addEventListener("click", () => perform(async () => {
  processSnapshot = await stopServer(current);
  renderProcess();
}, "Node stopped."));
byId("restart-node").addEventListener("click", () => perform(async () => {
  processSnapshot = await restartServer(current);
  renderProcess();
}, "Node restart requested with the saved configuration."));

byId("browse-bundle").addEventListener("click", () => perform(async () => {
  const path = await open({ directory: true, multiple: false, title: "Select a database bundle" });
  if (typeof path === "string") byId<HTMLInputElement>("bundle-path").value = path;
}, "Bundle selection updated."));
byId("import-bundle").addEventListener("click", () => perform(async () => {
  const path = byId<HTMLInputElement>("bundle-path").value;
  applyConfig(await importBundle(current, path));
}, "Bundle imported. Review Serve, then start the node."));

byId("save-serve").addEventListener("click", () => perform(async () => {
  await saveSettings(current, settingsFromServeForm());
  applyConfig(await saveCatalog(current, selectedDatabases(draft, selected)));
}, "Node configuration saved. Restart to apply it."));
byId("save-settings").addEventListener("click", () => perform(async () => {
  if (!config) return;
  applyConfig(await saveSettings(current, {
    ...withService(config.settings, {
      ...currentService(),
      server_binary: byId<HTMLInputElement>("settings-server-binary").value || null,
    }),
    data_dir: byId<HTMLInputElement>("settings-data-dir").value,
    close_to_tray: byId<HTMLInputElement>("settings-close-tray").checked,
  }));
}, "Settings saved."));
byId("save-raw-settings").addEventListener("click", () => perform(async () => {
  applyConfig(await saveRawSettings(current, byId<HTMLTextAreaElement>("raw-settings").value));
}, "node.toml saved."));
byId("save-raw-catalog").addEventListener("click", () => perform(async () => {
  applyConfig(await saveRawCatalog(current, byId<HTMLTextAreaElement>("raw-catalog").value));
}, "databases.toml saved."));

byId("probe-health").addEventListener("click", () => perform(async () => {
  const output = byId("health-result");
  output.textContent = "Probing…";
  const report = await probeEndpoint(current, byId<HTMLInputElement>("health-endpoint").value);
  const info = report.info as { busy_reason?: unknown } | null;
  probedBusyReason = typeof info?.busy_reason === "string" ? info.busy_reason : null;
  renderProcess();
  output.textContent = JSON.stringify(report, null, 2);
}, "Protocol probe completed."));
byId("health-endpoint").addEventListener("input", () => { healthDirty = true; });
byId("refresh-logs").addEventListener("click", () => perform(async () => {
  logLines = await readLogs(current);
  showLogs();
}, "Logs refreshed."));

// Every service's process reports here; only the one on screen is shown.
await listen<ProcessSnapshot>("server-status", (event) => {
  if (event.payload.service !== current) return;
  processSnapshot = event.payload;
  renderProcess();
});
await listen<LogLine>("server-log", (event) => {
  if (event.payload.service !== current) return;
  logLines.push(event.payload.line);
  if (logLines.length > 1000) logLines.shift();
  showLogs();
});

await listen<BundleProgress>("bundle-progress", (event) => {
  void showBundleProgress(event.payload).catch(notifyError);
});

await perform(() => showService(current), "Node configuration loaded.");
window.setInterval(refreshProcess, 2_000);
