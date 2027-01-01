import type { Bundle, BundleProgress, FileState } from "../ipc";

const UNITS = ["kB", "MB", "GB", "TB"];

/** A size in decimal units with three significant digits: `24.4 GB`. */
export function formatBytes(bytes: number): string {
  if (bytes < 1000) return `${bytes} bytes`;
  let value = bytes / 1000;
  let unit = 0;
  while (value >= 999.5 && unit < UNITS.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return `${value.toFixed(value >= 99.95 ? 0 : value >= 9.995 ? 1 : 2)} ${UNITS[unit]}`;
}

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${Math.max(1, Math.round(seconds))} s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/** Positions in `bundle.files` of what a download with `parts` fetches:
 * the files the node reads and those of the optional parts chosen. */
export function selectedFiles(bundle: Bundle, parts: Set<string>): number[] {
  return bundle.files.flatMap((file, index) => (file.part === null || parts.has(file.part) ? [index] : []));
}

/** The size of a download with `parts`; null while sizes are not known. */
export function selectedBytes(bundle: Bundle, sizes: number[] | null, parts: Set<string>): number | null {
  if (!sizes) return null;
  return selectedFiles(bundle, parts).reduce((total, index) => total + sizes[index], 0);
}

export interface Part {
  name: string;
  files: number;
  bytes: number | null;
}

/** The parts of `bundle` the node does not read, in the order of its files. */
export function optionalParts(bundle: Bundle, sizes: number[] | null): Part[] {
  const parts = new Map<string, Part>();
  bundle.files.forEach((file, index) => {
    if (file.part === null) return;
    const part = parts.get(file.part) ?? { name: file.part, files: 0, bytes: sizes ? 0 : null };
    part.files += 1;
    if (part.bytes !== null && sizes) part.bytes += sizes[index];
    parts.set(file.part, part);
  });
  return [...parts.values()];
}

/** What a folder holds of a download with `parts`. */
export function folderLabel(
  bundle: Bundle,
  states: FileState[] | null,
  parts: Set<string>,
  prepared?: boolean,
): string {
  if (!states) return "";
  const selected = selectedFiles(bundle, parts);
  const present = selected.filter((index) => states[index] === "present").length;
  if (present === selected.length) {
    if (prepared === true) return "Ready";
    if (prepared === false) return "Needs preparation";
    return "Downloaded";
  }
  if (present === 0 && selected.every((index) => states[index] === "absent")) return "Not downloaded";
  return `${present} of ${selected.length} files`;
}

export function isRunning(progress: BundleProgress | null): boolean {
  return progress !== null && !["done", "failed", "cancelled"].includes(progress.phase);
}

/** Which of Download, Verify, Prepare and Cancel are greyed out. */
export function disabledJobControls(
  progress: BundleProgress | null,
  hasFolder: boolean,
  canPrepare = false,
): { download: boolean; verify: boolean; prepare: boolean; cancel: boolean } {
  const running = isRunning(progress);
  return {
    download: running || !hasFolder,
    verify: running || !hasFolder,
    prepare: running || !hasFolder || !canPrepare,
    cancel: !running,
  };
}

/** How far a job is, from 0 to 1. */
export function progressFraction(progress: BundleProgress): number {
  if (progress.phase === "done") return 1;
  if (progress.bytes_total > 0) return Math.min(1, progress.bytes_done / progress.bytes_total);
  return progress.files_total > 0 ? progress.files_done / progress.files_total : 0;
}

export interface Sample {
  at: number;
  bytes: number;
}

/** How long a window the download rate is measured over, in milliseconds. */
const RATE_WINDOW = 8_000;

/** `samples` with `progress` at `now` added while it downloads; none otherwise. */
export function addSample(samples: Sample[], progress: BundleProgress, now: number): Sample[] {
  if (progress.phase !== "downloading") return [];
  const last = samples.at(-1);
  // A file that starts over takes bytes back: measure from here.
  const kept = last && progress.bytes_done < last.bytes ? [] : samples.filter((sample) => now - sample.at <= RATE_WINDOW);
  return [...kept, { at: now, bytes: progress.bytes_done }];
}

/** Bytes per second over `samples`; null until there is a second of them. */
export function bytesPerSecond(samples: Sample[]): number | null {
  const first = samples[0];
  const last = samples.at(-1);
  if (!first || !last || last.at - first.at < 1_000) return null;
  return ((last.bytes - first.bytes) * 1000) / (last.at - first.at);
}

export function describeProgress(progress: BundleProgress, rate: number | null): string {
  if (progress.task === "prepare") {
    const pct = progress.files_total > 0 ? ` (${Math.floor((progress.files_done * 100) / progress.files_total)}%)` : "";
    switch (progress.phase) {
      case "preparing":
      case "checking":
      case "downloading":
        return `${progress.file ?? "Preparing OnionPIR tables…"}${pct}`;
      case "done":
        return "OnionPIR tables ready.";
      case "failed":
        return progress.error ?? "Preparation failed.";
      case "cancelled":
        return "Preparation cancelled.";
    }
  }
  const amount = `${formatBytes(progress.bytes_done)} of ${formatBytes(progress.bytes_total)}`;
  switch (progress.phase) {
    case "preparing":
      return progress.task === "download" ? "Asking the host for file sizes…" : "Looking at the folder…";
    case "checking":
      return `Checking ${progress.file ?? ""} · ${amount}`;
    case "downloading": {
      const left = progress.bytes_total - progress.bytes_done;
      const speed = rate && rate > 0 ? ` · ${formatBytes(Math.round(rate))}/s · ${formatDuration(left / rate)} left` : "";
      return `Downloading ${progress.file ?? ""} · ${amount}${speed}`;
    }
    case "done":
      if (progress.task === "download") {
        return `Downloaded and checked: ${progress.files_total} files, ${formatBytes(progress.bytes_total)}.`;
      }
      return progress.problems.length === 0
        ? `All ${progress.files_total} files match the published hashes.`
        : `${progress.problems.length} of ${progress.files_total} files are missing or differ from the published ones.`;
    case "failed":
      return progress.error ?? "Failed.";
    case "cancelled":
      return progress.task === "download" ? "Cancelled. Download again to continue where it stopped." : "Cancelled.";
  }
}

/** One line per file a verification did not accept. */
export function problemLines(progress: BundleProgress): string[] {
  return progress.problems.map((problem) => `${problem.kind.padEnd(9)} ${problem.path}`);
}
