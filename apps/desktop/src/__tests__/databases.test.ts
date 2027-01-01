import { describe, expect, it } from "vitest";
import type { Bundle, BundleProgress, FileState } from "../ipc";
import {
  addSample,
  bytesPerSecond,
  describeProgress,
  disabledJobControls,
  folderLabel,
  formatBytes,
  formatDuration,
  isRunning,
  optionalParts,
  problemLines,
  progressFraction,
  selectedBytes,
  selectedFiles,
} from "../pages/databases";

const bundle: Bundle = {
  generation: "123",
  url: "https://host/123",
  databases: [],
  files: [
    { path: "gen/db0/proof.bin", sha256: "a", part: null },
    { path: "gen/db0/extra/one.bin", sha256: "b", part: "extra" },
    { path: "gen/db0/server-db/table.bin", sha256: "c", part: null },
    { path: "gen/db0/extra/two.bin", sha256: "d", part: "extra" },
  ],
  default_dir: "/data/bundles/123",
};
const sizes = [5, 1_000, 24_409_271_829, 2_000];

function progress(overrides: Partial<BundleProgress>): BundleProgress {
  return {
    generation: "123",
    dir: "/data/bundles/123",
    task: "download",
    phase: "downloading",
    file: "gen/db0/server-db/table.bin",
    files_done: 1,
    files_total: 2,
    bytes_done: 0,
    bytes_total: 24_409_271_834,
    problems: [],
    error: null,
    ...overrides,
  };
}

describe("sizes and durations", () => {
  it("shows three significant digits in decimal units", () => {
    expect(formatBytes(0)).toBe("0 bytes");
    expect(formatBytes(999)).toBe("999 bytes");
    expect(formatBytes(1_000)).toBe("1.00 kB");
    expect(formatBytes(79_947_103)).toBe("79.9 MB");
    expect(formatBytes(999_960_000)).toBe("1.00 GB");
    expect(formatBytes(5_322_190_382)).toBe("5.32 GB");
    expect(formatBytes(24_409_271_829)).toBe("24.4 GB");
    expect(formatBytes(29_731_462_211)).toBe("29.7 GB");
    expect(formatBytes(123_456_789_012)).toBe("123 GB");
  });

  it("shows seconds, minutes, then hours and minutes", () => {
    expect(formatDuration(0.2)).toBe("1 s");
    expect(formatDuration(59)).toBe("59 s");
    expect(formatDuration(480)).toBe("8 min");
    expect(formatDuration(4_330)).toBe("1 h 12 min");
  });
});

describe("what a download covers", () => {
  it("leaves the optional parts out unless chosen", () => {
    expect(selectedFiles(bundle, new Set())).toEqual([0, 2]);
    expect(selectedFiles(bundle, new Set(["extra"]))).toEqual([0, 1, 2, 3]);
    expect(selectedBytes(bundle, sizes, new Set())).toBe(24_409_271_834);
    expect(selectedBytes(bundle, sizes, new Set(["extra"]))).toBe(24_409_274_834);
    expect(selectedBytes(bundle, null, new Set())).toBeNull();
  });

  it("lists each optional part once, with its size when known", () => {
    expect(optionalParts(bundle, sizes)).toEqual([{ name: "extra", files: 2, bytes: 3_000 }]);
    expect(optionalParts(bundle, null)).toEqual([{ name: "extra", files: 2, bytes: null }]);
  });

  it("describes a folder by the files of the chosen parts only", () => {
    const states = (...values: FileState[]) => values;
    expect(folderLabel(bundle, null, new Set())).toBe("");
    expect(folderLabel(bundle, states("absent", "absent", "absent", "absent"), new Set())).toBe("Not downloaded");
    expect(folderLabel(bundle, states("present", "absent", "partial", "absent"), new Set())).toBe("1 of 2 files");
    expect(folderLabel(bundle, states("absent", "absent", "partial", "absent"), new Set())).toBe("0 of 2 files");
    expect(folderLabel(bundle, states("present", "absent", "present", "absent"), new Set())).toBe("Downloaded");
    expect(folderLabel(bundle, states("present", "absent", "present", "absent"), new Set(), false)).toBe("Needs preparation");
    expect(folderLabel(bundle, states("present", "absent", "present", "absent"), new Set(), true)).toBe("Ready");
    expect(folderLabel(bundle, states("present", "absent", "present", "absent"), new Set(["extra"]))).toBe("2 of 4 files");
  });
});

describe("a running job", () => {
  it("offers Cancel only while it runs, and Download, Verify and Prepare only when eligible", () => {
    expect(disabledJobControls(null, true)).toEqual({ download: false, verify: false, prepare: true, cancel: true });
    expect(disabledJobControls(null, true, true)).toEqual({ download: false, verify: false, prepare: false, cancel: true });
    expect(disabledJobControls(null, false, true)).toEqual({ download: true, verify: true, prepare: true, cancel: true });
    for (const phase of ["preparing", "checking", "downloading"] as const) {
      expect(isRunning(progress({ phase }))).toBe(true);
      expect(disabledJobControls(progress({ phase }), true, true)).toEqual({ download: true, verify: true, prepare: true, cancel: false });
    }
    for (const phase of ["done", "failed", "cancelled"] as const) {
      expect(isRunning(progress({ phase }))).toBe(false);
      expect(disabledJobControls(progress({ phase }), true, true)).toEqual({ download: false, verify: false, prepare: false, cancel: true });
    }
  });

  it("measures progress in bytes, in files before sizes are known", () => {
    expect(progressFraction(progress({ bytes_done: 6_102_317_958 }))).toBeCloseTo(0.25);
    expect(progressFraction(progress({ bytes_total: 0, bytes_done: 0 }))).toBe(0.5);
    expect(progressFraction(progress({ phase: "preparing", bytes_total: 0, files_total: 0, files_done: 0 }))).toBe(0);
    expect(progressFraction(progress({ phase: "done", bytes_total: 0, files_total: 0 }))).toBe(1);
  });

  it("measures the rate over the last seconds of downloading only", () => {
    let samples = addSample([], progress({ bytes_done: 0 }), 0);
    expect(bytesPerSecond(samples)).toBeNull();
    samples = addSample(samples, progress({ bytes_done: 20_000_000 }), 500);
    expect(bytesPerSecond(samples)).toBeNull();
    samples = addSample(samples, progress({ bytes_done: 80_000_000 }), 2_000);
    expect(bytesPerSecond(samples)).toBe(40_000_000);
    // Samples older than the window are dropped.
    samples = addSample(samples, progress({ bytes_done: 500_000_000 }), 12_000);
    expect(samples).toEqual([{ at: 12_000, bytes: 500_000_000 }]);
    // A file that starts over takes bytes back.
    samples = addSample(samples, progress({ bytes_done: 400_000_000 }), 12_200);
    expect(samples).toEqual([{ at: 12_200, bytes: 400_000_000 }]);
    expect(addSample(samples, progress({ phase: "checking" }), 12_400)).toEqual([]);
  });

  it("says what it is doing, how far it is and how long is left", () => {
    expect(describeProgress(progress({ phase: "preparing" }), null)).toBe("Asking the host for file sizes…");
    expect(describeProgress(progress({ phase: "checking", bytes_done: 5 }), null)).toBe(
      "Checking gen/db0/server-db/table.bin · 5 bytes of 24.4 GB",
    );
    expect(describeProgress(progress({ bytes_done: 4_409_271_834 }), 40_000_000)).toBe(
      "Downloading gen/db0/server-db/table.bin · 4.41 GB of 24.4 GB · 40.0 MB/s · 8 min left",
    );
    expect(describeProgress(progress({ bytes_done: 5 }), null)).toBe(
      "Downloading gen/db0/server-db/table.bin · 5 bytes of 24.4 GB",
    );
  });

  it("says how it ended", () => {
    expect(describeProgress(progress({ phase: "done", files_total: 28 }), null)).toBe(
      "Downloaded and checked: 28 files, 24.4 GB.",
    );
    expect(describeProgress(progress({ phase: "failed", error: "gen/x: HTTP 404 Not Found" }), null)).toBe(
      "gen/x: HTTP 404 Not Found",
    );
    expect(describeProgress(progress({ phase: "cancelled" }), null)).toBe(
      "Cancelled. Download again to continue where it stopped.",
    );
    const verified = progress({ task: "verify", phase: "done", files_total: 30 });
    expect(describeProgress(verified, null)).toBe("All 30 files match the published hashes.");
    const problems = progress({
      task: "verify",
      phase: "done",
      files_total: 30,
      problems: [
        { path: "gen/db0/proof.bin", kind: "missing" },
        { path: "gen/db0/server-db/table.bin", kind: "different" },
      ],
    });
    expect(describeProgress(problems, null)).toBe("2 of 30 files are missing or differ from the published ones.");
    expect(problemLines(problems)).toEqual([
      "missing   gen/db0/proof.bin",
      "different gen/db0/server-db/table.bin",
    ]);
  });

  it("describes OnionPIR preparation progress and outcomes", () => {
    expect(
      describeProgress(
        progress({
          task: "prepare",
          phase: "preparing",
          file: "Preparing main: onion_shared_ntt.bin (1/2)",
          files_done: 225,
          files_total: 1000,
        }),
        null,
      ),
    ).toBe("Preparing main: onion_shared_ntt.bin (1/2) (22%)");
    expect(describeProgress(progress({ task: "prepare", phase: "done" }), null)).toBe("OnionPIR tables ready.");
    expect(describeProgress(progress({ task: "prepare", phase: "cancelled" }), null)).toBe("Preparation cancelled.");
    expect(describeProgress(progress({ task: "prepare", phase: "failed", error: "disk full" }), null)).toBe("disk full");
  });
});
