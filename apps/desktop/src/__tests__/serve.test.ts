import { describe, expect, it } from "vitest";
import type { DatabaseConfig } from "../ipc";
import {
  disabledControls,
  formatProcessStatus,
  makeDatabaseDraft,
  moveDatabase,
  newService,
  selectedDatabases,
} from "../pages/serve";

function database(name: string, height = 100): DatabaseConfig {
  return {
    name,
    type: name === "main" ? "full" : "delta",
    path: `/data with spaces/${name}`,
    proof_v2_dir: null,
    base_height: name === "main" ? 0 : 90,
    height,
  };
}

describe("Start, Stop and Restart", () => {
  it("offers Stop after a failure, to clear it, and not when nothing is to stop", () => {
    expect(disabledControls("failed", true)).toEqual({ start: false, stop: false, restart: false });
    expect(disabledControls("stopped", true)).toEqual({ start: false, stop: true, restart: false });
    expect(disabledControls("running", true)).toEqual({ start: true, stop: false, restart: false });
    expect(disabledControls("starting", true)).toEqual({ start: true, stop: false, restart: true });
    expect(disabledControls("stopping", true)).toEqual({ start: true, stop: true, restart: true });
  });

  it("offers neither Start nor Restart without a catalog", () => {
    expect(disabledControls("failed", false)).toEqual({ start: true, stop: false, restart: true });
    expect(disabledControls("stopped", false)).toEqual({ start: true, stop: true, restart: true });
  });
});

describe("database catalog editing", () => {
  it("keeps active databases first and preserves their order", () => {
    const main = database("main");
    const delta = database("delta");
    const older = database("older", 90);
    const { draft, selected } = makeDatabaseDraft(
      { database: [main, delta, older] },
      { database: [delta, main] },
    );
    expect(draft.map((entry) => entry.name)).toEqual(["delta", "main", "older"]);
    expect([...selectedDatabases(draft, selected).database.map((entry) => entry.name)]).toEqual(["delta", "main"]);
  });

  it("reorders without losing the selected set", () => {
    const main = database("main");
    const delta = database("delta");
    const { selected } = makeDatabaseDraft({ database: [main, delta] }, { database: [main, delta] });
    const reordered = moveDatabase([main, delta], 1, -1);
    expect(selectedDatabases(reordered, selected).database.map((entry) => entry.name)).toEqual(["delta", "main"]);
    expect(moveDatabase(reordered, 0, -1)).toEqual(reordered);
  });

  it("creates new services without a legacy role field and with memory pressure yield enabled", () => {
    const service = newService({ schema_version: 2, data_dir: "/data", close_to_tray: true, service: [] }, "backup");
    expect("role" in service).toBe(false);
    expect(service.yield_on_memory_pressure).toBe(true);
    expect(service.port).toBe(8091);
  });

  it("formats process status including memory-pressure pause", () => {
    expect(formatProcessStatus("running", "memory_pressure")).toEqual({
      label: "Paused (memory pressure)",
      pillClass: "paused",
    });
    expect(formatProcessStatus("running", null)).toEqual({
      label: "running",
      pillClass: "running",
    });
    expect(formatProcessStatus("starting", "memory_pressure")).toEqual({
      label: "Verifying / starting",
      pillClass: "starting",
    });
    expect(formatProcessStatus("stopped", null)).toEqual({
      label: "stopped",
      pillClass: "stopped",
    });
  });
});
