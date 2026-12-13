import { describe, it, expect } from 'vitest';
import { computeSyncPlan } from '../sync.js';
import { bytesToHex, scriptKeys } from '../hash.js';
import type { DatabaseCatalog, DatabaseCatalogEntry } from '../server-info.js';

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** Build a minimal catalog entry. */
function entry(opts: {
  dbId: number; dbType: 0 | 1; name: string;
  baseHeight: number; height: number;
}): DatabaseCatalogEntry {
  return {
    dbId: opts.dbId,
    dbType: opts.dbType,
    name: opts.name,
    baseHeight: opts.baseHeight,
    height: opts.height,
    indexBinsPerTable: 1024,
    chunkBinsPerTable: 2048,
    indexK: 75,
    chunkK: 80,
    tagSeed: 0n,
    dpfNIndex: 10,
    dpfNChunk: 11,
    hasBucketMerkle: false,
    indexMasterSeed: 0n,
    chunkMasterSeed: 0n,
    anchorKind: 0,
    anchorHex: "",
    schemaVersion: 3,
  };
}

function catalog(...entries: DatabaseCatalogEntry[]): DatabaseCatalog {
  return { databases: entries };
}

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('computeSyncPlan', () => {
  it('fresh sync picks the highest full database', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'old', baseHeight: 0, height: 900000 }),
      entry({ dbId: 1, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
    );

    const plan = computeSyncPlan(cat);
    expect(plan.isFreshSync).toBe(true);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0].dbId).toBe(1);
    expect(plan.steps[0].dbType).toBe('full');
    expect(plan.steps[0].tipHeight).toBe(940611);
    expect(plan.targetHeight).toBe(940611);
  });

  it('fresh sync with lastSyncedHeight=0', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
    );

    const plan = computeSyncPlan(cat, 0);
    expect(plan.isFreshSync).toBe(true);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0].tipHeight).toBe(940611);
  });

  it('fresh sync chains delta on top of the full checkpoint to reach latestTip', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
      entry({ dbId: 1, dbType: 1, name: 'delta1', baseHeight: 940611, height: 944000 }),
    );

    const plan = computeSyncPlan(cat); // no lastSyncedHeight → fresh
    expect(plan.isFreshSync).toBe(true);
    expect(plan.steps).toHaveLength(2);
    expect(plan.steps[0].dbType).toBe('full');
    expect(plan.steps[0].name).toBe('main');
    expect(plan.steps[0].tipHeight).toBe(940611);
    expect(plan.steps[1].dbType).toBe('delta');
    expect(plan.steps[1].name).toBe('delta1');
    expect(plan.steps[1].baseHeight).toBe(940611);
    expect(plan.steps[1].tipHeight).toBe(944000);
    expect(plan.targetHeight).toBe(944000);
  });

  it('fresh sync chains a 2-delta chain on top of the full checkpoint', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
      entry({ dbId: 1, dbType: 1, name: 'd1', baseHeight: 940611, height: 942000 }),
      entry({ dbId: 2, dbType: 1, name: 'd2', baseHeight: 942000, height: 944000 }),
    );

    const plan = computeSyncPlan(cat);
    expect(plan.isFreshSync).toBe(true);
    expect(plan.steps).toHaveLength(3); // 1 full + 2 deltas
    expect(plan.steps[0].dbType).toBe('full');
    expect(plan.steps[1].name).toBe('d1');
    expect(plan.steps[1].tipHeight).toBe(942000);
    expect(plan.steps[2].name).toBe('d2');
    expect(plan.steps[2].tipHeight).toBe(944000);
    expect(plan.targetHeight).toBe(944000);
  });

  it('fresh sync with orphan delta (unchainable) stops at the full checkpoint', () => {
    // Delta exists but its baseHeight doesn't match the full checkpoint,
    // so findDeltaChain returns null and the plan falls back to full-only.
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
      entry({ dbId: 1, dbType: 1, name: 'orphan', baseHeight: 800000, height: 810000 }),
    );

    const plan = computeSyncPlan(cat);
    expect(plan.isFreshSync).toBe(true);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0].dbType).toBe('full');
    expect(plan.steps[0].name).toBe('main');
    expect(plan.targetHeight).toBe(940611);
  });

  it('single delta incremental sync', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
      entry({ dbId: 1, dbType: 1, name: 'delta1', baseHeight: 940611, height: 944000 }),
    );

    const plan = computeSyncPlan(cat, 940611);
    expect(plan.isFreshSync).toBe(false);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0].dbId).toBe(1);
    expect(plan.steps[0].dbType).toBe('delta');
    expect(plan.steps[0].baseHeight).toBe(940611);
    expect(plan.steps[0].tipHeight).toBe(944000);
    expect(plan.targetHeight).toBe(944000);
  });

  it('chain of 2 deltas', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
      entry({ dbId: 1, dbType: 1, name: 'd1', baseHeight: 940611, height: 942000 }),
      entry({ dbId: 2, dbType: 1, name: 'd2', baseHeight: 942000, height: 944000 }),
    );

    const plan = computeSyncPlan(cat, 940611);
    expect(plan.isFreshSync).toBe(false);
    expect(plan.steps).toHaveLength(2);
    expect(plan.steps[0].name).toBe('d1');
    expect(plan.steps[0].tipHeight).toBe(942000);
    expect(plan.steps[1].name).toBe('d2');
    expect(plan.steps[1].tipHeight).toBe(944000);
    expect(plan.targetHeight).toBe(944000);
  });

  it('no matching delta chain falls back to a fresh sync', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 944000 }),
      entry({ dbId: 1, dbType: 1, name: 'd1', baseHeight: 940611, height: 942000 }),
      // Gap: no delta from 942000 to 944000 — chain is broken
    );

    const plan = computeSyncPlan(cat, 940611);
    expect(plan.isFreshSync).toBe(true);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0].dbType).toBe('full');
    expect(plan.steps[0].tipHeight).toBe(944000);
  });

  it('too many deltas (>5) falls back to a fresh sync', () => {
    const entries: DatabaseCatalogEntry[] = [
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 946000 }),
    ];
    // Create a chain of 6 deltas: 940000 -> 941000 -> ... -> 946000
    for (let i = 0; i < 6; i++) {
      entries.push(entry({
        dbId: i + 1,
        dbType: 1,
        name: `d${i}`,
        baseHeight: 940000 + i * 1000,
        height: 940000 + (i + 1) * 1000,
      }));
    }

    const plan = computeSyncPlan(catalog(...entries), 940000);
    // Should fall back to full because chain length (6) > MAX (5)
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0].dbType).toBe('full');
  });

  it('already at tip returns empty plan', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
    );

    const plan = computeSyncPlan(cat, 940611);
    expect(plan.isFreshSync).toBe(false);
    expect(plan.steps).toHaveLength(0);
    expect(plan.targetHeight).toBe(940611);
  });

  it('already past tip returns empty plan', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 940611 }),
    );

    const plan = computeSyncPlan(cat, 950000);
    expect(plan.steps).toHaveLength(0);
  });

  it('throws on empty catalog', () => {
    expect(() => computeSyncPlan(catalog())).toThrow('Empty catalog');
  });

  it('throws on fresh sync with no full DB', () => {
    const cat = catalog(
      entry({ dbId: 0, dbType: 1, name: 'delta_only', baseHeight: 940611, height: 944000 }),
    );
    expect(() => computeSyncPlan(cat)).toThrow('No full checkpoint');
  });
});

// A script key fits one schema. A plan is made of DB V3 databases only, and
// a catalog that lists anything else is rejected whole: dropping the other
// entries could leave a chain that silently skips heights.
describe('computeSyncPlan and the DB schema', () => {
  const withSchema = (e: DatabaseCatalogEntry, schemaVersion: unknown): DatabaseCatalogEntry =>
    ({ ...e, schemaVersion }) as DatabaseCatalogEntry;
  const full = entry({ dbId: 0, dbType: 0, name: 'full', baseHeight: 0, height: 110 });
  const delta = entry({ dbId: 1, dbType: 1, name: 'delta', baseHeight: 110, height: 120 });

  it('plans over a catalog of DB V3 databases', () => {
    const plan = computeSyncPlan(catalog(full, delta));
    expect(plan.steps.map(step => step.dbId)).toEqual([0, 1]);
  });

  it('rejects a catalog that lists a database of another schema', () => {
    for (const schemaVersion of [2, 4, 0, undefined]) {
      for (const last of [undefined, 100, 110, 120]) {
        // The other schema as the snapshot, as the delta, or beside both.
        expect(() => computeSyncPlan(catalog(withSchema(full, schemaVersion), delta), last))
          .toThrow('db_id 0 is not a DB V3 database');
        expect(() => computeSyncPlan(catalog(full, withSchema(delta, schemaVersion)), last))
          .toThrow('db_id 1 is not a DB V3 database');
        const extra = entry({ dbId: 7, dbType: 1, name: 'other', baseHeight: 110, height: 120 });
        expect(() => computeSyncPlan(catalog(full, delta, withSchema(extra, schemaVersion)), last))
          .toThrow('db_id 7 is not a DB V3 database');
      }
    }
  });

  it('derives 32-byte SHA-256 script keys', () => {
    // scriptPubKey 0x51 (OP_TRUE): SHA-256 known answer.
    const keys = scriptKeys(['51', '0014' + '00'.repeat(20)]);
    expect(keys.map(key => key.length)).toEqual([32, 32]);
    expect(bytesToHex(keys[0])).toBe(
      '4ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
    );
  });
});
