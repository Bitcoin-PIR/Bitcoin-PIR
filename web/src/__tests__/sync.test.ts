import { describe, it, expect } from 'vitest';
import { computeSyncPlan, keySchemaVersion, syncSchemaVersion } from '../sync.js';
import { bytesToHex, scriptKeysForSchema } from '../hash.js';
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

// DB V2 and DB V3 databases listed side by side. The V3 snapshot is the
// highest one and a V2 delta from its height is listed first: a planner that
// ignores the schema builds `v3_full -> v2_delta`.
describe('computeSyncPlan with side-by-side schemas', () => {
  const v3 = (e: DatabaseCatalogEntry): DatabaseCatalogEntry => ({
    ...e, schemaVersion: 3, scriptHashLength: 32, tagSize: 16, indexSlotSize: 21,
  });
  const cat = catalog(
    entry({ dbId: 0, dbType: 0, name: 'v2_full', baseHeight: 0, height: 100 }),
    entry({ dbId: 1, dbType: 1, name: 'v2_delta', baseHeight: 100, height: 120 }),
    v3(entry({ dbId: 2, dbType: 0, name: 'v3_full', baseHeight: 0, height: 110 })),
    entry({ dbId: 3, dbType: 1, name: 'v2_delta_110', baseHeight: 110, height: 120 }),
    v3(entry({ dbId: 4, dbType: 1, name: 'v3_delta', baseHeight: 110, height: 120 })),
  );
  const ids = (plan: { steps: { dbId: number }[] }) => plan.steps.map(step => step.dbId);

  it('plans each schema over its own databases', () => {
    expect(ids(computeSyncPlan(cat))).toEqual([0, 1]);
    expect(ids(computeSyncPlan(cat, undefined, 3))).toEqual([2, 4]);
    expect(ids(computeSyncPlan(cat, 110))).toEqual([3]);
    expect(ids(computeSyncPlan(cat, 110, 3))).toEqual([4]);
    // No V3 delta starts at 100: fall back to the V3 snapshot, not to db 1.
    expect(ids(computeSyncPlan(cat, 100, 3))).toEqual([2, 4]);
  });

  it('never mixes schemas', () => {
    for (const schemaVersion of [2, 3] as const) {
      for (const last of [undefined, 100, 105, 110, 120]) {
        for (const step of computeSyncPlan(cat, last, schemaVersion).steps) {
          const db = cat.databases.find(d => d.dbId === step.dbId)!;
          expect(db.schemaVersion ?? 2).toBe(schemaVersion);
        }
      }
    }
  });

  it('has no plan for a schema the server does not hold', () => {
    const v3Only = catalog(...cat.databases.filter(db => db.schemaVersion === 3));
    expect(() => computeSyncPlan(v3Only)).toThrow('no DB V2 database');
    expect(ids(computeSyncPlan(v3Only, undefined, 3))).toEqual([2, 4]);
  });

  it('syncs in DB V2 while a V2 snapshot is listed, and derives keys for the schema', () => {
    const v3Only = catalog(...cat.databases.filter(db => db.schemaVersion === 3));
    expect(syncSchemaVersion(cat)).toBe(2);
    expect(syncSchemaVersion(v3Only)).toBe(3);

    // scriptPubKey 0x51 (OP_TRUE): HASH160 and SHA-256 known answers.
    const [hash160] = scriptKeysForSchema(['51'], 2);
    const [sha256] = scriptKeysForSchema(['51'], 3);
    expect(bytesToHex(hash160)).toBe('da1745e9b549bd0bfa1a569971c77eba30cd5a4b');
    expect(bytesToHex(sha256)).toBe(
      '4ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260',
    );
    for (const schemaVersion of [2, 3] as const) {
      const keys = scriptKeysForSchema(['51', '0014' + '00'.repeat(20)], schemaVersion);
      expect(keySchemaVersion(keys)).toBe(schemaVersion);
      expect(ids(computeSyncPlan(cat, undefined, keySchemaVersion(keys)))).toEqual(
        schemaVersion === 3 ? [2, 4] : [0, 1],
      );
    }
  });

  it('derives the schema from the key width', () => {
    const k20 = new Uint8Array(20);
    const k32 = new Uint8Array(32);
    expect(keySchemaVersion([])).toBe(2);
    expect(keySchemaVersion([k20, k20])).toBe(2);
    expect(keySchemaVersion([k32])).toBe(3);
    expect(() => keySchemaVersion([k20, k32])).toThrow('Script keys');
    expect(() => keySchemaVersion([new Uint8Array(21)])).toThrow('Script keys');
  });
});
