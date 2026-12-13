import { readFile } from 'node:fs/promises';
import { beforeAll, describe, expect, it, vi } from 'vitest';

const { requireSdkWasm } = vi.hoisted(() => ({ requireSdkWasm: vi.fn() }));
vi.mock('../sdk-bridge.js', () => ({ requireSdkWasm }));
import {
  PRODUCTION_ONION_DB_PROOF_V2_PINS,
  PRODUCTION_ONIONPIR_DB_PROOF_PINS,
  PRODUCTION_ORAM_DB_PROOF_V2_PINS,
} from '../attest-pin.js';
import { trustChainManifestPathForDatabase, verifyProductionTrustChain } from '../trust-chain-proof.js';
import { pinsForCatalog } from '../verification.js';
import type { DatabaseCatalog } from '../server-info.js';

// Every host serves one database: the DB V3 snapshot as db 0.
const pin = PRODUCTION_ORAM_DB_PROOF_V2_PINS[0];
const manifestPath = '/proofs/trust-chain/snapshot_976083_v3_db0.json';
async function load(path: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL(`../../public/${path.replace(/^\//, '')}`, import.meta.url)));
}

describe('published snapshot Bitcoin anchor', () => {
  beforeAll(async () => {
    const sdk = await import('pir-sdk-wasm');
    sdk.initSync({ module: await readFile(new URL('../../../crates/sdk/wasm/pkg/pir_sdk_wasm_bg.wasm', import.meta.url)) });
    requireSdkWasm.mockReturnValue(sdk);
  });

  it('verifies the 976083 leaf, report binding, AMD signature and Milan platform floor', async () => {
    expect(trustChainManifestPathForDatabase(pin)).toBe(manifestPath);
    const status = await verifyProductionTrustChain({ manifestPath, artifactLoader: load, expectedDbPin: pin });
    expect(status.error).toBeUndefined();
    expect(status.mismatches).toEqual([]);
    expect(status.state).toBe('verified');
    expect(status.manifestPath).toBe(manifestPath);
    expect(status.verified?.leaf.height).toBe(976083);
    expect(status.verified?.leaf.coreMuhashDisplayHex).toBe(pin.muhashHex);
    expect(status.checks).toContainEqual({ name: 'BHTM AMD VCEK/report signature verified', state: 'verified' });
  });

  it('pins one database for every backend: the DB V3 snapshot as db 0', async () => {
    for (const pins of [
      PRODUCTION_ONION_DB_PROOF_V2_PINS,
      PRODUCTION_ONIONPIR_DB_PROOF_PINS,
      PRODUCTION_ORAM_DB_PROOF_V2_PINS,
    ]) {
      expect(pins).toEqual([pin]);
    }
    expect([pin.dbId, pin.proofVersion]).toEqual([0, 3]);
    // The manifest is this snapshot's: no other proof version, db id or height.
    expect(trustChainManifestPathForDatabase({ ...pin, proofVersion: 2 })).toBeUndefined();
    expect(trustChainManifestPathForDatabase({ ...pin, height: pin.height + 1 })).toBeUndefined();
    expect(trustChainManifestPathForDatabase({ ...pin, dbId: 1 })).toBeUndefined();
  });

  it('applies a pin to the DB V3 database of its db id only', () => {
    const entry = (dbId: number, schemaVersion?: number) =>
      ({ dbId, dbType: 0, schemaVersion }) as unknown as DatabaseCatalog['databases'][number];
    const ids = (pins: readonly { dbId: number; proofVersion?: number }[]) =>
      pins.map(candidate => `${candidate.dbId}/v${candidate.proofVersion}`);
    const v3Only = { databases: [entry(0, 3)] } as DatabaseCatalog;
    expect(ids(pinsForCatalog(PRODUCTION_ONIONPIR_DB_PROOF_PINS, v3Only))).toEqual(['0/v3']);
    // A server that lists db 0 in another schema (or without one), or the
    // snapshot under another id, has no pinned database: nothing there is
    // verified.
    for (const schemaVersion of [2, 4, undefined]) {
      const catalog = { databases: [entry(0, schemaVersion), entry(1, 3)] } as DatabaseCatalog;
      expect(pinsForCatalog(PRODUCTION_ONIONPIR_DB_PROOF_PINS, catalog)).toEqual([]);
    }
    // A pin of another proof version applies to no database.
    for (const proofVersion of [2, undefined]) {
      expect(pinsForCatalog([{ ...pin, proofVersion }], v3Only)).toEqual([]);
    }
    expect(pinsForCatalog(PRODUCTION_ONIONPIR_DB_PROOF_PINS, { databases: [] })).toEqual([]);
    // Without a catalog, every pin.
    expect(pinsForCatalog(PRODUCTION_ONIONPIR_DB_PROOF_PINS, null)).toEqual([pin]);
  });

  it('rejects the Milan proof when its manifest selects the historical Turin default', async () => {
    const manifest = JSON.parse(new TextDecoder().decode(await load(manifestPath)));
    delete manifest.bhtmProof.amdProduct;
    const status = await verifyProductionTrustChain({ manifestPath, expectedDbPin: pin,
      artifactLoader: path => path === manifestPath
        ? Promise.resolve(new TextEncoder().encode(JSON.stringify(manifest))) : load(path) });
    expect(status.state).toBe('unverified');
    expect(status.checks).not.toContainEqual({ name: 'BHTM AMD VCEK/report signature verified', state: 'verified' });
  });
});
