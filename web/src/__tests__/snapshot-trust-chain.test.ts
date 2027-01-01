import { readFile } from 'node:fs/promises';
import { beforeAll, describe, expect, it, vi } from 'vitest';

const { requireSdkWasm } = vi.hoisted(() => ({ requireSdkWasm: vi.fn() }));
vi.mock('../sdk-bridge.js', () => ({ requireSdkWasm }));
import {
  MAINNET_976083_V4_DB_PROOF_PIN,
  PRODUCTION_ONIONPIR_DB_PROOF_PINS,
  PRODUCTION_ORAM_DB_PROOF_V2_PINS,
} from '../attest-pin.js';
import { extractSnpMeasurement } from '../bhtm-proof.js';
import type { DatabaseProofPin } from '../db-proof.js';
import { bytesToHex, sha256 } from '../hash.js';
import {
  DEFAULT_TRUST_CHAIN_MANIFEST_PATH,
  trustChainManifestPathForDatabase,
  verifyProductionTrustChain,
  type TrustChainManifest,
} from '../trust-chain-proof.js';
import { pinsForCatalog } from '../verification.js';
import type { DatabaseCatalog } from '../server-info.js';

const bhtmBase = '/proofs/trust-chain/snapshot_976083/bhtm';
const manifestPath = '/synthetic/trust-chain/snapshot_976083_v4_db0.json';
const syntheticDbEvidencePath = '/synthetic/trust-chain/build-evidence-v4.bin';
const syntheticDbEvidence = new TextEncoder().encode('synthetic-db-v4-evidence');

async function loadPublic(path: string): Promise<Uint8Array> {
  return new Uint8Array(
    await readFile(new URL(`../../public/${path.replace(/^\//, '')}`, import.meta.url)),
  );
}

async function buildFixture(): Promise<{
  pin: DatabaseProofPin;
  manifest: TrustChainManifest;
  loader: (path: string) => Promise<Uint8Array>;
}> {
  const bhtmFiles = {
    leafProof: `${bhtmBase}/height-976083.leaf-proof.json`,
    attestation: `${bhtmBase}/attestation.bin`,
    reportData: `${bhtmBase}/report-data.bin`,
    sevSnpReport: `${bhtmBase}/sev-snp-report.bin`,
    arkPem: `${bhtmBase}/ark.pem`,
    askPem: `${bhtmBase}/ask.pem`,
    vcekPem: `${bhtmBase}/vcek.pem`,
    stats: `${bhtmBase}/stats.json`,
    job: `${bhtmBase}/job.json`,
  } as const;
  const loaded = new Map<string, Uint8Array>();
  const ref = async (path: string) => {
    const bytes = await loadPublic(path);
    loaded.set(path, bytes);
    return { path, sha256: bytesToHex(sha256(bytes)), size: bytes.length };
  };
  const bhtmArtifacts: TrustChainManifest['bhtmProof']['artifacts'] = {};
  for (const [name, path] of Object.entries(bhtmFiles)) {
    bhtmArtifacts[name] = await ref(path);
  }
  loaded.set(syntheticDbEvidencePath, syntheticDbEvidence);
  const leaf = JSON.parse(new TextDecoder().decode(loaded.get(bhtmFiles.leafProof)!));
  const stats = JSON.parse(new TextDecoder().decode(loaded.get(bhtmFiles.stats)!));
  const report = loaded.get(bhtmFiles.sevSnpReport)!;

  const pin: DatabaseProofPin = {
    dbId: 0,
    buildKind: 'snapshot',
    fromHeight: 0,
    height: 976083,
    fromBlockHashHex: '00'.repeat(32),
    blockHashHex: leaf.block_hash_display,
    muhashHex: leaf.core_muhash_display,
    onionSuperRootHex: '33'.repeat(32),
    paramsHashHex: '44'.repeat(32),
    networkMagicHex: 'f9beb4d9',
    builderBinarySha256Hex: '55'.repeat(32),
    builderGitCommit: '8611f3fd774429b6fbe87073b46e365aea1d9152',
    proofVersion: 4,
  };
  const manifest: TrustChainManifest = {
    schemaVersion: 1,
    proofType: 'BitcoinPIR/database-authenticity/trust-chain/v1',
    id: 'synthetic-db-v4-snapshot-976083',
    anchor: {
      network: 'mainnet',
      dbId: pin.dbId,
      buildKind: pin.buildKind,
      fromHeight: pin.fromHeight,
      fromBlockHashHex: pin.fromBlockHashHex,
      height: pin.height,
      blockHashHex: pin.blockHashHex,
      muhashHex: pin.muhashHex,
      onionSuperRootHex: pin.onionSuperRootHex,
    },
    databaseProof: {
      builderBinarySha256Hex: pin.builderBinarySha256Hex,
      builderGitCommit: pin.builderGitCommit,
      paramsHashHex: pin.paramsHashHex,
      networkMagicHex: pin.networkMagicHex,
      artifacts: {
        buildEvidence: {
          path: syntheticDbEvidencePath,
          sha256: bytesToHex(sha256(syntheticDbEvidence)),
          size: syntheticDbEvidence.length,
        },
      },
    },
    bhtmProof: {
      amdProduct: 'Milan',
      chunk: stats.job_chunk,
      leafIndex: leaf.leaf_index,
      treeSize: leaf.tree_size,
      leafHashHex: leaf.leaf_hash,
      treeRootHex: leaf.tree_root,
      attestationVersion: stats.attestation_version,
      jobVersion: stats.job_schema_version,
      jobSha256Hex: stats.job_sha256,
      streamingUkiMeasurementHex: bytesToHex(extractSnpMeasurement(report)),
      reportDataDomain: stats.tee_report_data_domain,
      reportDataScheme: stats.tee_report_data_scheme,
      artifacts: bhtmArtifacts,
    },
  };
  const manifestBytes = new TextEncoder().encode(JSON.stringify(manifest));
  loaded.set(manifestPath, manifestBytes);
  return {
    pin,
    manifest,
    loader: async (path: string) => {
      const bytes = loaded.get(path);
      if (!bytes) throw new Error(`missing artifact ${path}`);
      return bytes;
    },
  };
}

describe('snapshot Bitcoin anchor (retained real Milan BHTM 976083 proof)', () => {
  beforeAll(async () => {
    const sdk = await import('pir-sdk-wasm');
    sdk.initSync({
      module: await readFile(
        new URL('../../../crates/sdk/wasm/pkg/pir_sdk_wasm_bg.wasm', import.meta.url),
      ),
    });
    requireSdkWasm.mockReturnValue(sdk);
  });

  it('verifies the 976083 leaf, report binding, AMD signature and Milan platform floor', async () => {
    const { pin, loader } = await buildFixture();
    const status = await verifyProductionTrustChain({
      manifestPath,
      artifactLoader: loader,
      expectedDbPin: pin,
    });
    expect(status.error).toBeUndefined();
    expect(status.mismatches).toEqual([]);
    expect(status.state).toBe('verified');
    expect(status.manifestPath).toBe(manifestPath);
    expect(status.verified?.leaf.height).toBe(976083);
    expect(status.verified?.leaf.coreMuhashDisplayHex).toBe(pin.muhashHex);
    expect(status.checks).toContainEqual({
      name: 'BHTM AMD VCEK/report signature verified',
      state: 'verified',
    });
  });

  it('verifies the published DB V4 976083 trust-chain manifest end to end with real AMD VCEK checks', async () => {
    const status = await verifyProductionTrustChain({
      manifestPath: DEFAULT_TRUST_CHAIN_MANIFEST_PATH,
      artifactLoader: loadPublic,
      expectedDbPin: MAINNET_976083_V4_DB_PROOF_PIN,
    });
    expect(status.error).toBeUndefined();
    expect(status.mismatches).toEqual([]);
    expect(status.state).toBe('verified');
    expect(status.manifestPath).toBe(DEFAULT_TRUST_CHAIN_MANIFEST_PATH);
    expect(status.verified?.leaf.height).toBe(976083);
    expect(status.verified?.leaf.coreMuhashDisplayHex).toBe(MAINNET_976083_V4_DB_PROOF_PIN.muhashHex);
    expect(status.checks).toContainEqual({
      name: 'BHTM AMD VCEK/report signature verified',
      state: 'verified',
    });
    expect(PRODUCTION_ONIONPIR_DB_PROOF_PINS).toHaveLength(1);
    expect(PRODUCTION_ORAM_DB_PROOF_V2_PINS).toHaveLength(1);
    expect(PRODUCTION_ONIONPIR_DB_PROOF_PINS[0]).toEqual(MAINNET_976083_V4_DB_PROOF_PIN);
    expect(PRODUCTION_ORAM_DB_PROOF_V2_PINS[0]).toEqual(MAINNET_976083_V4_DB_PROOF_PIN);
    expect(trustChainManifestPathForDatabase(MAINNET_976083_V4_DB_PROOF_PIN)).toBe(
      DEFAULT_TRUST_CHAIN_MANIFEST_PATH,
    );
    expect(trustChainManifestPathForDatabase({ ...MAINNET_976083_V4_DB_PROOF_PIN, proofVersion: 3 })).toBeUndefined();
    expect(trustChainManifestPathForDatabase({ ...MAINNET_976083_V4_DB_PROOF_PIN, dbId: 1 })).toBeUndefined();
    expect(trustChainManifestPathForDatabase({ ...MAINNET_976083_V4_DB_PROOF_PIN, buildKind: 'delta' })).toBeUndefined();
    expect(trustChainManifestPathForDatabase({ ...MAINNET_976083_V4_DB_PROOF_PIN, height: 976084 })).toBeUndefined();
  });

  it('rejects the published Milan proof when its manifest selects the historical Turin default', async () => {
    const raw = await loadPublic(DEFAULT_TRUST_CHAIN_MANIFEST_PATH);
    const manifest = JSON.parse(new TextDecoder().decode(raw)) as TrustChainManifest;
    delete manifest.bhtmProof.amdProduct;
    const altered = new TextEncoder().encode(JSON.stringify(manifest));
    const status = await verifyProductionTrustChain({
      manifestPath: DEFAULT_TRUST_CHAIN_MANIFEST_PATH,
      expectedDbPin: MAINNET_976083_V4_DB_PROOF_PIN,
      artifactLoader: (path) =>
        path === DEFAULT_TRUST_CHAIN_MANIFEST_PATH ? Promise.resolve(altered) : loadPublic(path),
    });
    expect(status.state).toBe('unverified');
    expect(status.checks).not.toContainEqual({
      name: 'BHTM AMD VCEK/report signature verified',
      state: 'verified',
    });
  });

  it('applies a pin to the DB V4 database of its db id only', async () => {
    const { pin } = await buildFixture();
    const entry = (dbId: number, schemaVersion?: number) =>
      ({ dbId, dbType: 0, schemaVersion }) as unknown as DatabaseCatalog['databases'][number];
    const ids = (pins: readonly { dbId: number; proofVersion?: number }[]) =>
      pins.map((candidate) => `${candidate.dbId}/v${candidate.proofVersion}`);
    const v4Only = { databases: [entry(0, 4)] } as DatabaseCatalog;
    expect(ids(pinsForCatalog([pin], v4Only))).toEqual(['0/v4']);
    for (const schemaVersion of [2, 3, 5, undefined]) {
      const catalog = { databases: [entry(0, schemaVersion), entry(1, 4)] } as DatabaseCatalog;
      expect(pinsForCatalog([pin], catalog)).toEqual([]);
    }
    for (const proofVersion of [2, 3, undefined]) {
      expect(pinsForCatalog([{ ...pin, proofVersion }], v4Only)).toEqual([]);
    }
    expect(pinsForCatalog([pin], { databases: [] })).toEqual([]);
    expect(pinsForCatalog([pin], null)).toEqual([pin]);
  });

  it('rejects the Milan proof when its manifest selects the historical Turin default', async () => {
    const { pin, manifest, loader } = await buildFixture();
    delete manifest.bhtmProof.amdProduct;
    const altered = new TextEncoder().encode(JSON.stringify(manifest));
    const status = await verifyProductionTrustChain({
      manifestPath,
      expectedDbPin: pin,
      artifactLoader: (path) => (path === manifestPath ? Promise.resolve(altered) : loader(path)),
    });
    expect(status.state).toBe('unverified');
    expect(status.checks).not.toContainEqual({
      name: 'BHTM AMD VCEK/report signature verified',
      state: 'verified',
    });
  });
});
