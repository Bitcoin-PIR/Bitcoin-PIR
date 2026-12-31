import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { extractSnpMeasurement } from '../bhtm-proof.js';
import type { DatabaseProofPin } from '../db-proof.js';
import { bytesToHex, sha256 } from '../hash.js';
import {
  trustChainPinFromManifest,
  verifyProductionTrustChain,
  type TrustChainManifest,
} from '../trust-chain-proof.js';

const bhtmBase = '/proofs/trust-chain/snapshot_976083/bhtm';
const manifestPath = '/synthetic/trust-chain/snapshot_976083_v4_db0.json';
const syntheticDbEvidencePath = '/synthetic/trust-chain/build-evidence-v4.bin';
const syntheticDbEvidence = new TextEncoder().encode('synthetic-db-v4-evidence');
const publicRoot = new URL('../../public/', import.meta.url);

async function loadPublic(path: string): Promise<Uint8Array> {
  const clean = path.startsWith('/') ? path.slice(1) : path;
  return new Uint8Array(await readFile(new URL(clean, publicRoot)));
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
  loaded.set(manifestPath, new TextEncoder().encode(JSON.stringify(manifest)));
  return {
    pin,
    manifest,
    loader: async (path) => {
      const bytes = loaded.get(path);
      if (!bytes) throw new Error(`missing artifact ${path}`);
      return bytes;
    },
  };
}

function withManifest(
  manifest: unknown,
  baseLoader: (path: string) => Promise<Uint8Array>,
): (path: string) => Promise<Uint8Array> {
  const bytes = new TextEncoder().encode(JSON.stringify(manifest));
  return async (path) => (path === manifestPath ? bytes : baseLoader(path));
}

describe('database trust-chain proof (DB V4)', () => {
  it('verifies the snapshot manifest and retained BHTM artifacts', async () => {
    const { pin, loader } = await buildFixture();
    const status = await verifyProductionTrustChain({
      manifestPath,
      artifactLoader: loader,
      expectedDbPin: pin,
      verifyAmdSignature: false,
    });

    expect(status.error).toBeUndefined();
    expect(status.mismatches).toEqual([]);
    expect(status.state).toBe('verified');
    expect(status.manifestPath).toBe(manifestPath);
    expect(status.verified?.leaf.height).toBe(976083);
    expect(status.verified?.leaf.leafIndex).toBe(21162);
    expect(status.verified?.leaf.blockHashDisplayHex).toBe(pin.blockHashHex);
    expect(status.verified?.leaf.coreMuhashDisplayHex).toBe(pin.muhashHex);
    expect(status.verified?.attestation.treeRootHex).toBe(
      'e9850aaa9df7bfc31a85822fc359e73c75523143a391fe5f38e2d1c0e117bfe8',
    );
    expect(status.checks).toContainEqual({ name: 'DB anchor matches BHTM leaf', state: 'verified' });
  });

  it('reports unverified when manifest and BHTM leaf disagree', async () => {
    const { pin, manifest, loader } = await buildFixture();
    manifest.anchor.muhashHex = '00' + manifest.anchor.muhashHex.slice(2);

    const status = await verifyProductionTrustChain({
      manifestPath,
      expectedDbPin: pin,
      verifyAmdSignature: false,
      artifactLoader: withManifest(manifest, loader),
    });

    expect(status.state).toBe('unverified');
    expect(status.verified).toBeUndefined();
    expect(status.mismatches.some((m) => m.includes('BHTM leaf Core MuHash'))).toBe(true);
    expect(status.mismatches.some((m) => m.includes('manifest DB pin'))).toBe(true);
  });

  it('reports unverified when the manifest block hash disagrees with its BHTM leaf', async () => {
    const { manifest, loader } = await buildFixture();
    manifest.anchor.blockHashHex = `${manifest.anchor.blockHashHex.slice(0, -1)}0`;

    const status = await verifyProductionTrustChain({
      manifestPath,
      verifyAmdSignature: false,
      artifactLoader: withManifest(manifest, loader),
    });

    expect(status.state).toBe('unverified');
    expect(status.verified).toBeUndefined();
    expect(status.mismatches.some((m) => m.includes('BHTM leaf block hash'))).toBe(true);
  });

  it('directly verifies the live proof against the manifest', async () => {
    for (const field of ['blockHashHex', 'muhashHex', 'onionSuperRootHex'] as const) {
      const { manifest, loader } = await buildFixture();
      const liveProof = trustChainPinFromManifest(manifest);
      liveProof[field] = `${liveProof[field].slice(0, -1)}0`;

      const status = await verifyProductionTrustChain({
        manifestPath,
        artifactLoader: loader,
        liveDatabaseProof: liveProof,
        verifyAmdSignature: false,
      });

      expect(status.state).toBe('unverified');
      expect(status.mismatches.some((m) => m.includes(`live DB proof vs manifest: ${field}`))).toBe(true);
      expect(status.checks.some((check) => (
        check.name === 'live DB proof matches manifest anchors and roots'
        && check.state === 'unverified'
      ))).toBe(true);
    }
  });

  it('binds a live proof that matches the pin to the manifest', async () => {
    const { pin, loader } = await buildFixture();
    const status = await verifyProductionTrustChain({
      manifestPath,
      artifactLoader: loader,
      expectedDbPin: pin,
      liveDatabaseProof: { ...pin },
      verifyAmdSignature: false,
    });

    expect(status.state).toBe('verified');
    expect(status.mismatches).toEqual([]);
    expect(status.checks).toContainEqual({
      name: 'live DB proof matches manifest anchors and roots',
      state: 'verified',
    });
    expect(status.checks).toContainEqual({
      name: 'live DB proof matches pin',
      state: 'verified',
    });
  });

  it('reports unverified when the live proof matches the manifest but not the pin', async () => {
    const { pin, loader } = await buildFixture();
    const status = await verifyProductionTrustChain({
      manifestPath,
      artifactLoader: loader,
      expectedDbPin: pin,
      liveDatabaseProof: { ...pin, builderGitCommit: '00'.repeat(20) },
      verifyAmdSignature: false,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('live DB proof: builderGitCommit'))).toBe(true);
  });

  it('binds the published job bytes to the attested job hash', async () => {
    const { manifest, loader } = await buildFixture();
    const jobRef = manifest.bhtmProof.artifacts.job;
    const job = JSON.parse(new TextDecoder().decode(await loader(jobRef.path)));
    job.chain = 'testnet';
    const mutatedJob = new TextEncoder().encode(JSON.stringify(job));
    jobRef.size = mutatedJob.length;
    jobRef.sha256 = createHash('sha256').update(mutatedJob).digest('hex');
    const loadManifest = withManifest(manifest, loader);

    const status = await verifyProductionTrustChain({
      manifestPath,
      artifactLoader: async (path) => (path === jobRef.path ? mutatedJob : loadManifest(path)),
      verifyAmdSignature: false,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('BHTM job artifact sha256'))).toBe(true);
    expect(status.mismatches.some((m) => m.includes('BHTM job chain'))).toBe(true);
  });

  it('rejects a tampered artifact before reading it', async () => {
    const { manifest, loader } = await buildFixture();
    const leafRef = manifest.bhtmProof.artifacts.leafProof;
    const tampered = (await loader(leafRef.path)).slice();
    tampered[tampered.length - 2] ^= 1;

    const status = await verifyProductionTrustChain({
      manifestPath,
      artifactLoader: async (path) => (path === leafRef.path ? tampered : loader(path)),
      verifyAmdSignature: false,
    });

    expect(status.state).toBe('unverified');
    expect(status.error).toContain('leafProof: artifact sha256 mismatch');
  });

  it('rejects every build kind but snapshot', async () => {
    for (const buildKind of ['delta', 'unknown']) {
      const { manifest, loader } = await buildFixture();
      manifest.anchor.buildKind = buildKind;

      const status = await verifyProductionTrustChain({
        manifestPath,
        artifactLoader: withManifest(manifest, loader),
        verifyAmdSignature: false,
      });

      expect(status.state).toBe('unverified');
      expect(status.verified).toBeUndefined();
      expect(status.error).toContain(`unsupported trust-chain buildKind ${buildKind}`);
    }
  });
});
