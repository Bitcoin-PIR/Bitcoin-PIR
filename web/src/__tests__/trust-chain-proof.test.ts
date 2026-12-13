import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { PRODUCTION_ONION_DB_PROOF_V2_PINS } from '../attest-pin.js';
import {
  DEFAULT_TRUST_CHAIN_MANIFEST_PATH,
  trustChainPinFromManifest,
  verifyProductionTrustChain,
} from '../trust-chain-proof.js';

const PIN = PRODUCTION_ONION_DB_PROOF_V2_PINS[0];
const publicRoot = new URL('../../public/', import.meta.url);

async function publicArtifactLoader(path: string): Promise<Uint8Array> {
  const clean = path.startsWith('/') ? path.slice(1) : path;
  return new Uint8Array(await readFile(new URL(clean, publicRoot)));
}

async function publishedManifest(): Promise<any> {
  return JSON.parse(
    new TextDecoder().decode(await publicArtifactLoader(DEFAULT_TRUST_CHAIN_MANIFEST_PATH)),
  );
}

/** A loader that serves `manifest` in place of the published one. */
function withManifest(manifest: unknown): (path: string) => Promise<Uint8Array> {
  const bytes = new TextEncoder().encode(JSON.stringify(manifest));
  return async (path) => (
    path === DEFAULT_TRUST_CHAIN_MANIFEST_PATH ? bytes : publicArtifactLoader(path)
  );
}

// The AMD signature of the published report is checked in
// snapshot-trust-chain.test.ts; these cases cover the bindings around it.
describe('database trust-chain proof', () => {
  it('verifies the published snapshot manifest and artifacts by default', async () => {
    const status = await verifyProductionTrustChain({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: PIN,
      verifyAmdSignature: false,
    });

    expect(status.error).toBeUndefined();
    expect(status.mismatches).toEqual([]);
    expect(status.state).toBe('verified');
    expect(status.manifestPath).toBe(DEFAULT_TRUST_CHAIN_MANIFEST_PATH);
    expect(status.verified?.leaf.height).toBe(976083);
    expect(status.verified?.leaf.leafIndex).toBe(21162);
    expect(status.verified?.leaf.blockHashDisplayHex).toBe(PIN.blockHashHex);
    expect(status.verified?.leaf.coreMuhashDisplayHex).toBe(PIN.muhashHex);
    expect(status.verified?.attestation.treeRootHex).toBe(
      'e9850aaa9df7bfc31a85822fc359e73c75523143a391fe5f38e2d1c0e117bfe8',
    );
    expect(status.checks).toContainEqual({ name: 'DB anchor matches BHTM leaf', state: 'verified' });
  });

  it('reports unverified when manifest and BHTM leaf disagree', async () => {
    const manifest = await publishedManifest();
    manifest.anchor.muhashHex = '00' + manifest.anchor.muhashHex.slice(2);

    const status = await verifyProductionTrustChain({
      expectedDbPin: PIN,
      verifyAmdSignature: false,
      artifactLoader: withManifest(manifest),
    });

    expect(status.state).toBe('unverified');
    expect(status.verified).toBeUndefined();
    expect(status.mismatches.some((m) => m.includes('BHTM leaf Core MuHash'))).toBe(true);
    expect(status.mismatches.some((m) => m.includes('manifest DB pin'))).toBe(true);
  });

  it('reports unverified when the manifest block hash disagrees with its BHTM leaf', async () => {
    const manifest = await publishedManifest();
    manifest.anchor.blockHashHex = `${manifest.anchor.blockHashHex.slice(0, -1)}0`;

    const status = await verifyProductionTrustChain({
      verifyAmdSignature: false,
      artifactLoader: withManifest(manifest),
    });

    expect(status.state).toBe('unverified');
    expect(status.verified).toBeUndefined();
    expect(status.mismatches.some((m) => m.includes('BHTM leaf block hash'))).toBe(true);
  });

  it('directly verifies the live proof against the manifest', async () => {
    for (const field of ['blockHashHex', 'muhashHex', 'bucketSuperRootHex', 'onionSuperRootHex'] as const) {
      const liveProof = trustChainPinFromManifest(await publishedManifest());
      liveProof[field] = `${liveProof[field].slice(0, -1)}0`;

      const status = await verifyProductionTrustChain({
        artifactLoader: publicArtifactLoader,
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
    const status = await verifyProductionTrustChain({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: PIN,
      liveDatabaseProof: { ...PIN },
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
    const status = await verifyProductionTrustChain({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: PIN,
      // The Bitcoin endpoints and roots of the manifest, built by another builder.
      liveDatabaseProof: { ...PIN, builderGitCommit: '00'.repeat(20) },
      verifyAmdSignature: false,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('live DB proof: builderGitCommit'))).toBe(true);
  });

  it('binds the published job bytes to the attested job hash', async () => {
    const manifest = await publishedManifest();
    const jobRef = manifest.bhtmProof.artifacts.job;
    const job = JSON.parse(new TextDecoder().decode(await publicArtifactLoader(jobRef.path)));
    job.chain = 'testnet';
    const mutatedJob = new TextEncoder().encode(JSON.stringify(job));
    jobRef.size = mutatedJob.length;
    jobRef.sha256 = createHash('sha256').update(mutatedJob).digest('hex');
    const loadManifest = withManifest(manifest);

    const status = await verifyProductionTrustChain({
      artifactLoader: async (path) => (path === jobRef.path ? mutatedJob : loadManifest(path)),
      verifyAmdSignature: false,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('BHTM job artifact sha256'))).toBe(true);
    expect(status.mismatches.some((m) => m.includes('BHTM job chain'))).toBe(true);
  });

  it('rejects a tampered artifact before reading it', async () => {
    const manifest = await publishedManifest();
    const leafRef = manifest.bhtmProof.artifacts.leafProof;
    const tampered = (await publicArtifactLoader(leafRef.path)).slice();
    tampered[tampered.length - 2] ^= 1;

    const status = await verifyProductionTrustChain({
      artifactLoader: async (path) => (path === leafRef.path ? tampered : publicArtifactLoader(path)),
      verifyAmdSignature: false,
    });

    expect(status.state).toBe('unverified');
    expect(status.error).toContain('leafProof: artifact sha256 mismatch');
  });

  it('rejects every build kind but snapshot', async () => {
    // A delta manifest would need its starting state proved too; nothing
    // here does that, so it must not pass on its tip alone.
    for (const buildKind of ['delta', 'unknown']) {
      const manifest = await publishedManifest();
      manifest.anchor.buildKind = buildKind;

      const status = await verifyProductionTrustChain({
        artifactLoader: withManifest(manifest),
        verifyAmdSignature: false,
      });

      expect(status.state).toBe('unverified');
      expect(status.verified).toBeUndefined();
      expect(status.error).toContain(`unsupported trust-chain buildKind ${buildKind}`);
    }
  });
});
