import { readFile } from 'node:fs/promises';
import { beforeAll, describe, expect, it, vi } from 'vitest';

const { requireSdkWasm } = vi.hoisted(() => ({
  requireSdkWasm: vi.fn(),
}));

vi.mock('../sdk-bridge.js', () => ({ requireSdkWasm }));
import { PRODUCTION_ORAM_DB_PROOF_V2_PINS } from '../attest-pin.js';
import { HISTORICAL_ORAM_DELTA_PIN } from './fixtures/oram-delta-pin.js';
import type { VerifiedDatabaseProof } from '../db-proof.js';
import { bytesToHex, sha256 } from '../hash.js';
import {
  attestedRootBindsManifest,
  DB1_ORAM_SOURCE_PROOF_MANIFEST_PATH,
  DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
  oramOnlyManifestRootHex,
  oramSourceProofManifestPathForDbId,
  paramsHashV2ForAttestedBuildEvidence,
  paramsHashV3ForAttestedBuildEvidence,
  parseAttestedBuildEvidence,
  parseDirectOramManifestBinding,
  reportDataForBuildEvidence,
  verifyOramSourceProof,
  type AttestedBuildEvidence,
  type OramSourceLiveRuntime,
  type OramSourceProofManifest,
} from '../oram-source-proof.js';

const publicRoot = new URL('../../public/', import.meta.url);
const SERVER_MANIFEST_ROOT =
  '2aadf73fe60032881ccd286426638e9caf8ba1061f63401a6b63589326f9f26c';
const DB1_SERVER_MANIFEST_ROOT =
  '047a5b6713bf0df29d9de308fb47ff757243e365a9818cf746f399bea457d00c';
const DB0_PIN = PRODUCTION_ORAM_DB_PROOF_V2_PINS.find((pin) => pin.dbId === 0)!;
const DB1_PIN = HISTORICAL_ORAM_DELTA_PIN;
const LIVE_DB0_PROOF: VerifiedDatabaseProof = {
  ...DB0_PIN,
  manifestRootHex: SERVER_MANIFEST_ROOT,
};
const LIVE_DB1_PROOF: VerifiedDatabaseProof = {
  ...DB1_PIN,
  manifestRootHex: DB1_SERVER_MANIFEST_ROOT,
};
const LIVE_DB0_RUNTIME: OramSourceLiveRuntime = {
  state: 'verified-vcek',
  sevStatus: 'reportDataMatch',
  vcekChain: 'pass',
  pinStatus: 'match',
  manifestRootHex: SERVER_MANIFEST_ROOT,
};
const LIVE_DB1_RUNTIME: OramSourceLiveRuntime = {
  ...LIVE_DB0_RUNTIME,
  manifestRootHex: DB1_SERVER_MANIFEST_ROOT,
};

async function publicArtifactLoader(path: string): Promise<Uint8Array> {
  const clean = path.startsWith('/') ? path.slice(1) : path;
  return new Uint8Array(await readFile(new URL(clean, publicRoot)));
}

async function readCurrentManifest(
  manifestPath = DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
): Promise<OramSourceProofManifest> {
  return JSON.parse(
    new TextDecoder().decode(
      await publicArtifactLoader(manifestPath),
    ),
  ) as OramSourceProofManifest;
}

async function readBase64Fixture(name: string): Promise<Uint8Array> {
  const encoded = await readFile(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
  return new Uint8Array(Buffer.from(encoded.trim(), 'base64'));
}

describe('ORAM-only manifest root', () => {
  it('matches pir_core::attest::oram_only_manifest_root', () => {
    // Same fixed vector as the Rust test in crates/protocol/core/src/attest.rs.
    expect(oramOnlyManifestRootHex('11'.repeat(32))).toBe(
      'a0df7f2f77a5fe1ec7e5769b02d69774d6c56088b24df0911417262fa2ce29ab',
    );
  });

  it('binds a manifest through the root itself or its ORAM-only form only', () => {
    const root = '22'.repeat(32);
    expect(attestedRootBindsManifest(root, root)).toBe(true);
    expect(attestedRootBindsManifest(oramOnlyManifestRootHex(root).toUpperCase(), root)).toBe(true);
    expect(attestedRootBindsManifest(oramOnlyManifestRootHex('33'.repeat(32)), root)).toBe(false);
    expect(attestedRootBindsManifest('0'.repeat(64), root)).toBe(false);
    expect(attestedRootBindsManifest('', '')).toBe(false);
  });
});

describe('DB V3 build params hash', () => {
  // Shared with `pir-db-attest` and `vendor/rootbundle/tests/golden_vectors.rs`.
  // DPF and Onion bin counts differ so the two pairs cannot be swapped unnoticed.
  const evidence = (onionEntrySize: number) => ({
    version: 3,
    indexBinsPerTable: 565_684,
    chunkBinsPerTable: 1_064_454,
    onionEntrySize,
    onionLayoutV2: {
      totalPackedEntries: 964_962,
      indexBinsPerTable: 10_452,
      chunkBinsPerTable: 38_572,
    },
  }) as AttestedBuildEvidence;

  it('matches the Rust golden and binds every Onion dimension', () => {
    const base = evidence(3_328);
    const hash = paramsHashV3ForAttestedBuildEvidence(base);
    expect(hash).toBe('487b37b74690ab4310b1fafc5331fadd45097f18ef35dbac5d4130890b34eab0');
    expect(paramsHashV3ForAttestedBuildEvidence(evidence(7_680))).toBe(
      '9d7955eaad3a85531529665e8101c4839ca3c93eb0627029211a94de8ea8b301',
    );
    for (const key of ['totalPackedEntries', 'indexBinsPerTable', 'chunkBinsPerTable'] as const) {
      const onionLayoutV2 = { ...base.onionLayoutV2!, [key]: base.onionLayoutV2![key] + 1 };
      expect(paramsHashV3ForAttestedBuildEvidence({ ...base, onionLayoutV2 })).not.toBe(hash);
    }
  });
});

describe('ORAM source input binding', () => {
  beforeAll(async () => {
    const sdk = await import('pir-sdk-wasm');
    const wasm = await readFile(
      new URL('../../../crates/sdk/wasm/pkg/pir_sdk_wasm_bg.wasm', import.meta.url),
    );
    sdk.initSync({ module: wasm });
    requireSdkWasm.mockReturnValue(sdk);
  });

  it.each([
    {
      dbId: 0,
      manifestPath: DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
      pin: DB0_PIN,
      liveProof: LIVE_DB0_PROOF,
      liveRuntime: LIVE_DB0_RUNTIME,
      buildKind: 'snapshot',
      fromHeight: 0,
      evidenceVersion: 3,
      directInputs: {
        index_sha256: '2d5c1ded9e8c69b614714046fd6faa3105404cb21eeea1599c083b1d4eff6409',
        index_records: '54772028',
        chunk_sha256: 'e07e58cb51b94d2a3f271fbc1ebd20255663071507bb8f963cdb81dd2948d80f',
        chunk_records: '82390629',
        index_seed: '8030603977422561841',
      },
    },
    {
      dbId: 1,
      manifestPath: DB1_ORAM_SOURCE_PROOF_MANIFEST_PATH,
      pin: DB1_PIN,
      liveProof: LIVE_DB1_PROOF,
      liveRuntime: LIVE_DB1_RUNTIME,
      buildKind: 'delta',
      fromHeight: 940611,
      evidenceVersion: 2,
      directInputs: {
        index_sha256: 'e06fc3dedf30096124888acef3024f21a9c049d59fd8c7d518aaf8a58ac6aa16',
        index_records: '5034692',
        chunk_sha256: '536acb605396056118c7c0836988f369c5abbfc3f7e90732ad93e819d5188e0a',
        chunk_records: '8505771',
        index_seed: '8030603977422561841',
      },
    },
  ])('verifies the published BuildEvidence against live db$dbId and measured runtime', async ({
    dbId,
    manifestPath,
    pin,
    liveProof,
    liveRuntime,
    buildKind,
    fromHeight,
    evidenceVersion,
    directInputs,
  }) => {
    expect(oramSourceProofManifestPathForDbId(dbId)).toBe(manifestPath);
    const status = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: pin,
      liveDatabaseProof: liveProof,
      liveRuntime,
    });

    expect(status.state).toBe('verified');
    expect(status.mismatches).toEqual([]);
    expect(status.verified?.buildEvidence.version).toBe(evidenceVersion);
    expect(status.verified?.buildEvidence.evidenceMode).toBe('full-build');
    expect(status.verified?.buildEvidence.buildKind).toBe(buildKind);
    expect(status.verified?.buildEvidence.fromAnchor.height).toBe(fromHeight);
    expect(status.verified?.buildEvidence.anchor.height).toBe(pin.height);
    expect(status.verified?.buildEvidence.builderGitCommit).toBe(
      pin.builderGitCommit,
    );
    expect(status.verified?.directInputs).toMatchObject(directInputs);
  });

  it('maps only published ORAM source-proof database IDs', async () => {
    expect(DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH).toBe('/proofs/oram-source/current.json');
    expect(DB1_ORAM_SOURCE_PROOF_MANIFEST_PATH).toBe('/proofs/oram-source/current-db1.json');
    expect(() => oramSourceProofManifestPathForDbId(2)).toThrow(
      'unsupported ORAM source-proof db_id 2',
    );
    const status = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: { ...DB1_PIN, dbId: 2 },
      liveDatabaseProof: { ...LIVE_DB1_PROOF, dbId: 2 },
      liveRuntime: LIVE_DB1_RUNTIME,
    });
    expect(status.state).toBe('unverified');
    expect(status.error).toContain('unsupported ORAM source-proof db_id 2');
  });

  it('rejects the published db0 source bundle when the selected live database is db1', async () => {
    const status = await verifyOramSourceProof({
      manifestPath: DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
      artifactLoader: publicArtifactLoader,
      expectedDbPin: DB1_PIN,
      liveDatabaseProof: LIVE_DB1_PROOF,
      liveRuntime: LIVE_DB1_RUNTIME,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('attested DB pin'))).toBe(true);
    expect(status.mismatches.some((m) => m.includes('live ORAM DB proof'))).toBe(true);
  });

  it.each([
    ['builder commit', { builderGitCommit: '0'.repeat(40) }],
    ['builder binary', { builderBinarySha256Hex: '0'.repeat(64) }],
  ])('rejects a wrong production %s pin', async (_name, mutation) => {
    const status = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: { ...DB0_PIN, ...mutation },
      liveDatabaseProof: LIVE_DB0_PROOF,
      liveRuntime: LIVE_DB0_RUNTIME,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('attested DB pin'))).toBe(true);
  });

  it('rejects a substituted Direct ORAM input hash even when current.json is changed with it', async () => {
    const manifest = await readCurrentManifest();
    const ref = manifest.attestedBuilder.artifacts.serverDbManifest;
    const original = new TextDecoder().decode(await publicArtifactLoader(ref.path));
    const substituted = new TextEncoder().encode(
      original.replace(
        '2d5c1ded9e8c69b614714046fd6faa3105404cb21eeea1599c083b1d4eff6409',
        '1'.repeat(64),
      ),
    );
    ref.sha256 = bytesToHex(sha256(substituted));
    ref.size = substituted.length;
    const outer = new TextEncoder().encode(JSON.stringify(manifest));

    const status = await verifyOramSourceProof({
      artifactLoader: async (path) => {
        if (path === DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH) return outer;
        if (path === ref.path) return substituted;
        return publicArtifactLoader(path);
      },
      expectedDbPin: DB0_PIN,
      liveDatabaseProof: LIVE_DB0_PROOF,
      liveRuntime: LIVE_DB0_RUNTIME,
    });

    expect(status.state).toBe('unverified');
    expect(
      status.mismatches.some((m) => m.includes('attested server DB manifest bytes sha256')),
    ).toBe(true);
  });

  it('rejects a DB V2 Direct ORAM table under BuildEvidence V3', async () => {
    const manifest = await readCurrentManifest();
    const ref = manifest.attestedBuilder.artifacts.serverDbManifest;
    const original = new TextDecoder().decode(await publicArtifactLoader(ref.path));
    // The published records, described as 25-byte DB V2 INDEX records.
    const v2Table = original
      .replace('[direct_oram]\nversion = 2\nscript_hash_len = 32', '[direct_oram]\nversion = 1')
      .replace('index_bytes = 2026565036', 'index_bytes = 1369300700');
    expect(v2Table).not.toBe(original);
    expect(parseDirectOramManifestBinding(v2Table).script_hash_len).toBeUndefined();
    const substituted = new TextEncoder().encode(v2Table);
    ref.sha256 = bytesToHex(sha256(substituted));
    ref.size = substituted.length;
    const outer = new TextEncoder().encode(JSON.stringify(manifest));

    const status = await verifyOramSourceProof({
      artifactLoader: async (path) => {
        if (path === DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH) return outer;
        if (path === ref.path) return substituted;
        return publicArtifactLoader(path);
      },
      expectedDbPin: DB0_PIN,
      liveDatabaseProof: LIVE_DB0_PROOF,
      liveRuntime: LIVE_DB0_RUNTIME,
    });

    expect(status.state).toBe('unverified');
    expect(
      status.mismatches.some((m) =>
        m.includes('BuildEvidence v3 requires [direct_oram] script_hash_len 32, got 20'),
      ),
    ).toBe(true);
  });

  it('rejects changed SNP REPORT_DATA', async () => {
    const manifest = await readCurrentManifest();
    const ref = manifest.attestedBuilder.artifacts.sevSnpReport;
    const report = (await publicArtifactLoader(ref.path)).slice();
    report[80] ^= 1;
    ref.sha256 = bytesToHex(sha256(report));
    const outer = new TextEncoder().encode(JSON.stringify(manifest));

    const status = await verifyOramSourceProof({
      artifactLoader: async (path) => {
        if (path === DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH) return outer;
        if (path === ref.path) return report;
        return publicArtifactLoader(path);
      },
      expectedDbPin: DB0_PIN,
      liveDatabaseProof: LIVE_DB0_PROOF,
      liveRuntime: LIVE_DB0_RUNTIME,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('BuildEvidence-derived REPORT_DATA'))).toBe(true);
  });

  it('rejects a live DB proof or runtime bound to another manifest root', async () => {
    const wrongRoot = '0'.repeat(64);
    const dbStatus = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: DB0_PIN,
      liveDatabaseProof: { ...LIVE_DB0_PROOF, manifestRootHex: wrongRoot },
      liveRuntime: LIVE_DB0_RUNTIME,
    });
    expect(dbStatus.state).toBe('unverified');
    expect(dbStatus.mismatches.some((m) => m.includes('live ORAM DB proof: manifestRootHex'))).toBe(true);

    const runtimeStatus = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: DB0_PIN,
      liveDatabaseProof: LIVE_DB0_PROOF,
      liveRuntime: { ...LIVE_DB0_RUNTIME, manifestRootHex: wrongRoot },
    });
    expect(runtimeStatus.state).toBe('unverified');
    expect(runtimeStatus.mismatches.some((m) => m.includes('live runtime manifest root'))).toBe(true);
  });

  it('requires the live AMD-verified, production-pinned runtime context', async () => {
    const status = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: DB0_PIN,
      liveDatabaseProof: LIVE_DB0_PROOF,
      liveRuntime: { ...LIVE_DB0_RUNTIME, state: 'verified', pinStatus: 'no-pin' },
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches.some((m) => m.includes('attestation state'))).toBe(true);
    expect(status.mismatches.some((m) => m.includes('production pin'))).toBe(true);
  });

  it('requires all three live trust inputs', async () => {
    const status = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
    });

    expect(status.state).toBe('unverified');
    expect(status.mismatches).toContain(
      'expectedDbPin is required before an ORAM source proof can be trusted',
    );
    expect(status.mismatches).toContain(
      'liveDatabaseProof is required before an ORAM source proof can be trusted',
    );
    expect(status.mismatches).toContain(
      'liveRuntime is required before an ORAM source proof can be trusted',
    );
  });

  it('recomputes the production V3 REPORT_DATA and typed build params', async () => {
    const manifest = await readCurrentManifest();
    const evidence = await publicArtifactLoader(
      manifest.attestedBuilder.artifacts.buildEvidence.path,
    );
    const report = await publicArtifactLoader(
      manifest.attestedBuilder.artifacts.sevSnpReport.path,
    );
    const parsed = parseAttestedBuildEvidence(evidence);

    expect(parsed.version).toBe(3);
    expect(parsed.snapshotBytesDecimal).toBe('9314184426');
    expect(parsed.anchor.height).toBe(976083);
    expect(parsed.serverDbManifestSha256Hex).toBe(SERVER_MANIFEST_ROOT);
    expect(paramsHashV3ForAttestedBuildEvidence(parsed)).toBe(parsed.paramsHashHex);
    expect(bytesToHex(reportDataForBuildEvidence(evidence))).toBe(
      bytesToHex(report.slice(80, 144)),
    );
    expect(() => parseAttestedBuildEvidence(evidence.slice(0, -1))).toThrow('truncated');
    expect(() => parseAttestedBuildEvidence(Uint8Array.from([...evidence, 0]))).toThrow(
      'trailing bytes',
    );
  });

  it('parses V2 evidence with its own slot and report-data domains', async () => {
    // The historical DB V2 delta evidence, and the same bytes relabelled as V3.
    const manifest = await readCurrentManifest(DB1_ORAM_SOURCE_PROOF_MANIFEST_PATH);
    const evidence = await publicArtifactLoader(
      manifest.attestedBuilder.artifacts.buildEvidence.path,
    );
    const v2 = parseAttestedBuildEvidence(evidence);
    expect(v2.version).toBe(2);
    expect(paramsHashV2ForAttestedBuildEvidence(v2)).toBe(v2.paramsHashHex);
    const v3 = evidence.slice();
    new DataView(v3.buffer).setUint16(0, 3, true);
    const parsed = parseAttestedBuildEvidence(v3);
    expect(parsed.version).toBe(3);
    expect(parsed.onionLayoutV2).toBeDefined();
    expect(paramsHashV3ForAttestedBuildEvidence(parsed)).not.toBe(parsed.paramsHashHex);
    expect(reportDataForBuildEvidence(v3)).not.toEqual(reportDataForBuildEvidence(evidence));
  });

  it('matches the Rust V2 reattestation parser golden while rejecting it for production', async () => {
    const evidence = await readBase64Fixture('build-evidence-v2-reattest.base64');
    const reportData = await readBase64Fixture(
      'build-evidence-v2-reattest.report-data.base64',
    );
    const parsed = parseAttestedBuildEvidence(evidence);

    expect(bytesToHex(sha256(evidence))).toBe(
      'e9795887805769525d484824d85d8b3fcda008340c1b2332de7b46a59f055517',
    );
    expect(parsed.version).toBe(2);
    expect(parsed.evidenceMode).toBe('reattest-existing');
    expect(paramsHashV2ForAttestedBuildEvidence(parsed)).toBe(parsed.paramsHashHex);
    expect(reportDataForBuildEvidence(evidence)).toEqual(reportData);
  });

  it('parses the narrow direct_oram table without rounding its u64 seed', () => {
    const valid = `
[direct_oram]
version = 1
index_sha256 = "${'1'.repeat(64)}"
index_bytes = 25
index_records = 1
chunk_sha256 = "${'2'.repeat(64)}"
chunk_bytes = 40
chunk_records = 1
index_slots_per_bin = 4
index_hash_fns = 2
index_load_factor_ppb = 950000000
index_seed = 9223372036854775807
`;

    expect(parseDirectOramManifestBinding(valid).index_seed).toBe('9223372036854775807');
    expect(() => parseDirectOramManifestBinding(`${valid}\n${valid}`)).toThrow(
      'duplicate [direct_oram] section',
    );
    expect(() => parseDirectOramManifestBinding(`${valid}extra = 1\n`)).toThrow(
      'unknown [direct_oram] key extra',
    );
    expect(() =>
      parseDirectOramManifestBinding(valid.replace('index_bytes = 25', 'index_bytes = 26')),
    ).toThrow('INDEX bytes/records mismatch');
    expect(() =>
      parseDirectOramManifestBinding(
        valid.replace('index_seed = 9223372036854775807', 'index_seed = 18446744073709551615'),
      ),
    ).toThrow('exceeds its integer range');

    const v3 = valid
      .replace('version = 1', 'version = 2\nscript_hash_len = 32')
      .replace('index_bytes = 25', 'index_bytes = 37');
    expect(parseDirectOramManifestBinding(v3).script_hash_len).toBe('32');
    expect(() =>
      parseDirectOramManifestBinding(v3.replace('index_bytes = 37', 'index_bytes = 25')),
    ).toThrow('INDEX bytes/records mismatch');
    expect(() =>
      parseDirectOramManifestBinding(v3.replace('script_hash_len = 32', 'script_hash_len = 20')),
    ).toThrow('does not match script_hash_len 20');
  });
});
