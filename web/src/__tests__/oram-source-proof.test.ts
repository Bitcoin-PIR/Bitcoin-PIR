import { readFile } from 'node:fs/promises';
import { beforeAll, describe, expect, it, vi } from 'vitest';

const { requireSdkWasm } = vi.hoisted(() => ({
  requireSdkWasm: vi.fn(),
}));

vi.mock('../sdk-bridge.js', () => ({ requireSdkWasm }));
import { MAINNET_976083_V4_DB_PROOF_PIN } from '../attest-pin.js';
import { SEV_SNP_MEASUREMENT_OFFSET, SEV_SNP_REPORT_DATA_OFFSET } from '../bhtm-proof.js';
import type { DatabaseProofPin, VerifiedDatabaseProof } from '../db-proof.js';
import { bytesToHex, hexToBytes, sha256 } from '../hash.js';
import {
  attestedRootBindsManifest,
  DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
  oramOnlyManifestRootHex,
  oramSourceProofManifestPathForDbId,
  paramsHashV4ForAttestedBuildEvidence,
  parseAttestedBuildEvidence,
  parseDirectOramManifestBinding,
  reportDataForBuildEvidence,
  verifyOramSourceProof,
  type AttestedBuildEvidence,
  type OramSourceLiveRuntime,
  type OramSourceProofManifest,
} from '../oram-source-proof.js';

const BUILDER_MEASUREMENT_HEX = 'ad'.repeat(48);
const BUILDER_COMMIT = '8611f3fd774429b6fbe87073b46e365aea1d9152';
const BUILDER_BINARY_HEX = 'b1'.repeat(32);
const INDEX_SHA256 = '2d'.repeat(32);
const CHUNK_SHA256 = 'e0'.repeat(32);
const ONION_SUPER_ROOT_HEX = 'd2'.repeat(32);
const MUHASH_HEX = '0537e033ab26f2b9ad2058fd146d6bc418be890f660ad98f4398b6cbfa2f116f';
const BLOCK_HASH_HEX = '000000000000000000020655834cd975ec2b84b30a0e9c0fc95c93fd189e8161';
const DISABLED_AMD_SIG_MSG = 'AMD signature verification was disabled for an offline fixture';

function pushU16(out: number[], value: number): void {
  out.push(value & 0xff, (value >>> 8) & 0xff);
}
function pushU32(out: number[], value: number): void {
  out.push(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
}
function pushU64(out: number[], value: bigint): void {
  for (let shift = 0n; shift < 64n; shift += 8n) out.push(Number((value >> shift) & 0xffn));
}
function pushBytes(out: number[], bytes: Uint8Array): void {
  for (const b of bytes) out.push(b);
}
function pushLenBytes(out: number[], bytes: Uint8Array): void {
  pushU16(out, bytes.length);
  pushBytes(out, bytes);
}
function pushString(out: number[], value: string): void {
  pushLenBytes(out, new TextEncoder().encode(value));
}
function pushDisplayHash(out: number[], hex: string): void {
  pushBytes(out, hexToBytes(hex).reverse());
}
function pushOptHash(out: number[], hex?: string): void {
  if (!hex) {
    out.push(0);
    return;
  }
  out.push(1);
  pushBytes(out, hexToBytes(hex));
}

function encodeRootBundlePayload(paramsHashHex: string): Uint8Array {
  const out: number[] = [];
  pushU16(out, 1);
  pushBytes(out, hexToBytes('f9beb4d9'));
  out.push(0);
  pushDisplayHash(out, '00'.repeat(32));
  pushU32(out, 0);
  pushDisplayHash(out, BLOCK_HASH_HEX);
  pushU32(out, 976083);
  pushDisplayHash(out, MUHASH_HEX);
  pushU64(out, 576n);
  pushU32(out, 100);
  pushBytes(out, hexToBytes(paramsHashHex));
  pushU64(out, 1_780_000_000n);
  pushU16(out, 1);
  const label = new TextEncoder().encode('merkle/onion/super_root');
  out.push(label.length);
  pushBytes(out, label);
  pushBytes(out, hexToBytes(ONION_SUPER_ROOT_HEX));
  return Uint8Array.from(out);
}

interface SyntheticBundle {
  manifest: OramSourceProofManifest;
  evidence: Uint8Array;
  report: Uint8Array;
  pin: DatabaseProofPin;
  liveProof: VerifiedDatabaseProof;
  liveRuntime: OramSourceLiveRuntime;
  files: Map<string, Uint8Array>;
  loader: (path: string) => Promise<Uint8Array>;
}

function buildSyntheticBundle(opts: {
  evidenceMode?: 0 | 1;
  predecessorEvidenceHex?: string;
  predecessorReportHex?: string;
  serverDbManifestText?: string;
  overrideReportData?: Uint8Array;
} = {}): SyntheticBundle {
  const serverDbManifestText = opts.serverDbManifestText ?? `[manifest]
version = 1

[direct_oram]
version = 2
script_hash_len = 32
index_sha256 = "${INDEX_SHA256}"
index_bytes = 74
index_records = 2
chunk_sha256 = "${CHUNK_SHA256}"
chunk_bytes = 120
chunk_records = 3
index_slots_per_bin = 4
index_hash_fns = 2
index_load_factor_ppb = 950000000
index_seed = 8030603977422561841
`;
  const serverDbManifest = new TextEncoder().encode(serverDbManifestText);
  const databaseManifest = new TextEncoder().encode('database-manifest-v4\n');
  const allArtifactsManifest = new TextEncoder().encode('all-artifacts-manifest-v4\n');
  const serverDbManifestSha256Hex = bytesToHex(sha256(serverDbManifest));
  const databaseManifestSha256Hex = bytesToHex(sha256(databaseManifest));
  const allArtifactsManifestSha256Hex = bytesToHex(sha256(allArtifactsManifest));

  const onionEntrySize = 7_680;
  const onionLayout = {
    totalPackedEntries: 421_405,
    indexBinsPerTable: 4_676,
    chunkBinsPerTable: 16_909,
  };
  const paramsHashHex = paramsHashV4ForAttestedBuildEvidence({
    version: 4,
    onionEntrySize,
    onionLayout,
  } as AttestedBuildEvidence);
  const rootBundlePayload = encodeRootBundlePayload(paramsHashHex);
  const rootBundlePayloadSha256Hex = bytesToHex(sha256(rootBundlePayload));

  const ev: number[] = [];
  pushU16(ev, 4);
  pushString(ev, BUILDER_COMMIT);
  pushBytes(ev, hexToBytes(BUILDER_BINARY_HEX));
  pushString(ev, 'amd-sev-snp');
  pushLenBytes(ev, hexToBytes(BUILDER_MEASUREMENT_HEX));
  pushString(ev, '0.1.0');
  pushBytes(ev, hexToBytes('cc'.repeat(32)));
  pushU64(ev, 194n);
  pushBytes(ev, hexToBytes('f9beb4d9'));
  ev.push(0); // snapshot
  pushDisplayHash(ev, '00'.repeat(32));
  pushU32(ev, 0);
  pushDisplayHash(ev, BLOCK_HASH_HEX);
  pushU32(ev, 976083);
  pushDisplayHash(ev, MUHASH_HEX);
  pushU64(ev, 576n);
  pushU32(ev, 100);
  pushBytes(ev, hexToBytes(paramsHashHex));
  pushU32(ev, onionEntrySize);
  pushBytes(ev, hexToBytes(ONION_SUPER_ROOT_HEX));
  pushBytes(ev, hexToBytes(rootBundlePayloadSha256Hex));
  pushOptHash(ev, undefined);
  pushBytes(ev, hexToBytes(databaseManifestSha256Hex));
  pushBytes(ev, hexToBytes(allArtifactsManifestSha256Hex));
  pushBytes(ev, hexToBytes(serverDbManifestSha256Hex));
  ev.push(opts.evidenceMode ?? 0);
  pushOptHash(ev, opts.predecessorEvidenceHex);
  pushOptHash(ev, opts.predecessorReportHex);
  pushU32(ev, onionLayout.totalPackedEntries);
  pushU32(ev, onionLayout.indexBinsPerTable);
  pushU32(ev, onionLayout.chunkBinsPerTable);
  const evidence = Uint8Array.from(ev);

  const report = new Uint8Array(1184);
  const reportData = opts.overrideReportData ?? reportDataForBuildEvidence(evidence);
  report.set(reportData, SEV_SNP_REPORT_DATA_OFFSET);
  report.set(hexToBytes(BUILDER_MEASUREMENT_HEX), SEV_SNP_MEASUREMENT_OFFSET);

  const arkPem = new TextEncoder().encode('-----BEGIN CERTIFICATE-----\nARK\n-----END CERTIFICATE-----\n');
  const askPem = new TextEncoder().encode('-----BEGIN CERTIFICATE-----\nASK\n-----END CERTIFICATE-----\n');
  const vcekPem = new TextEncoder().encode('-----BEGIN CERTIFICATE-----\nVCEK\n-----END CERTIFICATE-----\n');

  const files = new Map<string, Uint8Array>();
  const ref = (path: string, bytes: Uint8Array) => {
    files.set(path, bytes);
    return { path, sha256: bytesToHex(sha256(bytes)), size: bytes.length };
  };
  const manifest: OramSourceProofManifest = {
    schemaVersion: 2,
    proofType: 'BitcoinPIR/oram-source-binding/v2',
    id: 'synthetic-db-v4-oram-source',
    attestedBuilder: {
      measurementHex: BUILDER_MEASUREMENT_HEX,
      amdProduct: 'Milan',
      artifacts: {
        buildEvidence: ref('/synthetic/oram/build-evidence.bin', evidence),
        sevSnpReport: ref('/synthetic/oram/build-evidence.sev-snp-report.bin', report),
        rootBundlePayload: ref('/synthetic/oram/root-bundle-payload.bin', rootBundlePayload),
        databaseManifest: ref('/synthetic/oram/database.manifest.sha256', databaseManifest),
        allArtifactsManifest: ref('/synthetic/oram/all-artifacts.manifest.sha256', allArtifactsManifest),
        serverDbManifest: ref('/synthetic/oram/server-db-MANIFEST.toml', serverDbManifest),
        arkPem: ref('/synthetic/oram/ark.pem', arkPem),
        askPem: ref('/synthetic/oram/ask.pem', askPem),
        vcekPem: ref('/synthetic/oram/vcek.pem', vcekPem),
      },
    },
  };
  files.set(
    DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
    new TextEncoder().encode(JSON.stringify(manifest)),
  );
  const pin: DatabaseProofPin = {
    dbId: 0,
    manifestRootHex: serverDbManifestSha256Hex,
    buildKind: 'snapshot',
    fromHeight: 0,
    height: 976083,
    fromBlockHashHex: '00'.repeat(32),
    blockHashHex: BLOCK_HASH_HEX,
    muhashHex: MUHASH_HEX,
    onionSuperRootHex: ONION_SUPER_ROOT_HEX,
    paramsHashHex,
    networkMagicHex: 'f9beb4d9',
    builderBinarySha256Hex: BUILDER_BINARY_HEX,
    builderGitCommit: BUILDER_COMMIT,
    onionEntrySize,
    proofVersion: 4,
    onionTotalPackedEntries: onionLayout.totalPackedEntries,
    onionIndexBinsPerTable: onionLayout.indexBinsPerTable,
    onionChunkBinsPerTable: onionLayout.chunkBinsPerTable,
    onionIndexSlotsPerBin: 494,
    onionIndexSlotSize: 15,
  };
  const liveProof: VerifiedDatabaseProof = { ...pin };
  const liveRuntime: OramSourceLiveRuntime = {
    state: 'verified-vcek',
    sevStatus: 'reportDataMatch',
    vcekChain: 'pass',
    pinStatus: 'match',
    manifestRootHex: serverDbManifestSha256Hex,
  };
  return {
    manifest,
    evidence,
    report,
    pin,
    liveProof,
    liveRuntime,
    files,
    loader: async (path) => {
      const bytes = files.get(path);
      if (!bytes) throw new Error(`missing artifact ${path}`);
      return bytes;
    },
  };
}

describe('ORAM-only manifest root', () => {
  it('matches pir_core::attest::oram_only_manifest_root', () => {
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

describe('DB V4 build params hash', () => {
  const evidence = (onionEntrySize: number) => ({
    version: 4,
    onionEntrySize,
    onionLayout: {
      totalPackedEntries: 964_962,
      indexBinsPerTable: 10_452,
      chunkBinsPerTable: 38_572,
    },
  }) as AttestedBuildEvidence;

  it('matches the Rust golden vectors and binds every Onion dimension', () => {
    const base = evidence(3_328);
    const hash = paramsHashV4ForAttestedBuildEvidence(base);
    expect(hash).toBe('83f0dd1118c039905b3155c83b0e9921cd035623827d20fe43850948774c9a64');
    expect(paramsHashV4ForAttestedBuildEvidence(evidence(7_680))).toBe(
      'f75c99e261faa3b7939d7efac822ae17494c44e8b83d61fc719772124001fa2c',
    );
    for (const key of ['totalPackedEntries', 'indexBinsPerTable', 'chunkBinsPerTable'] as const) {
      const onionLayout = { ...base.onionLayout, [key]: base.onionLayout[key] + 1 };
      expect(paramsHashV4ForAttestedBuildEvidence({ ...base, onionLayout })).not.toBe(hash);
    }
  });
});

describe('ORAM source input binding (DB V4)', () => {
  beforeAll(async () => {
    const sdk = await import('pir-sdk-wasm');
    const wasm = await readFile(
      new URL('../../../crates/sdk/wasm/pkg/pir_sdk_wasm_bg.wasm', import.meta.url),
    );
    sdk.initSync({ module: wasm });
    requireSdkWasm.mockReturnValue(sdk);
  });

  it('verifies every non-AMD binding on a valid synthetic DB V4 bundle', async () => {
    expect(oramSourceProofManifestPathForDbId(0)).toBe(DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH);
    const bundle = buildSyntheticBundle();
    const status = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: bundle.pin,
      liveDatabaseProof: bundle.liveProof,
      liveRuntime: bundle.liveRuntime,
      verifyAmdSignature: false,
    });

    // verifyOramSourceProof intentionally refuses to report `verified` when AMD verification is off.
    expect(status.state).toBe('unverified');
    expect(status.mismatches).toEqual([DISABLED_AMD_SIG_MSG]);
    for (const check of status.checks) {
      if (check.name === 'attested-builder SNP signature and certificate chain') {
        expect(check.state).toBe('unverified');
      } else {
        expect(check.state, check.name).toBe('verified');
      }
    }
  });

  it('fails closed when AMD signature verification is enabled on a fake report', async () => {
    const bundle = buildSyntheticBundle();
    const status = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: bundle.pin,
      liveDatabaseProof: bundle.liveProof,
      liveRuntime: bundle.liveRuntime,
    });
    expect(status.state).toBe('unverified');
    expect(status.verified).toBeUndefined();
  });

  it('maps only published ORAM source-proof database IDs', async () => {
    const bundle = buildSyntheticBundle();
    for (const dbId of [1, 2]) {
      expect(() => oramSourceProofManifestPathForDbId(dbId)).toThrow(
        `unsupported ORAM source-proof db_id ${dbId}`,
      );
      const status = await verifyOramSourceProof({
        artifactLoader: bundle.loader,
        expectedDbPin: { ...bundle.pin, dbId },
        liveDatabaseProof: { ...bundle.liveProof, dbId },
        liveRuntime: bundle.liveRuntime,
        verifyAmdSignature: false,
      });
      expect(status.state).toBe('unverified');
      expect(status.error).toContain(`unsupported ORAM source-proof db_id ${dbId}`);
    }
  });

  it('rejects a bundle when the selected live database differs', async () => {
    const bundle = buildSyntheticBundle();
    const other = {
      dbId: 1,
      height: bundle.pin.height + 1,
      muhashHex: '11'.repeat(32),
      onionSuperRootHex: '33'.repeat(32),
    };
    const status = await verifyOramSourceProof({
      manifestPath: DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
      artifactLoader: bundle.loader,
      expectedDbPin: { ...bundle.pin, ...other },
      liveDatabaseProof: { ...bundle.liveProof, ...other },
      liveRuntime: bundle.liveRuntime,
      verifyAmdSignature: false,
    });
    expect(status.mismatches.some((m) => m.includes('attested DB pin'))).toBe(true);
    expect(status.mismatches.some((m) => m.includes('live ORAM DB proof'))).toBe(true);
  });

  it.each([
    ['builder commit', { builderGitCommit: '0'.repeat(40) }],
    ['builder binary', { builderBinarySha256Hex: '0'.repeat(64) }],
  ])('rejects a wrong production %s pin', async (_name, mutation) => {
    const bundle = buildSyntheticBundle();
    const status = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: { ...bundle.pin, ...mutation },
      liveDatabaseProof: bundle.liveProof,
      liveRuntime: bundle.liveRuntime,
      verifyAmdSignature: false,
    });
    expect(status.mismatches.some((m) => m.includes('attested DB pin'))).toBe(true);
  });

  it('rejects a substituted Direct ORAM input hash even when the manifest is updated', async () => {
    const bundle = buildSyntheticBundle();
    const ref = bundle.manifest.attestedBuilder.artifacts.serverDbManifest;
    const substituted = new TextEncoder().encode(
      new TextDecoder().decode(bundle.files.get(ref.path)!).replace(INDEX_SHA256, '1'.repeat(64)),
    );
    ref.sha256 = bytesToHex(sha256(substituted));
    ref.size = substituted.length;
    bundle.files.set(ref.path, substituted);
    bundle.files.set(
      DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
      new TextEncoder().encode(JSON.stringify(bundle.manifest)),
    );
    const status = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: bundle.pin,
      liveDatabaseProof: bundle.liveProof,
      liveRuntime: bundle.liveRuntime,
      verifyAmdSignature: false,
    });
    expect(
      status.mismatches.some((m) => m.includes('attested server DB manifest bytes sha256')),
    ).toBe(true);
  });

  it('rejects changed SNP REPORT_DATA', async () => {
    const wrong = new Uint8Array(64).fill(0x55);
    const bundle = buildSyntheticBundle({ overrideReportData: wrong });
    const status = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: bundle.pin,
      liveDatabaseProof: bundle.liveProof,
      liveRuntime: bundle.liveRuntime,
      verifyAmdSignature: false,
    });
    expect(status.mismatches.some((m) => m.includes('BuildEvidence-derived REPORT_DATA'))).toBe(true);
  });

  it('rejects a live DB proof or runtime bound to another manifest root', async () => {
    const bundle = buildSyntheticBundle();
    const wrongRoot = '0'.repeat(64);
    const dbStatus = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: bundle.pin,
      liveDatabaseProof: { ...bundle.liveProof, manifestRootHex: wrongRoot },
      liveRuntime: bundle.liveRuntime,
      verifyAmdSignature: false,
    });
    expect(dbStatus.mismatches.some((m) => m.includes('live ORAM DB proof: manifestRootHex'))).toBe(true);

    const runtimeStatus = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: bundle.pin,
      liveDatabaseProof: bundle.liveProof,
      liveRuntime: { ...bundle.liveRuntime, manifestRootHex: wrongRoot },
      verifyAmdSignature: false,
    });
    expect(runtimeStatus.mismatches.some((m) => m.includes('live runtime manifest root'))).toBe(true);
  });

  it('requires all three live trust inputs', async () => {
    const bundle = buildSyntheticBundle();
    const status = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      verifyAmdSignature: false,
    });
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

  it('recomputes V4 REPORT_DATA and rejects truncated or trailing BuildEvidence', () => {
    const bundle = buildSyntheticBundle();
    const parsed = parseAttestedBuildEvidence(bundle.evidence);
    expect(parsed.version).toBe(4);
    expect(parsed.anchor.height).toBe(976083);
    expect(paramsHashV4ForAttestedBuildEvidence(parsed)).toBe(parsed.paramsHashHex);
    expect(bytesToHex(reportDataForBuildEvidence(bundle.evidence))).toBe(
      bytesToHex(bundle.report.slice(SEV_SNP_REPORT_DATA_OFFSET, SEV_SNP_REPORT_DATA_OFFSET + 64)),
    );
    expect(() => parseAttestedBuildEvidence(bundle.evidence.slice(0, -1))).toThrow('truncated');
    expect(() => parseAttestedBuildEvidence(Uint8Array.from([...bundle.evidence, 0]))).toThrow(
      'trailing bytes',
    );
  });

  it('rejects BuildEvidence of every version but 4', async () => {
    const bundle = buildSyntheticBundle();
    for (const version of [0, 1, 2, 3, 5]) {
      const evidence = bundle.evidence.slice();
      new DataView(evidence.buffer).setUint16(0, version, true);
      const message = `unsupported BuildEvidence version ${version}: only version 4 (DB V4) is accepted`;
      expect(() => parseAttestedBuildEvidence(evidence)).toThrow(message);
      expect(() => reportDataForBuildEvidence(evidence)).toThrow(message);

      const ref = bundle.manifest.attestedBuilder.artifacts.buildEvidence;
      ref.sha256 = bytesToHex(sha256(evidence));
      ref.size = evidence.length;
      bundle.files.set(ref.path, evidence);
      bundle.files.set(
        DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
        new TextEncoder().encode(JSON.stringify(bundle.manifest)),
      );
      const status = await verifyOramSourceProof({
        artifactLoader: bundle.loader,
        expectedDbPin: bundle.pin,
        liveDatabaseProof: bundle.liveProof,
        liveRuntime: bundle.liveRuntime,
        verifyAmdSignature: false,
      });
      expect(status.state).toBe('unverified');
      expect(status.error).toContain(message);
    }
  });

  it('parses reattestation evidence while rejecting it for production', async () => {
    const bundle = buildSyntheticBundle({
      evidenceMode: 1,
      predecessorEvidenceHex: 'aa'.repeat(32),
      predecessorReportHex: 'bb'.repeat(32),
    });
    const parsed = parseAttestedBuildEvidence(bundle.evidence);
    expect(parsed.version).toBe(4);
    expect(parsed.evidenceMode).toBe('reattest-existing');
    expect(parsed.predecessorEvidenceSha256Hex).toBe('aa'.repeat(32));
    expect(parsed.predecessorReportSha256Hex).toBe('bb'.repeat(32));

    const status = await verifyOramSourceProof({
      artifactLoader: bundle.loader,
      expectedDbPin: bundle.pin,
      liveDatabaseProof: bundle.liveProof,
      liveRuntime: bundle.liveRuntime,
      verifyAmdSignature: false,
    });
    expect(status.mismatches).toContain('attested evidence mode: expected full-build, got reattest-existing');
    expect(status.mismatches).toContain(
      'production ORAM source proof must not use reattestation predecessor hashes',
    );
  });

  it('parses only the direct_oram table of 32-byte script keys', () => {
    const table = (head: string, indexBytes: number) => `
[direct_oram]
${head}
index_sha256 = "${'1'.repeat(64)}"
index_bytes = ${indexBytes}
index_records = 1
chunk_sha256 = "${'2'.repeat(64)}"
chunk_bytes = 40
chunk_records = 1
index_slots_per_bin = 4
index_hash_fns = 2
index_load_factor_ppb = 950000000
index_seed = 9223372036854775807
`;
    const binding = parseDirectOramManifestBinding(table('version = 2\nscript_hash_len = 32', 37));
    expect(binding.index_seed).toBe('9223372036854775807');
    expect(binding.script_hash_len).toBe('32');
    expect(() => parseDirectOramManifestBinding(table('version = 1', 25)))
      .toThrow('unsupported [direct_oram] version 1');
    expect(() => parseDirectOramManifestBinding(table('version = 2\nscript_hash_len = 20', 25)))
      .toThrow('unsupported [direct_oram] script_hash_len 20');
    expect(() => parseDirectOramManifestBinding(table('version = 2\nscript_hash_len = 32', 25)))
      .toThrow('INDEX bytes/records mismatch');
    expect(() =>
      parseDirectOramManifestBinding(
        table('version = 2\nscript_hash_len = 32', 37).replace(
          '9223372036854775807',
          '18446744073709551615',
        ),
      ),
    ).toThrow('exceeds its integer range');
  });

  it('verifies the published DB V4 ORAM source-proof bundle with real AMD VCEK checks', async () => {
    const loadPublic = async (path: string) =>
      new Uint8Array(
        await readFile(new URL(`../../public/${path.replace(/^\//, '')}`, import.meta.url)),
      );
    const liveDatabaseProof: VerifiedDatabaseProof = { ...MAINNET_976083_V4_DB_PROOF_PIN };
    const manifestRoot = MAINNET_976083_V4_DB_PROOF_PIN.manifestRootHex!;
    for (const liveManifestRoot of [manifestRoot, oramOnlyManifestRootHex(manifestRoot)]) {
      const status = await verifyOramSourceProof({
        manifestPath: DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
        artifactLoader: loadPublic,
        expectedDbPin: MAINNET_976083_V4_DB_PROOF_PIN,
        liveDatabaseProof,
        liveRuntime: {
          state: 'verified-vcek',
          sevStatus: 'reportDataMatch',
          vcekChain: 'pass',
          pinStatus: 'match',
          manifestRootHex: liveManifestRoot,
        },
      });
      expect(status.error).toBeUndefined();
      expect(status.mismatches).toEqual([]);
      expect(status.state).toBe('verified');
      expect(status.verified?.directInputs.index_sha256).toBe(
        '2d5c1ded9e8c69b614714046fd6faa3105404cb21eeea1599c083b1d4eff6409',
      );
      expect(status.checks).toContainEqual({
        name: 'attested-builder SNP signature and certificate chain',
        state: 'verified',
      });
    }
  });
});
