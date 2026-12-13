import { readFile } from 'node:fs/promises';
import { beforeAll, describe, expect, it, vi } from 'vitest';

const { requireSdkWasm } = vi.hoisted(() => ({
  requireSdkWasm: vi.fn(),
}));

vi.mock('../sdk-bridge.js', () => ({ requireSdkWasm }));
import { PRODUCTION_ORAM_DB_PROOF_V2_PINS } from '../attest-pin.js';
import type { VerifiedDatabaseProof } from '../db-proof.js';
import { bytesToHex, sha256 } from '../hash.js';
import {
  attestedRootBindsManifest,
  DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
  oramOnlyManifestRootHex,
  oramSourceProofManifestPathForDbId,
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
const DB0_PIN = PRODUCTION_ORAM_DB_PROOF_V2_PINS.find((pin) => pin.dbId === 0)!;
const LIVE_DB0_PROOF: VerifiedDatabaseProof = {
  ...DB0_PIN,
  manifestRootHex: SERVER_MANIFEST_ROOT,
};
const LIVE_DB0_RUNTIME: OramSourceLiveRuntime = {
  state: 'verified-vcek',
  sevStatus: 'reportDataMatch',
  vcekChain: 'pass',
  pinStatus: 'match',
  manifestRootHex: SERVER_MANIFEST_ROOT,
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

/** The published BuildEvidence bytes of db 0. */
async function publishedEvidence(): Promise<Uint8Array> {
  const manifest = await readCurrentManifest();
  return publicArtifactLoader(manifest.attestedBuilder.artifacts.buildEvidence.path);
}

/** Verify the db 0 source proof with `evidence` published in place of the
 * real BuildEvidence, `current.json` re-pinned to it. */
async function verifyWithEvidence(evidence: Uint8Array) {
  const manifest = await readCurrentManifest();
  const ref = manifest.attestedBuilder.artifacts.buildEvidence;
  ref.sha256 = bytesToHex(sha256(evidence));
  ref.size = evidence.length;
  const outer = new TextEncoder().encode(JSON.stringify(manifest));
  return verifyOramSourceProof({
    artifactLoader: async (path) => {
      if (path === DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH) return outer;
      if (path === ref.path) return evidence;
      return publicArtifactLoader(path);
    },
    expectedDbPin: DB0_PIN,
    liveDatabaseProof: LIVE_DB0_PROOF,
    liveRuntime: LIVE_DB0_RUNTIME,
  });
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
    onionLayout: {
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
      const onionLayout = { ...base.onionLayout!, [key]: base.onionLayout![key] + 1 };
      expect(paramsHashV3ForAttestedBuildEvidence({ ...base, onionLayout })).not.toBe(hash);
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

  it('verifies the published BuildEvidence against live db0 and measured runtime', async () => {
    expect(oramSourceProofManifestPathForDbId(0)).toBe(DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH);
    const status = await verifyOramSourceProof({
      artifactLoader: publicArtifactLoader,
      expectedDbPin: DB0_PIN,
      liveDatabaseProof: LIVE_DB0_PROOF,
      liveRuntime: LIVE_DB0_RUNTIME,
    });

    expect(status.state).toBe('verified');
    expect(status.mismatches).toEqual([]);
    expect(status.verified?.buildEvidence.version).toBe(3);
    expect(status.verified?.buildEvidence.evidenceMode).toBe('full-build');
    expect(status.verified?.buildEvidence.buildKind).toBe('snapshot');
    expect(status.verified?.buildEvidence.fromAnchor.height).toBe(0);
    expect(status.verified?.buildEvidence.anchor.height).toBe(DB0_PIN.height);
    expect(status.verified?.buildEvidence.builderGitCommit).toBe(
      DB0_PIN.builderGitCommit,
    );
    expect(status.verified?.directInputs).toMatchObject({
      version: '2',
      script_hash_len: '32',
      index_sha256: '2d5c1ded9e8c69b614714046fd6faa3105404cb21eeea1599c083b1d4eff6409',
      index_records: '54772028',
      chunk_sha256: 'e07e58cb51b94d2a3f271fbc1ebd20255663071507bb8f963cdb81dd2948d80f',
      chunk_records: '82390629',
      index_seed: '8030603977422561841',
    });
  });

  it('maps only published ORAM source-proof database IDs', async () => {
    expect(DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH).toBe('/proofs/oram-source/current.json');
    for (const dbId of [1, 2]) {
      expect(() => oramSourceProofManifestPathForDbId(dbId)).toThrow(
        `unsupported ORAM source-proof db_id ${dbId}`,
      );
      const status = await verifyOramSourceProof({
        artifactLoader: publicArtifactLoader,
        expectedDbPin: { ...DB0_PIN, dbId },
        liveDatabaseProof: { ...LIVE_DB0_PROOF, dbId },
        liveRuntime: LIVE_DB0_RUNTIME,
      });
      expect(status.state).toBe('unverified');
      expect(status.error).toContain(`unsupported ORAM source-proof db_id ${dbId}`);
    }
  });

  it('rejects the published db0 source bundle when the selected live database is another one', async () => {
    // Another database: its own id, height, MuHash and roots.
    const other = {
      dbId: 1,
      height: DB0_PIN.height + 1,
      muhashHex: '11'.repeat(32),
      bucketSuperRootHex: '22'.repeat(32),
      onionSuperRootHex: '33'.repeat(32),
    };
    const status = await verifyOramSourceProof({
      manifestPath: DEFAULT_ORAM_SOURCE_PROOF_MANIFEST_PATH,
      artifactLoader: publicArtifactLoader,
      expectedDbPin: { ...DB0_PIN, ...other },
      liveDatabaseProof: { ...LIVE_DB0_PROOF, ...other },
      liveRuntime: LIVE_DB0_RUNTIME,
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

  it('rejects a Direct ORAM table of 20-byte script keys', async () => {
    const manifest = await readCurrentManifest();
    const ref = manifest.attestedBuilder.artifacts.serverDbManifest;
    const original = new TextDecoder().decode(await publicArtifactLoader(ref.path));
    // The published records, described as 25-byte INDEX records (a 20-byte
    // script key each), the table version 1 layout.
    const narrowTable = original
      .replace('[direct_oram]\nversion = 2\nscript_hash_len = 32', '[direct_oram]\nversion = 1')
      .replace('index_bytes = 2026565036', 'index_bytes = 1369300700');
    expect(narrowTable).not.toBe(original);
    expect(() => parseDirectOramManifestBinding(narrowTable)).toThrow(
      'unsupported [direct_oram] version 1',
    );
    const substituted = new TextEncoder().encode(narrowTable);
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
    expect(status.verified).toBeUndefined();
    expect(
      status.mismatches.some((m) =>
        m.includes('server DB manifest direct_oram: unsupported [direct_oram] version 1'),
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

  it('rejects BuildEvidence of every version but 3', async () => {
    // The published evidence relabelled: versions 1 and 2 are the evidence of
    // a DB V2 database, 4 is unknown.
    const published = await publishedEvidence();
    for (const version of [1, 2, 4, 0]) {
      const evidence = published.slice();
      new DataView(evidence.buffer).setUint16(0, version, true);
      const message = `unsupported BuildEvidence version ${version}: only version 3 (DB V3) is accepted`;
      expect(() => parseAttestedBuildEvidence(evidence)).toThrow(message);
      // No REPORT_DATA is derived for it, under any domain.
      expect(() => reportDataForBuildEvidence(evidence)).toThrow(message);

      const status = await verifyWithEvidence(evidence);
      expect(status.state).toBe('unverified');
      expect(status.verified).toBeUndefined();
      expect(status.error).toContain(message);
    }
  });

  it('parses reattestation evidence while rejecting it for production', async () => {
    // BuildEvidence ends in: evidence mode, two optional predecessor hashes,
    // three u32 Onion dimensions. The published one is a full build with
    // neither hash: 1 + 1 + 1 + 12 bytes.
    const published = await publishedEvidence();
    const head = published.slice(0, published.length - 15);
    const dimensions = published.slice(published.length - 12);
    expect(Array.from(published.slice(head.length, head.length + 3))).toEqual([0, 0, 0]);
    const reattest = Uint8Array.from([
      ...head,
      1, // reattest-existing
      1, ...new Array(32).fill(0xaa),
      1, ...new Array(32).fill(0xbb),
      ...dimensions,
    ]);

    const parsed = parseAttestedBuildEvidence(reattest);
    expect(parsed.version).toBe(3);
    expect(parsed.evidenceMode).toBe('reattest-existing');
    expect(parsed.predecessorEvidenceSha256Hex).toBe('aa'.repeat(32));
    expect(parsed.predecessorReportSha256Hex).toBe('bb'.repeat(32));
    // The mode is part of what the report signs.
    expect(reportDataForBuildEvidence(reattest)).not.toEqual(reportDataForBuildEvidence(published));
    // A reattestation must name what it reattests.
    expect(() => parseAttestedBuildEvidence(Uint8Array.from([...head, 1, 0, 0, ...dimensions])))
      .toThrow('reattest-existing evidence is missing predecessor hashes');

    const status = await verifyWithEvidence(reattest);
    expect(status.state).toBe('unverified');
    expect(status.verified).toBeUndefined();
    expect(status.mismatches).toContain('attested evidence mode: expected full-build, got reattest-existing');
    expect(status.mismatches).toContain(
      'production ORAM source proof must not use reattestation predecessor hashes',
    );
    expect(status.mismatches.some((m) => m.includes('BuildEvidence-derived REPORT_DATA'))).toBe(true);
  });

  it('parses the narrow direct_oram table without rounding its u64 seed', () => {
    const valid = `
[direct_oram]
version = 2
script_hash_len = 32
index_sha256 = "${'1'.repeat(64)}"
index_bytes = 37
index_records = 1
chunk_sha256 = "${'2'.repeat(64)}"
chunk_bytes = 40
chunk_records = 1
index_slots_per_bin = 4
index_hash_fns = 2
index_load_factor_ppb = 950000000
index_seed = 9223372036854775807
`;

    const binding = parseDirectOramManifestBinding(valid);
    expect(binding.index_seed).toBe('9223372036854775807');
    expect(binding.script_hash_len).toBe('32');
    expect(() => parseDirectOramManifestBinding(`${valid}\n${valid}`)).toThrow(
      'duplicate [direct_oram] section',
    );
    expect(() => parseDirectOramManifestBinding(`${valid}extra = 1\n`)).toThrow(
      'unknown [direct_oram] key extra',
    );
    expect(() =>
      parseDirectOramManifestBinding(valid.replace('index_bytes = 37', 'index_bytes = 38')),
    ).toThrow('INDEX bytes/records mismatch');
    expect(() =>
      parseDirectOramManifestBinding(
        valid.replace('index_seed = 9223372036854775807', 'index_seed = 18446744073709551615'),
      ),
    ).toThrow('exceeds its integer range');
  });

  it('accepts only the direct_oram table of 32-byte script keys', () => {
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
index_seed = 1
`;
    expect(parseDirectOramManifestBinding(table('version = 2\nscript_hash_len = 32', 37)).version)
      .toBe('2');
    // 20-byte keys: the version 1 table, with or without a stated key width,
    // self-consistent (25-byte records) or not.
    for (const indexBytes of [25, 37]) {
      expect(() => parseDirectOramManifestBinding(table('version = 1', indexBytes)))
        .toThrow('unsupported [direct_oram] version 1');
      expect(() => parseDirectOramManifestBinding(table('version = 1\nscript_hash_len = 20', indexBytes)))
        .toThrow('unsupported [direct_oram] version 1');
      expect(() => parseDirectOramManifestBinding(table('version = 1\nscript_hash_len = 32', indexBytes)))
        .toThrow('unsupported [direct_oram] version 1');
      expect(() => parseDirectOramManifestBinding(table('version = 2\nscript_hash_len = 20', indexBytes)))
        .toThrow('unsupported [direct_oram] script_hash_len 20');
      expect(() => parseDirectOramManifestBinding(table('version = 2', indexBytes)))
        .toThrow('missing [direct_oram] key script_hash_len');
    }
    expect(() => parseDirectOramManifestBinding(table('version = 3\nscript_hash_len = 32', 37)))
      .toThrow('unsupported [direct_oram] version 3');
    // 32-byte keys with 25-byte records.
    expect(() => parseDirectOramManifestBinding(table('version = 2\nscript_hash_len = 32', 25)))
      .toThrow('INDEX bytes/records mismatch');
  });
});
