import { readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import {
  computeBhtmReportData,
  extractSnpMeasurement,
  extractSnpReportData,
  parseBhtmAttestationV2,
  verifyBhtmLeafProofJson,
} from '../bhtm-proof.js';
import { bytesToHex } from '../hash.js';

const fixtureRoot = new URL('../../public/proofs/trust-chain/snapshot_976083/bhtm/', import.meta.url);

async function readFixture(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL(name, fixtureRoot)));
}

async function readJsonFixture<T>(name: string): Promise<T> {
  return JSON.parse(new TextDecoder().decode(await readFixture(name))) as T;
}

describe('BHTM proof verification', () => {
  it('verifies the height 976083 leaf proof against the BHTM tree root', async () => {
    const leaf = verifyBhtmLeafProofJson(await readJsonFixture('height-976083.leaf-proof.json'));

    expect(leaf.height).toBe(976083);
    expect(leaf.leafIndex).toBe(21162);
    expect(leaf.treeSize).toBe(21163);
    expect(leaf.blockHashDisplayHex).toBe(
      '000000000000000000020655834cd975ec2b84b30a0e9c0fc95c93fd189e8161',
    );
    expect(leaf.coreMuhashDisplayHex).toBe(
      '0537e033ab26f2b9ad2058fd146d6bc418be890f660ad98f4398b6cbfa2f116f',
    );
    expect(leaf.treeRootHex).toBe(
      'e9850aaa9df7bfc31a85822fc359e73c75523143a391fe5f38e2d1c0e117bfe8',
    );
  });

  it('rejects a mutated leaf proof field', async () => {
    const proof = await readJsonFixture<any>('height-976083.leaf-proof.json');
    proof.core_muhash_display =
      '00' + proof.core_muhash_display.slice(2);

    expect(() => verifyBhtmLeafProofJson(proof)).toThrow(/core_muhash_display mismatch/);
  });

  it('parses BHTM attestation v2 and checks report-data/measurement offsets', async () => {
    const attestation = await readFixture('attestation.bin');
    const reportData = await readFixture('report-data.bin');
    const sevSnpReport = await readFixture('sev-snp-report.bin');
    const parsed = parseBhtmAttestationV2(attestation);

    expect(parsed.version).toBe(2);
    expect(parsed.jobVersion).toBe(1);
    expect(parsed.startHeight).toBe(954920);
    expect(parsed.endHeight).toBe(976083);
    expect(parsed.jobSha256Hex).toBe(
      '9ab7217a3b4cd770c988849f75bb8b03b2f9e8369c65a0f0f334597c99fbcff4',
    );
    expect(parsed.treeRootHex).toBe(
      'e9850aaa9df7bfc31a85822fc359e73c75523143a391fe5f38e2d1c0e117bfe8',
    );
    expect(bytesToHex(computeBhtmReportData(attestation))).toBe(bytesToHex(reportData));
    expect(bytesToHex(extractSnpReportData(sevSnpReport))).toBe(bytesToHex(reportData));
    expect(bytesToHex(extractSnpMeasurement(sevSnpReport))).toBe(
      '133962711534e59d0c55b7b1998f74a58d61f051f1d5a5e3a01353e42600b344f3ca804d10b0a9629d429d6bd3572ee3',
    );
  });
});
