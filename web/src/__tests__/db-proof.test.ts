import { describe, expect, it } from 'vitest';
import {
  databaseProofAnchorPoints,
  mempoolSpaceBlockUrl,
  type DatabaseProofPin,
} from '../db-proof.js';

const SNAPSHOT_PIN: DatabaseProofPin = {
  dbId: 0,
  buildKind: 'snapshot',
  fromHeight: 0,
  height: 976083,
  fromBlockHashHex: '00'.repeat(32),
  blockHashHex: '000000000000000000020655834cd975ec2b84b30a0e9c0fc95c93fd189e8161',
  muhashHex: '0537e033ab26f2b9ad2058fd146d6bc418be890f660ad98f4398b6cbfa2f116f',
  onionSuperRootHex: '33'.repeat(32),
  paramsHashHex: '44'.repeat(32),
  networkMagicHex: 'f9beb4d9',
  builderBinarySha256Hex: '55'.repeat(32),
  builderGitCommit: '0'.repeat(40),
  proofVersion: 4,
};

describe('database proof Bitcoin anchors', () => {
  it('returns the tip as the only endpoint of a snapshot', () => {
    expect(databaseProofAnchorPoints(SNAPSHOT_PIN)).toEqual([
      { role: 'latest', height: 976083, blockHashHex: SNAPSHOT_PIN.blockHashHex },
    ]);
  });

  it('returns both independently meaningful endpoints for a delta', () => {
    const delta: DatabaseProofPin = {
      ...SNAPSHOT_PIN,
      buildKind: 'delta',
      fromHeight: 976083,
      fromBlockHashHex: `0x${SNAPSHOT_PIN.blockHashHex.toUpperCase()}`,
      height: 976100,
      blockHashHex: '11'.repeat(32),
    };
    expect(databaseProofAnchorPoints(delta)).toEqual([
      { role: 'from', height: 976083, blockHashHex: SNAPSHOT_PIN.blockHashHex },
      { role: 'latest', height: 976100, blockHashHex: '11'.repeat(32) },
    ]);
  });

  it('only creates mempool.space links for canonical block hashes', () => {
    expect(mempoolSpaceBlockUrl(SNAPSHOT_PIN.blockHashHex)).toBe(
      `https://mempool.space/block/${SNAPSHOT_PIN.blockHashHex}`,
    );
    expect(mempoolSpaceBlockUrl('not-a-block-hash')).toBeUndefined();
    expect(mempoolSpaceBlockUrl('00'.repeat(32) + '" onclick="alert(1)')).toBeUndefined();
  });
});
