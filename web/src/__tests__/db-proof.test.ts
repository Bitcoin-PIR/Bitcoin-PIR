import { describe, expect, it } from 'vitest';
import { PRODUCTION_ONION_DB_PROOF_V2_PINS } from '../attest-pin.js';
import {
  databaseProofAnchorPoints,
  mempoolSpaceBlockUrl,
  type DatabaseProofPin,
} from '../db-proof.js';

const SNAPSHOT_PIN = PRODUCTION_ONION_DB_PROOF_V2_PINS[0];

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
