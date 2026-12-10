import { describe, expect, it } from 'vitest';
import {
  bytesToHex,
  computeTagV3,
  cuckooHashV3,
  deriveCuckooKeyGeneric,
  deriveGroupsV3,
  scriptHashV3,
} from '../hash.js';

describe('DB V3 hash parity', () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i);

  it('matches the Rust known-answer vectors', () => {
    expect(deriveGroupsV3(key)).toEqual([18, 41, 51]);
    const cuckooKey = deriveCuckooKeyGeneric(0x71a2ef38b4c90d15n, 3, 1);
    expect(cuckooKey).toBe(0xa6bd4e9214b7a32fn);
    expect(cuckooHashV3(key, cuckooKey, 1009)).toBe(972);
    expect(bytesToHex(computeTagV3(0x0123456789abcdefn, key))).toBe(
      '202990337bb3fdb746dabc2551bc1bbe',
    );
    expect(bytesToHex(scriptHashV3(new Uint8Array()))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
  });

  it('rejects V2-sized keys', () => {
    expect(() => deriveGroupsV3(new Uint8Array(20))).toThrow();
    expect(() => cuckooHashV3(new Uint8Array(20), 1n, 10)).toThrow();
    expect(() => computeTagV3(1n, new Uint8Array(20))).toThrow();
  });
});
