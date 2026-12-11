import { describe, expect, it } from 'vitest';
import { bytesToHex, sha256 } from '../hash.js';
import { computeParentN, ZERO_HASH } from '../merkle.js';
import {
  entryLeafHash,
  indexLeafHash,
  IN_BIN_LEVELS,
  PATH_BYTES,
  payloadBytes,
  rootOfTop,
  superRoot,
  verifyPath,
} from '../onion-merkle-v3.js';

/** All levels of the tree over `leaves`, as `pir_core::onion_merkle_v3::Tree`. */
function buildLevels(leaves: Uint8Array[]): Uint8Array[][] {
  const levels = [leaves];
  while (levels.length <= IN_BIN_LEVELS || levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) next.push(computeParentN([prev[i], prev[i + 1] ?? ZERO_HASH]));
    levels.push(next);
  }
  return levels;
}

function pathOf(levels: Uint8Array[][], leaf: number): Uint8Array {
  const out = new Uint8Array(PATH_BYTES);
  for (let level = 0; level < IN_BIN_LEVELS; level++) {
    out.set(levels[level][(leaf >> level) ^ 1] ?? ZERO_HASH, level * 32);
  }
  return out;
}

const leaves = (n: number) =>
  Array.from({ length: n }, (_, i) => entryLeafHash(i, new Uint8Array(40).fill(i & 0xff)));

describe('DB V3 OnionPIR in-bin Merkle primitives', () => {
  // Shared with `pir_core::onion_merkle_v3::tests::golden_vectors`; the
  // values come from an independent implementation.
  it('matches the Rust golden vectors', () => {
    const payload = Uint8Array.from({ length: 7424 }, (_, i) => (i * 31 + 7) & 0xff);
    expect(bytesToHex(indexLeafHash(74, 7_174, payload))).toBe(
      '37209ad65a7b2bc1ab26ff263d7036815a4f0ce36f4a0d9d05e2e393b5f5193b',
    );
    expect(bytesToHex(entryLeafHash(421_199, payload))).toBe(
      '2cf9a9c6b9bb4c3db4080cea04f78cb54fe7a5b52e874c7e2470954d34ee425f',
    );
    const levels = buildLevels(leaves(600));
    const top = levels[IN_BIN_LEVELS];
    const root = levels[levels.length - 1][0];
    expect(top.length).toBe(3);
    expect(bytesToHex(root)).toBe('63cfb22d65aafb8d5de42d987be721851b1f562c65b4d03d26070f971eacff48');
    expect(bytesToHex(rootOfTop(top)!)).toBe(bytesToHex(root));
    expect(bytesToHex(sha256(pathOf(levels, 599)))).toBe(
      'aa4484e9dc98dbe17938587e1bb9db254d5d3b8699c395e1c6777bd6470eb703',
    );
    expect(bytesToHex(superRoot([root, top[0]], top[1]))).toBe(
      '8b3ee59b197c5d69e8ad70daf25681fd8c08a214faedc9fdaec53e4627e8d226',
    );
    expect(payloadBytes(7_680)).toBe(7_424);
    expect(payloadBytes(256)).toBeNull();
    expect(rootOfTop([])).toBeNull();
  });

  it('verifies every leaf of trees around the size boundaries', () => {
    for (const n of [1, 2, 3, 255, 256, 257, 513]) {
      const all = leaves(n);
      const levels = buildLevels(all);
      const top = levels[IN_BIN_LEVELS];
      expect(top.length).toBe(Math.ceil(n / 256));
      for (let i = 0; i < n; i++) {
        expect(verifyPath(all[i], i, pathOf(levels, i), top)).toBe(true);
      }
    }
  });

  it('rejects a wrong leaf, position, path or tree-top', () => {
    const all = leaves(600);
    const levels = buildLevels(all);
    const top = levels[IN_BIN_LEVELS];
    const path = pathOf(levels, 300);
    expect(verifyPath(all[300], 300, path, top)).toBe(true);
    expect(verifyPath(all[301], 300, path, top)).toBe(false);
    for (const index of [301, 300 - 256, 300 + 256, 300 + 3 * 256, -1, 2 ** 32, 300.5]) {
      expect(verifyPath(all[300], index, path, top)).toBe(false);
    }
    for (let level = 0; level < IN_BIN_LEVELS; level++) {
      const bad = path.slice();
      bad[level * 32] ^= 1;
      expect(verifyPath(all[300], 300, bad, top)).toBe(false);
    }
    expect(verifyPath(all[300], 300, path.subarray(1), top)).toBe(false);
    const badTop = top.map((h) => h.slice());
    badTop[1][0] ^= 1;
    expect(verifyPath(all[300], 300, path, badTop)).toBe(false);
  });
});
