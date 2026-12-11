/**
 * DB V3 OnionPIR Merkle proofs carried inside the bins. Mirrors
 * `pir_core::onion_merkle_v3` (docs/DB_V3_DESIGN.md §3).
 *
 * Every OnionPIR plaintext of a DB V3 database — an INDEX bin or a packed
 * CHUNK entry — is `payload || path`: the last `PATH_BYTES` hold the sibling
 * hashes of the bottom `IN_BIN_LEVELS` levels of a binary Merkle tree, leaf
 * level first. There are 75 INDEX trees, one per PBC group over its bins,
 * and one CHUNK tree over all packed entries. A leaf hash binds the leaf's
 * position and covers the payload only. A node without a right-hand sibling
 * is paired with the zero hash.
 */

import { sha256 } from './hash.js';
import { computeParentN, ZERO_HASH } from './merkle.js';

/** Levels of sibling hashes stored inside a bin. */
export const IN_BIN_LEVELS = 8;
/** Bytes at the end of a bin that hold its path. */
export const PATH_BYTES = IN_BIN_LEVELS * 32;

const INDEX_LEAF_DOMAIN = new TextEncoder().encode('BPIR_ONION_INDEX_V3\0');
const ENTRY_LEAF_DOMAIN = new TextEncoder().encode('BPIR_ONION_ENTRY_V3\0');
const SUPER_ROOT_DOMAIN = new TextEncoder().encode('BPIR_ONION_SUPER_ROOT_V3\0');

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function le(value: number, bytes: number): Uint8Array {
  const out = new Uint8Array(bytes);
  for (let i = 0; i < bytes; i++) out[i] = (value >>> (8 * i)) & 0xff;
  return out;
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Payload bytes of a bin of `entrySize` bytes; `null` when the path would
 * leave no payload. */
export function payloadBytes(entrySize: number): number | null {
  return entrySize > PATH_BYTES ? entrySize - PATH_BYTES : null;
}

/** Leaf hash of INDEX bin `bin` of PBC group `group`. */
export function indexLeafHash(group: number, bin: number, payload: Uint8Array): Uint8Array {
  return sha256(concat([INDEX_LEAF_DOMAIN, le(group, 2), le(bin, 4), payload]));
}

/** Leaf hash of packed CHUNK entry `entryId`. */
export function entryLeafHash(entryId: number, payload: Uint8Array): Uint8Array {
  return sha256(concat([ENTRY_LEAF_DOMAIN, le(entryId, 4), payload]));
}

/** The root a database proof commits to: the INDEX roots in group order,
 * then the CHUNK root. */
export function superRoot(indexRoots: Uint8Array[], chunkRoot: Uint8Array): Uint8Array {
  return sha256(concat([SUPER_ROOT_DOMAIN, ...indexRoots, chunkRoot]));
}

/** Root of the tree whose level-`IN_BIN_LEVELS` nodes are `top`. */
export function rootOfTop(top: Uint8Array[]): Uint8Array | null {
  let level = top;
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(computeParentN([level[i], level[i + 1] ?? ZERO_HASH]));
    }
    level = next;
  }
  return level[0] ?? null;
}

/** Whether `path` leads from leaf `index` with hash `leaf` to its node in
 * `top`, the level-`IN_BIN_LEVELS` nodes of the leaf's tree. */
export function verifyPath(
  leaf: Uint8Array,
  index: number,
  path: Uint8Array,
  top: Uint8Array[],
): boolean {
  if (path.length !== PATH_BYTES || !Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    return false;
  }
  let hash = leaf;
  for (let level = 0; level < IN_BIN_LEVELS; level++) {
    const sibling = path.subarray(level * 32, (level + 1) * 32);
    hash = Math.floor(index / 2 ** level) % 2 === 0
      ? computeParentN([hash, sibling])
      : computeParentN([sibling, hash]);
  }
  const node = top[Math.floor(index / 2 ** IN_BIN_LEVELS)];
  return node !== undefined && equal(node, hash);
}
