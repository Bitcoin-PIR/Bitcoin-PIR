import { describe, it, expect } from 'vitest';
import { findEntryInOnionPirIndexResult, TagMatches } from '../scan.js';

// ─── Helpers ─────────────────────────────────────────────────────────────────

/** Write a u64 LE into a buffer at the given offset. */
function writeU64LE(buf: Uint8Array, offset: number, val: bigint): void {
  const dv = new DataView(buf.buffer, buf.byteOffset);
  dv.setBigUint64(offset, val, true);
}

/** An 8-byte tag: `val` as a u64 LE. */
function tagBytes(val: bigint): Uint8Array {
  const tag = new Uint8Array(8);
  writeU64LE(tag, 0, val);
  return tag;
}

/** Write a u32 LE into a buffer at the given offset. */
function writeU32LE(buf: Uint8Array, offset: number, val: number): void {
  const dv = new DataView(buf.buffer, buf.byteOffset);
  dv.setUint32(offset, val, true);
}

/** Write a u16 LE into a buffer at the given offset. */
function writeU16LE(buf: Uint8Array, offset: number, val: number): void {
  const dv = new DataView(buf.buffer, buf.byteOffset);
  dv.setUint16(offset, val, true);
}

// ─── findEntryInOnionPirIndexResult ──────────────────────────────────────────

describe('findEntryInOnionPirIndexResult', () => {
  // OnionPIR layout: 8B tag + 4B entryId + 2B byteOffset + 1B numEntries = 15 bytes
  const SLOT_SIZE = 15;
  const BUCKET_SIZE = 256;

  it('finds matching tag and extracts entryId, byteOffset, numEntries', () => {
    // Use small bin for test
    const testBucketSize = 4;
    const data = new Uint8Array(testBucketSize * SLOT_SIZE);
    const tag = 0xFEDCBA9876543210n;

    // Write to slot 1
    const off = SLOT_SIZE;
    writeU64LE(data, off, tag);
    writeU32LE(data, off + 8, 12345);  // entryId
    writeU16LE(data, off + 12, 320);   // byteOffset
    data[off + 14] = 7;               // numEntries

    const result = findEntryInOnionPirIndexResult(data, tagBytes(tag), testBucketSize, SLOT_SIZE);
    expect(result).toEqual({ entryId: 12345, byteOffset: 320, numEntries: 7 });
  });

  it('skips zero tags', () => {
    const testBucketSize = 2;
    const data = new Uint8Array(testBucketSize * SLOT_SIZE);
    // Slot 0: tag = 0 (should be skipped even if searching for 0)
    // All zeros

    const result = findEntryInOnionPirIndexResult(data, tagBytes(0n), testBucketSize, SLOT_SIZE);
    expect(result).toBeNull();
  });

  it('returns null when tag not present', () => {
    const testBucketSize = 3;
    const data = new Uint8Array(testBucketSize * SLOT_SIZE);
    writeU64LE(data, 0, 0x1111n);
    writeU64LE(data, SLOT_SIZE, 0x2222n);

    const result = findEntryInOnionPirIndexResult(data, tagBytes(0x9999n), testBucketSize, SLOT_SIZE);
    expect(result).toBeNull();
  });

  it('finds a tag of arbitrary bytes, and refuses another tag or slot width', () => {
    const data = new Uint8Array(15);
    const tag = Uint8Array.from({ length: 8 }, (_, i) => i + 1);
    data.set(tag, 0);
    writeU32LE(data, 8, 98765);
    writeU16LE(data, 12, 5000);
    data[14] = 3;
    expect(findEntryInOnionPirIndexResult(data, tag, 1, 15)).toEqual({
      entryId: 98765,
      byteOffset: 5000,
      numEntries: 3,
    });
    // A tag or a slot of another width is an error, not a miss.
    const wide = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
    expect(() => findEntryInOnionPirIndexResult(data, wide, 1, 15)).toThrow('does not match');
    expect(() => findEntryInOnionPirIndexResult(new Uint8Array(23), wide, 1, 23)).toThrow(
      'does not match',
    );
    expect(() => findEntryInOnionPirIndexResult(new Uint8Array(23), tagBytes(1n), 1, 23)).toThrow(
      'does not match',
    );
  });

  it('returns the first of two slots with the queried tag; TagMatches flags them', () => {
    const data = new Uint8Array(3 * SLOT_SIZE);
    writeU64LE(data, 0, 0xabcdn);
    writeU32LE(data, 8, 1);
    writeU64LE(data, 2 * SLOT_SIZE, 0xabcdn);
    writeU32LE(data, 2 * SLOT_SIZE + 8, 2);
    expect(findEntryInOnionPirIndexResult(data, tagBytes(0xabcdn), 3, SLOT_SIZE)?.entryId).toBe(1);
    const two = new TagMatches();
    two.scan(data, tagBytes(0xabcdn), SLOT_SIZE);
    expect(two.ambiguous).toBe(true);

    // The same slot seen twice (one bin probed twice) is one match, and an
    // empty slot is none.
    const one = new Uint8Array(3 * SLOT_SIZE);
    writeU64LE(one, SLOT_SIZE, 0xabcdn);
    writeU32LE(one, SLOT_SIZE + 8, 1);
    const twice = new TagMatches();
    twice.scan(one, tagBytes(0xabcdn), SLOT_SIZE);
    twice.scan(one, tagBytes(0xabcdn), SLOT_SIZE);
    expect(twice.ambiguous).toBe(false);
    const empty = new TagMatches();
    empty.scan(new Uint8Array(3 * SLOT_SIZE), tagBytes(0n), SLOT_SIZE);
    expect(empty.ambiguous).toBe(false);
  });

  it('reads the builder whale flag as a whale (numEntries 0)', () => {
    const data = new Uint8Array(SLOT_SIZE);
    writeU64LE(data, 0, 0xabcdn);
    data[14] = 0x40; // builder whale marker, entryId and byteOffset are 0

    const result = findEntryInOnionPirIndexResult(data, tagBytes(0xabcdn), 1, SLOT_SIZE);
    expect(result).toEqual({ entryId: 0, byteOffset: 0, numEntries: 0 });
  });
});
