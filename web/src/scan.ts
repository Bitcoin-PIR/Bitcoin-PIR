/**
 * `numEntries` byte the OnionPIR builder writes for a whale (more than 100
 * UTXOs, excluded from the CHUNK level), with entryId = 0 and byteOffset = 0.
 */
export const ONION_WHALE_NUM_ENTRIES = 0x40;

/**
 * Two INDEX slots among the bins probed for one script carry that script's
 * fingerprint tag and point to different data. A slot holds no script key, so
 * the client cannot tell which is the script's: it refuses the batch instead
 * of taking the first. (The two cuckoo bins of a script can be one bin; the
 * same slot seen twice is not ambiguous.) A database build refuses two keys
 * with one tag (`tools/db-builder/src/tag_check.rs`).
 */
export const AMBIGUOUS_INDEX_ENTRY =
  'two INDEX slots carry the queried fingerprint tag; the entry is ambiguous';

type OnionIndexEntry = { entryId: number; byteOffset: number; numEntries: number };

/** Whether two INDEX slots point to the same data. */
export function sameOnionIndexEntry(a: OnionIndexEntry, b: OnionIndexEntry): boolean {
  return a.entryId === b.entryId && a.byteOffset === b.byteOffset && a.numEntries === b.numEntries;
}

/**
 * Scan an OnionPIR INDEX result for an 8-byte tag (a DB V2 tag as a bigint, a
 * DB V3 tag as bytes). A tag or a slot of another width throws: that is not
 * "not found". Two matching slots that point to different data throw
 * `AMBIGUOUS_INDEX_ENTRY`.
 */
export function findEntryInOnionPirIndexResult(
  data: Uint8Array,
  expectedTag: bigint | Uint8Array,
  slotsPerBin: number,
  slotSize: number,
): { entryId: number; byteOffset: number; numEntries: number } | null {
  const tagLength = slotSize - 7;
  const givenLength = typeof expectedTag === 'bigint' ? 8 : expectedTag.length;
  if (tagLength !== 8 || givenLength !== tagLength) {
    throw new Error(
      `Onion INDEX slot size ${slotSize} does not match a ${givenLength}-byte tag`,
    );
  }
  let expected: Uint8Array;
  if (typeof expectedTag === 'bigint') {
    expected = new Uint8Array(8);
    new DataView(expected.buffer).setBigUint64(0, expectedTag, true);
  } else {
    expected = expectedTag;
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let found: { entryId: number; byteOffset: number; numEntries: number } | null = null;
  for (let slot = 0; slot < slotsPerBin; slot++) {
    const off = slot * slotSize;
    if (off + slotSize > data.length) break;
    let matches = true;
    let nonZero = false;
    for (let i = 0; i < tagLength; i++) {
      if (data[off + i] !== expected[i]) matches = false;
      if (data[off + i] !== 0) nonZero = true;
    }
    if (matches && nonZero) {
      const entry = {
        entryId: dv.getUint32(off + tagLength, true),
        byteOffset: dv.getUint16(off + tagLength + 4, true),
        numEntries: data[off + tagLength + 6] === ONION_WHALE_NUM_ENTRIES
          ? 0
          : data[off + tagLength + 6],
      };
      if (found && !sameOnionIndexEntry(found, entry)) throw new Error(AMBIGUOUS_INDEX_ENTRY);
      found = entry;
    }
  }
  return found;
}
