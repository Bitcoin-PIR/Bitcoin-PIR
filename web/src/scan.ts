/**
 * `numEntries` byte the OnionPIR builder writes for a whale (more than 100
 * UTXOs, excluded from the CHUNK level), with entryId = 0 and byteOffset = 0.
 */
export const ONION_WHALE_NUM_ENTRIES = 0x40;

/**
 * Tracks, over the INDEX bins probed for one script, whether two slots carry
 * its fingerprint tag with different payloads. A slot holds no script key,
 * so the client cannot tell which of the two is the script's. The query then
 * runs as for any found script (the first match is used, so the rounds on
 * the wire are those of an unambiguous query) and its result is returned
 * unverified. Mirror of `crates/sdk/client/src/tag_matches.rs`; a database
 * build refuses two keys with one tag (`tools/db-builder/src/tag_check.rs`).
 */
export class TagMatches {
  private first: Uint8Array | null = null;
  ambiguous = false;

  /** Scan one probed bin: `slotSize`-byte slots, each `tag || payload`. An
   * all-zero slot is empty; the same slot seen twice (the two cuckoo bins of
   * a script can be one bin) is one match. */
  scan(bin: Uint8Array, tag: bigint | Uint8Array, slotSize: number): void {
    let expected: Uint8Array;
    if (typeof tag === 'bigint') {
      expected = new Uint8Array(8);
      new DataView(expected.buffer).setBigUint64(0, tag, true);
    } else {
      expected = tag;
    }
    if (slotSize <= expected.length) return;
    for (let off = 0; off + slotSize <= bin.length; off += slotSize) {
      let matches = true;
      let nonZero = false;
      for (let i = 0; i < slotSize; i++) {
        if (i < expected.length && bin[off + i] !== expected[i]) matches = false;
        if (bin[off + i] !== 0) nonZero = true;
      }
      if (!matches || !nonZero) continue;
      const payload = bin.subarray(off + expected.length, off + slotSize);
      if (!this.first) {
        this.first = payload.slice();
      } else if (payload.some((b, i) => b !== this.first![i])) {
        this.ambiguous = true;
      }
    }
  }
}

/**
 * Scan an OnionPIR INDEX result for an 8-byte tag (a DB V2 tag as a bigint, a
 * DB V3 tag as bytes). A tag or a slot of another width throws: that is not
 * "not found". The first matching slot is returned; `TagMatches` flags a
 * script with two different ones.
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
      return {
        entryId: dv.getUint32(off + tagLength, true),
        byteOffset: dv.getUint16(off + tagLength + 4, true),
        numEntries: data[off + tagLength + 6] === ONION_WHALE_NUM_ENTRIES
          ? 0
          : data[off + tagLength + 6],
      };
    }
  }
  return null;
}
