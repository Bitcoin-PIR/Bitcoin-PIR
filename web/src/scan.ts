/**
 * `numEntries` byte the OnionPIR builder writes for a whale (more than 100
 * UTXOs, excluded from the CHUNK level), with entryId = 0 and byteOffset = 0.
 */
export const ONION_WHALE_NUM_ENTRIES = 0x40;

/**
 * Scan an OnionPIR INDEX result for an 8- or 16-byte tag. A tag and a slot
 * size of different schemas throw: that is not "not found".
 */
export function findEntryInOnionPirIndexResult(
  data: Uint8Array,
  expectedTag: bigint | Uint8Array,
  slotsPerBin: number,
  slotSize: number,
): { entryId: number; byteOffset: number; numEntries: number } | null {
  const tagLength = slotSize - 7;
  const givenLength = typeof expectedTag === 'bigint' ? 8 : expectedTag.length;
  if ((tagLength !== 8 && tagLength !== 16) || givenLength !== tagLength) {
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
