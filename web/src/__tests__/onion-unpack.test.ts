/**
 * Vitest cross-language harness for `web/src/onion-unpack.ts` mirroring
 * the 8 Rust unit tests at `crates/protocol/core/src/onion_unpack.rs`. Failure
 * modes the suite covers:
 *
 *   - bits_per_coeff math (default + edge cases)
 *   - pack/unpack round-trip on full + short payloads
 *   - unpack rejects truncated / N-mismatch inputs
 *   - a second non-default config (N=4096) to catch hardcoded 13-bit
 *     assumptions
 *
 * Keeping the Rust tests and TS tests aligned is what lets the web
 * client decode plaintexts byte-for-byte the same as `pir-sdk-client`
 * — a prerequisite for the cross-language wire-leakage diff that
 * `web/src/__tests__/onion_leakage_diff.test.ts` runs against the
 * Rust reference.
 */

import { describe, it, expect } from 'vitest';
import { bitsPerCoeff, unpackOnionPlaintext } from '../onion-unpack.js';

/** Default OnionPIRv2 `CONFIG_N2048_K1` post-port shape. */
const N = 2048;
const ENTRY_SIZE = 3328;

function synthesizeWireBytes(coeffs: BigUint64Array): Uint8Array {
  const out = new Uint8Array(4 + 8 * coeffs.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, coeffs.length, true);
  for (let i = 0; i < coeffs.length; i++) {
    dv.setBigUint64(4 + i * 8, coeffs[i], true);
  }
  return out;
}

/**
 * Pack `bytes` into `polyDegree` `u64` coefficients (returned as
 * `BigUint64Array`).
 *
 * Output length is exactly `polyDegree`. Bytes past `entrySize` are
 * silently truncated — caller's responsibility to know `entrySize`.
 * Inverse of `unpackOnionPlaintext`; mirrors the Rust
 * `pack_bytes_into_coefficients`.
 */
function packBytesIntoCoefficients(
  bytes: Uint8Array,
  entrySize: number,
  polyDegree: number,
): BigUint64Array {
  const bpc = bitsPerCoeff(entrySize, polyDegree);
  if (bpc === null) {
    throw new Error(
      `packBytesIntoCoefficients: entrySize ${entrySize} * 8 must be a multiple of polyDegree ${polyDegree}`,
    );
  }
  const bpcBig = BigInt(bpc);
  const mask = (1n << bpcBig) - 1n;
  const out = new BigUint64Array(polyDegree);

  let buffer = 0n;
  let offset = 0n; // bit count in `buffer`
  let coeffIdx = 0;

  const take = Math.min(bytes.length, entrySize);
  for (let i = 0; i < take; i++) {
    buffer |= BigInt(bytes[i]) << offset;
    offset += 8n;
    while (offset >= bpcBig) {
      if (coeffIdx >= polyDegree) {
        // Unreachable for valid params + bytes.length ≤ entrySize, but
        // guard anyway.
        return out;
      }
      out[coeffIdx] = buffer & mask;
      coeffIdx += 1;
      buffer >>= bpcBig;
      offset -= bpcBig;
    }
  }
  // Flush trailing partial buffer. If `bytes.length === entrySize`
  // and the bits align cleanly, `offset` is zero here and this is a
  // no-op.
  if (offset > 0n && coeffIdx < polyDegree) {
    out[coeffIdx] = buffer & mask;
  }
  return out;
}

describe('onion-unpack', () => {
  it('bitsPerCoeff(default config) === 13', () => {
    expect(bitsPerCoeff(ENTRY_SIZE, N)).toBe(13);
  });

  it('bitsPerCoeff returns null on inconsistent params', () => {
    // 3329 * 8 = 26632 not divisible by 2048 → null.
    expect(bitsPerCoeff(3329, N)).toBeNull();
    expect(bitsPerCoeff(ENTRY_SIZE, 0)).toBeNull();
  });

  it('round-trips a full-length payload', () => {
    const payload = new Uint8Array(ENTRY_SIZE);
    for (let i = 0; i < ENTRY_SIZE; i++) payload[i] = i % 251;

    const coeffs = packBytesIntoCoefficients(payload, ENTRY_SIZE, N);
    expect(coeffs.length).toBe(N);
    // Every coefficient fits within 13 bits.
    const max13 = (1n << 13n) - 1n;
    for (let i = 0; i < coeffs.length; i++) {
      expect(coeffs[i] <= max13).toBe(true);
    }

    const wire = synthesizeWireBytes(coeffs);
    const recovered = unpackOnionPlaintext(wire, N, ENTRY_SIZE);
    expect(recovered).not.toBeNull();
    expect(recovered!.length).toBe(ENTRY_SIZE);
    expect(Array.from(recovered!)).toEqual(Array.from(payload));
  });

  it('round-trips a short payload (zero-pads the tail)', () => {
    const payload = new Uint8Array(100);
    for (let i = 0; i < 100; i++) payload[i] = i;

    const coeffs = packBytesIntoCoefficients(payload, ENTRY_SIZE, N);
    const wire = synthesizeWireBytes(coeffs);
    const recovered = unpackOnionPlaintext(wire, N, ENTRY_SIZE);
    expect(recovered).not.toBeNull();
    expect(recovered!.length).toBe(ENTRY_SIZE);
    expect(Array.from(recovered!.slice(0, 100))).toEqual(Array.from(payload));
    for (let i = 100; i < ENTRY_SIZE; i++) {
      expect(recovered![i]).toBe(0);
    }
  });

  it('unpack rejects short input', () => {
    const short = new Uint8Array(4 + 8 * N - 1);
    expect(unpackOnionPlaintext(short, N, ENTRY_SIZE)).toBeNull();
  });

  it('unpack rejects N mismatch', () => {
    const wire = new Uint8Array(4 + 8 * N);
    const dv = new DataView(wire.buffer);
    dv.setUint32(0, 4096, true); // claim N=4096
    expect(unpackOnionPlaintext(wire, N, ENTRY_SIZE)).toBeNull();
  });

  it('round-trips at N=4096, entry_size=7680 (CONFIG_N4096_K1_COMP)', () => {
    const entrySize = 7680;
    const polyDegree = 4096;
    expect(bitsPerCoeff(entrySize, polyDegree)).toBe(15);

    const payload = new Uint8Array(entrySize);
    for (let i = 0; i < entrySize; i++) payload[i] = i % 251;

    const coeffs = packBytesIntoCoefficients(payload, entrySize, polyDegree);
    expect(coeffs.length).toBe(polyDegree);
    for (const coeff of coeffs) expect(coeff < (1n << 15n)).toBe(true);
    const recovered = unpackOnionPlaintext(
      synthesizeWireBytes(coeffs), polyDegree, entrySize,
    );
    expect(recovered).not.toBeNull();
    expect(Array.from(recovered!)).toEqual(Array.from(payload));
  });

  it('round-trips at N=4096, entry_size=19968 (CONFIG_N4096_K2_MP)', () => {
    const N4096 = 4096;
    const ENTRY_19968 = 19968;
    expect(bitsPerCoeff(ENTRY_19968, N4096)).toBe(39);

    const payload = new Uint8Array(ENTRY_19968);
    for (let i = 0; i < ENTRY_19968; i++) payload[i] = i & 0xff;

    const coeffs = packBytesIntoCoefficients(payload, ENTRY_19968, N4096);
    expect(coeffs.length).toBe(N4096);
    const wire = synthesizeWireBytes(coeffs);
    const recovered = unpackOnionPlaintext(wire, N4096, ENTRY_19968);
    expect(recovered).not.toBeNull();
    expect(Array.from(recovered!)).toEqual(Array.from(payload));
  });
});
