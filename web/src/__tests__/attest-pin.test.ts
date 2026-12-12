import { describe, expect, it, vi } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AMD_MILAN_ARK_FINGERPRINT,
  AMD_MILAN_ARK_FINGERPRINT_HEX,
  AMD_TURIN_ARK_FINGERPRINT,
  AMD_TURIN_ARK_FINGERPRINT_HEX,
  PIR1_PIN,
  PIR2_MACBOOK_PIN,
  PIR2_TIER3_PIN,
  PRODUCTION_DB_PROOF_PINS,
  PRODUCTION_ONION_DB_PROOF_V2_PINS,
  PRODUCTION_ONIONPIR_DB_PROOF_PINS,
  PRODUCTION_ORAM_DB_PROOF_V2_PINS,
  applySevSnpPlatformFloor,
  pinAcceptsBinary,
} from '../attest-pin.js';

describe('pinAcceptsBinary', () => {
  it('accepts only the pinned build when no transition is set', () => {
    const pin = { binarySha256Hex: 'aa'.repeat(32) };
    expect(pinAcceptsBinary(pin, 'aa'.repeat(32))).toBe(true);
    expect(pinAcceptsBinary(pin, 'AA'.repeat(32))).toBe(true);
    expect(pinAcceptsBinary(pin, 'bb'.repeat(32))).toBe(false);
  });

  it('accepts the transition build as well while a switch is in progress', () => {
    const pin = { binarySha256Hex: 'aa'.repeat(32), transitionBinarySha256Hex: 'bb'.repeat(32) };
    expect(pinAcceptsBinary(pin, 'aa'.repeat(32))).toBe(true);
    expect(pinAcceptsBinary(pin, 'bb'.repeat(32))).toBe(true);
    expect(pinAcceptsBinary(pin, 'cc'.repeat(32))).toBe(false);
  });

  it('never accepts on an empty pin', () => {
    expect(pinAcceptsBinary({}, '')).toBe(false);
    expect(pinAcceptsBinary({ binarySha256Hex: '', transitionBinarySha256Hex: ' ' }, '')).toBe(false);
  });
});

describe('applySevSnpPlatformFloor', () => {
  const policy = () => ({
    setMinTcb: vi.fn(),
    setRequireAliasCheckComplete: vi.fn(),
    setRequiredMitVectorBits: vi.fn(),
  });

  it('holds reports chained to the Milan ARK to the Milan floor', () => {
    expect(Array.from(AMD_MILAN_ARK_FINGERPRINT, (b) => b.toString(16).padStart(2, '0')).join(''))
      .toBe(AMD_MILAN_ARK_FINGERPRINT_HEX);
    const p = policy();
    applySevSnpPlatformFloor(p, AMD_MILAN_ARK_FINGERPRINT);
    expect(p.setMinTcb).toHaveBeenCalledWith(4, 0, 29, 222);
    expect(p.setRequireAliasCheckComplete).toHaveBeenCalledWith(true);
    expect(p.setRequiredMitVectorBits).toHaveBeenCalledWith(0b110);
  });

  it('leaves the Turin and unpinned policies unchanged', () => {
    for (const ark of [AMD_TURIN_ARK_FINGERPRINT, null, undefined]) {
      const p = policy();
      applySevSnpPlatformFloor(p, ark);
      expect(p.setMinTcb).not.toHaveBeenCalled();
      expect(p.setRequireAliasCheckComplete).not.toHaveBeenCalled();
      expect(p.setRequiredMitVectorBits).not.toHaveBeenCalled();
    }
  });
});

function collectActiveMarkdown(dir: string, repoRoot: string, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'target' || entry.name === '.git' || entry.name === 'vendor') {
      continue;
    }
    const full = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      collectActiveMarkdown(full, repoRoot, out);
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      const rel = relative(repoRoot, full).replace(/\\/g, '/');
      if (
        !rel.startsWith('docs/history/') &&
        !rel.startsWith('docs/data-retention/') &&
        rel !== 'web/public/wasm/BUILD_PROVENANCE.md'
      ) {
        out.push(rel);
      }
    }
  }
}

describe('pin prose hygiene', () => {
  it('never copies attest-pin hex identities into active markdown prose', () => {
    const __dirname = dirname(fileURLToPath(import.meta.url));
    const repoRoot = resolve(__dirname, '../../..');
    const candidates = new Set<string>();
    const addHex = (s?: string) => {
      if (!s) return;
      const lower = s.toLowerCase();
      if (/^[0-9a-f]{40,}$/.test(lower) && !/^0+$/.test(lower)) {
        candidates.add(lower);
      }
    };
    addHex(AMD_TURIN_ARK_FINGERPRINT_HEX);
    addHex(AMD_MILAN_ARK_FINGERPRINT_HEX);
    for (const pin of [PIR1_PIN, PIR2_MACBOOK_PIN, PIR2_TIER3_PIN]) {
      addHex(pin.measurementHex);
      addHex(pin.binarySha256Hex);
      addHex(pin.transitionBinarySha256Hex);
    }
    for (const pin of [
      ...PRODUCTION_DB_PROOF_PINS,
      ...PRODUCTION_ONION_DB_PROOF_V2_PINS,
      ...PRODUCTION_ONIONPIR_DB_PROOF_PINS,
      ...PRODUCTION_ORAM_DB_PROOF_V2_PINS,
    ]) {
      addHex(pin.fromBlockHashHex);
      addHex(pin.fromMuhashHex);
      addHex(pin.blockHashHex);
      addHex(pin.muhashHex);
      addHex(pin.bucketSuperRootHex);
      addHex(pin.onionSuperRootHex);
      addHex(pin.paramsHashHex);
      addHex(pin.builderBinarySha256Hex);
      addHex(pin.builderGitCommit);
    }
    const mdFiles: string[] = [];
    collectActiveMarkdown(repoRoot, repoRoot, mdFiles);
    for (const rel of mdFiles) {
      const text = readFileSync(resolve(repoRoot, rel), 'utf-8').toLowerCase();
      for (const hex of candidates) {
        expect(text, `${rel} contains copied pin ${hex}`).not.toContain(hex);
      }
    }
  });
});
