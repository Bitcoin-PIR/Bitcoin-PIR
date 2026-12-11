import { afterEach, describe, expect, it, vi } from 'vitest';
import { BufferingLeakageRecorder } from '../leakage.js';
import { K, K_CHUNK } from '../constants.js';
import { computeTag, deriveCuckooKeyGeneric, cuckooHash, deriveGroups, sha256, splitmix64 } from '../hash.js';
import { computeParentN } from '../merkle.js';
import { OnionPirWebClient } from '../onionpir_client.js';

vi.mock('../sdk-bridge.js', () => ({
  requireSdkWasm: () => {
    throw new Error('unexpected sdk-bridge call');
  },
}));

const ENTRY_SIZE = 64;
const POLY_DEGREE = 64;
const ARITY = 2;
const BINS = 2;
const MASK64 = 0xffffffffffffffffn;
const TAG_SEED = 0x1111111111111111n;
const INDEX_SEED = 0x2222222222222222n;
const CHUNK_SEED = 0x3333333333333333n;

function packOnionPlaintext(entry: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + POLY_DEGREE * 8);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, POLY_DEGREE, true);
  for (let i = 0; i < POLY_DEGREE; i++) {
    dv.setBigUint64(4 + i * 8, BigInt(i < entry.length ? entry[i] : 0), true);
  }
  return out;
}

function encodeFrame(opcode: number, body: Uint8Array): Uint8Array {
  const frame = new Uint8Array(4 + 1 + body.length);
  new DataView(frame.buffer).setUint32(0, 1 + body.length, true);
  frame[4] = opcode;
  frame.set(body, 5);
  return frame;
}

function encodeBatchReply(opcode: number, roundId: number, payloads: Uint8Array[]): Uint8Array {
  let bodyLen = 3;
  for (const p of payloads) bodyLen += 4 + p.length;
  const body = new Uint8Array(bodyLen);
  const dv = new DataView(body.buffer);
  dv.setUint16(0, roundId, true);
  body[2] = payloads.length;
  let pos = 3;
  for (const p of payloads) {
    dv.setUint32(pos, p.length, true);
    pos += 4;
    body.set(p, pos);
    pos += p.length;
  }
  return encodeFrame(opcode, body);
}

function decodeBatchQueries(frame: Uint8Array): { roundId: number; queries: Uint8Array[] } {
  const dv = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const roundId = dv.getUint16(5, true);
  const numGroups = frame[7];
  let pos = 8;
  const queries: Uint8Array[] = [];
  for (let i = 0; i < numGroups; i++) {
    const len = dv.getUint32(pos, true);
    pos += 4;
    queries.push(frame.slice(pos, pos + len));
    pos += len;
  }
  return { roundId, queries };
}

function makeQueryBytes(bin: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, bin, true);
  return b;
}

function readQueryBin(q: Uint8Array): number {
  return new DataView(q.buffer, q.byteOffset, q.byteLength).getUint32(0, true);
}

type ScenarioMode = 'found-h0' | 'found-h1' | 'not-found' | 'whale';

interface MockState {
  targetHash: Uint8Array;
  mode: ScenarioMode;
  sentFrames: Uint8Array[];
}

function buildScenario(targetHash: Uint8Array, mode: ScenarioMode) {
  const tag = computeTag(TAG_SEED, targetHash);
  const targetGroup = deriveGroups(targetHash)[0];
  const hPos = mode === 'found-h1' ? 1 : 0;
  const targetKey = deriveCuckooKeyGeneric(INDEX_SEED, targetGroup, hPos);
  const targetBin = cuckooHash(targetHash, targetKey, BINS);

  const indexBins: Uint8Array[][] = Array.from({ length: K }, () => [
    new Uint8Array(ENTRY_SIZE),
    new Uint8Array(ENTRY_SIZE),
  ]);

  if (mode !== 'not-found') {
    const slot = indexBins[targetGroup][targetBin];
    const dv = new DataView(slot.buffer);
    dv.setBigUint64(0, tag, true);
    dv.setUint32(8, 0, true); // entryId
    dv.setUint16(12, 0, true); // byteOffset
    slot[14] = mode === 'whale' ? 0x40 : 1; // numEntries (0x40 = whale)
  }

  const chunkEntry = new Uint8Array(ENTRY_SIZE);
  chunkEntry[0] = 1; // 1 UTXO
  chunkEntry[1] = 0xab; // txid[0]
  chunkEntry[33] = 0; // vout=0
  chunkEntry[34] = 50; // amount=50 sats

  const chunkBins: Uint8Array[][] = Array.from({ length: K_CHUNK }, () => [
    new Uint8Array(chunkEntry),
    new Uint8Array(chunkEntry),
  ]);

  // Build 155 2-leaf arity-2 trees (1 cached root level each).
  const treeTopParts: Uint8Array[] = [];
  const hdr = new Uint8Array(4);
  new DataView(hdr.buffer).setUint32(0, K + K_CHUNK, true);
  treeTopParts.push(hdr);
  const allRoots = new Uint8Array((K + K_CHUNK) * 32);

  for (let t = 0; t < K + K_CHUNK; t++) {
    const bins = t < K ? indexBins[t] : chunkBins[t - K];
    const root = computeParentN([sha256(bins[0]), sha256(bins[1])]);
    allRoots.set(root, t * 32);
    const entry = new Uint8Array(8 + 4 + 32);
    const dv = new DataView(entry.buffer);
    entry[0] = 1; // cacheFromLevel
    dv.setUint32(1, 3, true); // totalNodes
    dv.setUint16(5, ARITY, true);
    entry[7] = 1; // numLevels
    dv.setUint32(8, 1, true); // level 0 node count = 1 (root)
    entry.set(root, 12);
    treeTopParts.push(entry);
  }

  const totalTreeLen = treeTopParts.reduce((s, p) => s + p.length, 0);
  const treeTopsBlob = new Uint8Array(totalTreeLen);
  let off = 0;
  for (const part of treeTopParts) {
    treeTopsBlob.set(part, off);
    off += part.length;
  }

  const superRootHex = Array.from(sha256(allRoots), (b) => b.toString(16).padStart(2, '0')).join('');
  const treeTopsHashHex = Array.from(sha256(treeTopsBlob), (b) => b.toString(16).padStart(2, '0')).join('');

  const infoJson = JSON.stringify({
    index_bins_per_table: BINS,
    chunk_bins_per_table: BINS,
    index_k: K,
    chunk_k: K_CHUNK,
    tag_seed: TAG_SEED.toString(),
    index_dpf_n: 1,
    chunk_dpf_n: 1,
    index_slots_per_bin: 4,
    index_slot_size: 15,
    chunk_slots_per_bin: 3,
    chunk_slot_size: 44,
    role: 'primary',
    onionpir: {
      total_packed_entries: 1,
      index_bins_per_table: BINS,
      chunk_bins_per_table: BINS,
      tag_seed: TAG_SEED.toString(),
      index_master_seed: INDEX_SEED.toString(),
      chunk_master_seed: CHUNK_SEED.toString(),
      index_k: K,
      chunk_k: K_CHUNK,
      index_slots_per_bin: 4,
      index_slot_size: 15,
      chunk_slots_per_bin: 3,
      chunk_slot_size: 44,
    },
    onionpir_merkle: {
      arity: ARITY,
      super_root: superRootHex,
      tree_tops_hash: treeTopsHashHex,
      tree_tops_size: treeTopsBlob.length,
      index: { k: K, num_pt: 1 },
      data: { k: K_CHUNK, num_pt: 1 },
    },
  });

  return { indexBins, chunkBins, treeTopsBlob, infoJson };
}

async function runSingleScenario(mode: ScenarioMode) {
  const targetHash = new Uint8Array(20);
  targetHash[0] = 0x42;
  targetHash[19] = 0x07;
  const scenario = buildScenario(targetHash, mode);
  const state: MockState = { targetHash, mode, sentFrames: [] };

  (globalThis as { __onionpirWasmFactory?: unknown }).__onionpirWasmFactory = async () => ({
    OnionPirClient: class {
      id() { return 1; }
      exportSecretKey() { return new Uint8Array([1, 2, 3, 4]); }
      galoisKeys() { return new Uint8Array([5, 6]); }
      gswKey() { return new Uint8Array([7, 8]); }
      generateQuery(idx: number) { return makeQueryBytes(idx); }
      decryptResponse(resp: Uint8Array) { return resp; }
      delete() {}
    },
    createClientFromSecretKey() {
      return {
        id: () => 1,
        exportSecretKey: () => new Uint8Array([1, 2, 3, 4]),
        galoisKeys: () => new Uint8Array([5, 6]),
        gswKey: () => new Uint8Array([7, 8]),
        generateQuery: (idx: number) => makeQueryBytes(idx),
        decryptResponse: (resp: Uint8Array) => resp,
        delete: () => {},
      };
    },
    paramsInfo: (numEntries: number) => ({
      numEntries,
      entrySize: ENTRY_SIZE,
      numPlaintexts: 1,
      fstDimSz: 1,
      otherDimSz: 1,
      polyDegree: POLY_DEGREE,
      rnsModCount: 1,
      coeffValCnt: 1,
      dbSizeMB: 1,
      physicalSizeMB: 1,
    }),
    splitmix64: (x: number) => x,
    cuckooHashInt: () => 0,
    buildCuckooBs1: (entries: Uint32Array, keys: Uint32Array, numBins: number) => {
      const table = new Uint32Array(numBins).fill(0xffffffff);
      if (entries.length > 0 && keys.length >= 2) {
        const eid = entries[0];
        const key0 = (BigInt(keys[1]) << 32n) | BigInt(keys[0]);
        const bin = Number(splitmix64((BigInt(eid) ^ key0) & MASK64) % BigInt(numBins));
        table[bin] = eid;
      }
      return table;
    },
  });

  class ScenarioWebSocket {
    static OPEN = 1;
    static CLOSED = 3;
    binaryType = '';
    readyState = ScenarioWebSocket.OPEN;
    onopen: (() => void) | null = null;
    onerror: ((e: unknown) => void) | null = null;
    onmessage: ((e: { data: ArrayBuffer }) => void) | null = null;
    onclose: (() => void) | null = null;

    constructor(_url: string) {
      queueMicrotask(() => this.onopen?.());
    }

    private reply(frame: Uint8Array) {
      const buf = frame.buffer.slice(frame.byteOffset, frame.byteOffset + frame.byteLength) as ArrayBuffer;
      queueMicrotask(() => this.onmessage?.({ data: buf }));
    }

    send(data: Uint8Array) {
      const copy = new Uint8Array(data);
      state.sentFrames.push(copy);
      const op = copy[4];
      if (op === 0x03) {
        this.reply(encodeFrame(0x03, new TextEncoder().encode(scenario.infoJson)));
      } else if (op === 0x02 || op === 0x16) {
        this.reply(encodeFrame(op, new Uint8Array([0])));
      } else if (op === 0x50) {
        this.reply(encodeFrame(0x50, new Uint8Array(0)));
      } else if (op === 0x51) {
        const { roundId, queries } = decodeBatchQueries(copy);
        const replies = queries.map((q, qi) => {
          const g = Math.floor(qi / 2);
          const bin = readQueryBin(q) % BINS;
          return packOnionPlaintext(scenario.indexBins[g][bin]);
        });
        this.reply(encodeBatchReply(0x51, roundId, replies));
      } else if (op === 0x52) {
        const { roundId, queries } = decodeBatchQueries(copy);
        const replies = queries.map((q, g) => {
          const bin = readQueryBin(q) % BINS;
          return packOnionPlaintext(scenario.chunkBins[g][bin]);
        });
        this.reply(encodeBatchReply(0x52, roundId, replies));
      } else if (op === 0x54 || op === 0x56) {
        this.reply(encodeFrame(op, scenario.treeTopsBlob));
      } else if (op === 0x53 || op === 0x55) {
        const { roundId, queries } = decodeBatchQueries(copy);
        const replies = queries.map((_, g) => {
          const bins = op === 0x53 ? scenario.indexBins[g] : scenario.chunkBins[g];
          const row = new Uint8Array(ARITY * 32);
          row.set(sha256(bins[0]), 0);
          row.set(sha256(bins[1]), 32);
          return packOnionPlaintext(row);
        });
        this.reply(encodeBatchReply(op, roundId, replies));
      }
    }

    close() {
      this.readyState = ScenarioWebSocket.CLOSED;
      this.onclose?.();
    }
  }

  vi.stubGlobal('WebSocket', ScenarioWebSocket);

  const recorder = new BufferingLeakageRecorder();
  const client = new OnionPirWebClient({
    serverUrl: 'ws://mock-onion',
    useSecureChannel: false,
    onLog: () => {},
  });
  client.setLeakageRecorder(recorder);
  await client.connect();
  recorder.clear();
  const results = await client.queryBatch([targetHash]);
  const profile = recorder.takeProfile('onion');
  // A second batch on the same connection.
  const laterResults = await client.queryBatch([targetHash]);
  const laterProfile = recorder.takeProfile('onion');
  client.disconnect();
  return { results, profile, laterResults, laterProfile, sentFrames: state.sentFrames };
}

afterEach(() => {
  delete (globalThis as { __onionpirWasmFactory?: unknown }).__onionpirWasmFactory;
  vi.unstubAllGlobals();
});

describe('OnionPirWebClient deterministic privacy invariants', () => {
  it('maintains identical K-padded wire shape across found-h0, found-h1, not-found, and whale', async () => {
    const h0 = await runSingleScenario('found-h0');
    const h1 = await runSingleScenario('found-h1');
    const nf = await runSingleScenario('not-found');
    const wh = await runSingleScenario('whale');

    expect(h0.results[0]?.merkleVerified).toBe(true);
    expect(h0.results[0]?.entries.length).toBe(1);
    expect(h0.results[0]?.indexBinLeaves?.length).toBe(2);
    expect(h1.results[0]?.merkleVerified).toBe(true);
    expect(h1.results[0]?.entries.length).toBe(1);
    expect(h1.results[0]?.indexBinLeaves?.length).toBe(2);
    expect(nf.results[0]?.merkleVerified).toBe(true);
    expect(nf.results[0]?.entries.length).toBe(0);
    expect(nf.results[0]?.indexBinLeaves?.length).toBe(2);
    expect(wh.results[0]?.merkleVerified).toBe(true);
    expect(wh.results[0]?.isWhale).toBe(true);
    expect(wh.results[0]?.indexBinLeaves?.length).toBe(2);

    // Every single query — including not-found and whale — emits identical
    // round kinds, K=75 INDEX / K_CHUNK=80 widths, and both Merkle passes.
    const shape = (rounds: typeof h0.profile.rounds) =>
      rounds.map((r) => ({ kind: r.kind, level: r.level, items: r.items }));

    const h0Shape = shape(h0.profile.rounds);
    expect(h0Shape).toEqual(shape(h1.profile.rounds));
    expect(h0Shape).toEqual(shape(nf.profile.rounds));
    expect(h0Shape).toEqual(shape(wh.profile.rounds));

    const indexRounds = h0.profile.rounds.filter((r) => r.kind === 'index');
    const chunkRounds = h0.profile.rounds.filter((r) => r.kind === 'chunk');
    const indexSibRounds = h0.profile.rounds.filter((r) => r.kind === 'index_merkle_siblings');
    const chunkSibRounds = h0.profile.rounds.filter((r) => r.kind === 'chunk_merkle_siblings');

    expect(indexRounds.length).toBe(1);
    expect(indexRounds[0].items).toEqual(new Array(K).fill(2));
    expect(chunkRounds.length).toBe(1);
    expect(chunkRounds[0].items).toEqual(new Array(K_CHUNK).fill(1));
    // Two INDEX cuckoo probes always emit two leaves across the sibling pass(es).
    expect(indexSibRounds.length).toBeGreaterThanOrEqual(1);
    expect(indexSibRounds.every((r) => r.items.length === K)).toBe(true);
    // CHUNK round-presence: at least one K_CHUNK=80 DATA sibling pass even on not-found/whale.
    expect(chunkSibRounds.length).toBeGreaterThanOrEqual(1);
    expect(chunkSibRounds.every((r) => r.items.length === K_CHUNK)).toBe(true);
  });

  it('fetches the tree-tops once per connection and verifies later batches against them', async () => {
    const run = await runSingleScenario('found-h0');
    const kinds = (rounds: typeof run.profile.rounds) => rounds.map((r) => r.kind);
    const treeTops = (rounds: typeof run.profile.rounds) =>
      rounds.filter((r) => r.kind === 'merkle_tree_tops').length;

    expect(treeTops(run.profile.rounds)).toBe(1);
    expect(treeTops(run.laterProfile.rounds)).toBe(0);
    expect(run.sentFrames.filter((f) => f[4] === 0x54 || f[4] === 0x56).length).toBe(1);
    // Apart from the per-connection rounds, the later batch has the first
    // batch's rounds.
    expect(kinds(run.laterProfile.rounds)).toEqual(
      kinds(run.profile.rounds).filter((k) => k !== 'merkle_tree_tops' && k !== 'onion_key_register'),
    );
    expect(run.laterResults[0]?.merkleVerified).toBe(true);
    expect(run.laterResults[0]?.entries.length).toBe(1);
  });
});
