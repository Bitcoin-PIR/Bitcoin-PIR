/**
 * An OnionPIR database end to end against a scripted server: the bins carry
 * their Merkle paths, the client verifies them against the tree-tops it
 * fetched once, and it never sends a Merkle sibling query (0x53 / 0x55).
 * The wire shape is the same whatever a query finds, and a database the
 * catalog does not list as DB V3 is never queried.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BufferingLeakageRecorder } from '../leakage.js';
import { K, K_CHUNK } from '../constants.js';
import { computeTagV3, cuckooHashV3, deriveCuckooKeyGeneric, deriveGroupsV3, sha256, splitmix64 } from '../hash.js';
import { computeParentN, ZERO_HASH } from '../merkle.js';
import { entryLeafHash, indexLeafHash, IN_BIN_LEVELS, PATH_BYTES, superRoot } from '../onion-merkle-v3.js';
import { merkleRootTrust, OnionPirWebClient } from '../onionpir_client.js';

vi.mock('../sdk-bridge.js', () => ({
  requireSdkWasm: () => {
    throw new Error('unexpected sdk-bridge call');
  },
}));

const PAYLOAD = 64;
const ENTRY_SIZE = PAYLOAD + PATH_BYTES;
const POLY_DEGREE = ENTRY_SIZE;
const SLOT = 15;
const SLOTS_PER_BIN = Math.floor(PAYLOAD / SLOT);
const BINS = 2;
const MASK64 = 0xffffffffffffffffn;
const TAG_SEED = 0x1111111111111111n;
const INDEX_SEED = 0x2222222222222222n;
const CHUNK_SEED = 0x3333333333333333n;

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function packOnionPlaintext(entry: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + POLY_DEGREE * 8);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, POLY_DEGREE, true);
  for (let i = 0; i < POLY_DEGREE; i++) dv.setBigUint64(4 + i * 8, BigInt(entry[i] ?? 0), true);
  return out;
}

function encodeFrame(opcode: number, body: Uint8Array): Uint8Array {
  const frame = new Uint8Array(5 + body.length);
  new DataView(frame.buffer).setUint32(0, 1 + body.length, true);
  frame[4] = opcode;
  frame.set(body, 5);
  return frame;
}

function encodeBatchReply(opcode: number, roundId: number, payloads: Uint8Array[]): Uint8Array {
  const body = new Uint8Array(3 + payloads.reduce((n, p) => n + 4 + p.length, 0));
  const dv = new DataView(body.buffer);
  dv.setUint16(0, roundId, true);
  body[2] = payloads.length;
  let pos = 3;
  for (const p of payloads) {
    dv.setUint32(pos, p.length, true);
    body.set(p, pos + 4);
    pos += 4 + p.length;
  }
  return encodeFrame(opcode, body);
}

function decodeBatchQueries(frame: Uint8Array): { roundId: number; bins: number[] } {
  const dv = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const roundId = dv.getUint16(5, true);
  const bins: number[] = [];
  let pos = 8;
  for (let i = 0; i < frame[7]; i++) {
    const len = dv.getUint32(pos, true);
    bins.push(dv.getUint32(pos + 4, true));
    pos += 4 + len;
  }
  return { roundId, bins };
}

/** All levels of the DB V3 tree over `leaves`, and the path of each leaf. */
function tree(leaves: Uint8Array[]) {
  const levels = [leaves];
  while (levels.length <= IN_BIN_LEVELS || levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) next.push(computeParentN([prev[i], prev[i + 1] ?? ZERO_HASH]));
    levels.push(next);
  }
  const path = (leaf: number) => {
    const out = new Uint8Array(PATH_BYTES);
    for (let level = 0; level < IN_BIN_LEVELS; level++) {
      out.set(levels[level][(leaf >> level) ^ 1] ?? ZERO_HASH, level * 32);
    }
    return out;
  };
  return { top: levels[IN_BIN_LEVELS], root: levels[levels.length - 1][0], path };
}

/** The one-database catalog a server answers 0x16 with: DB V3 unless
 * another schema tuple is given. */
function catalogBody(schema: number[] = [3, 32, 8]): Uint8Array {
  const name = new TextEncoder().encode('main');
  const out = new Uint8Array(1 + 3 + name.length + 4 * 4 + 2 + 8 + 2 + 1 + 1 + 17 + 1 + 3);
  const dv = new DataView(out.buffer);
  let pos = 0;
  out[pos++] = 1; // databases
  out[pos++] = 0; // db_id
  out[pos++] = 0; // db_type: full
  out[pos++] = name.length;
  out.set(name, pos); pos += name.length;
  dv.setUint32(pos, 0, true); pos += 4; // base height
  dv.setUint32(pos, 976_083, true); pos += 4;
  dv.setUint32(pos, BINS, true); pos += 4;
  dv.setUint32(pos, BINS, true); pos += 4;
  out[pos++] = K;
  out[pos++] = K_CHUNK;
  dv.setBigUint64(pos, TAG_SEED, true); pos += 8;
  out[pos++] = 1; // dpf_n index
  out[pos++] = 1; // dpf_n chunk
  out[pos++] = 0; // no bucket Merkle
  out[pos++] = 0x01; // seeds extension
  dv.setBigUint64(pos, INDEX_SEED, true); pos += 8;
  dv.setBigUint64(pos, CHUNK_SEED, true); pos += 8;
  out[pos++] = 0; // no anchor
  out[pos++] = 0x02; // schema extension
  out.set(schema, pos); pos += 3;
  expect(pos).toBe(out.length);
  return out;
}

type Mode = 'found' | 'found-h1' | 'not-found' | 'whale' | 'ambiguous';
type Tamper = 'none' | 'index-slot' | 'index-path' | 'index-other-bin' | 'chunk-data' | 'chunk-path' | 'plain-anchor';

function buildScenario(target: Uint8Array, mode: Mode, tamper: Tamper) {
  const tag = computeTagV3(TAG_SEED, target);
  const group = deriveGroupsV3(target)[0];
  const cuckooBin = (h: number) =>
    cuckooHashV3(target, deriveCuckooKeyGeneric(INDEX_SEED, group, h), BINS);
  // The script's entry sits in its first cuckoo bin, or its second.
  const targetBin = cuckooBin(mode === 'found-h1' ? 1 : 0);
  if (cuckooBin(0) === cuckooBin(1)) throw new Error('fixture: the two cuckoo bins must differ');

  // INDEX: every bin of every group, a few filler slots so that bins differ.
  const indexBins = Array.from({ length: K }, (_, g) =>
    Array.from({ length: BINS }, (_, b) => {
      const bin = new Uint8Array(ENTRY_SIZE);
      bin.set([0xf0 | b, g, 0x5a], SLOT); // slot 1: another script's tag prefix
      return bin;
    }));
  if (mode !== 'not-found') {
    const bin = indexBins[group][targetBin];
    bin.set(tag, 0);
    const dv = new DataView(bin.buffer);
    dv.setUint32(8, 0, true); // entry_id
    dv.setUint16(12, 0, true); // byte_offset
    bin[14] = mode === 'whale' ? 0x40 : 1; // num_entries
  }
  if (mode === 'ambiguous') {
    // The script's other cuckoo bin holds its tag with another entry.
    const otherBin = cuckooBin(1);
    const bin = indexBins[group][otherBin];
    bin.set(tag, 2 * SLOT);
    new DataView(bin.buffer).setUint16(2 * SLOT + 12, 5, true); // byte_offset
    bin[2 * SLOT + 14] = 1;
  }
  const indexTrees = indexBins.map((bins, g) => {
    const t = tree(bins.map((bin, b) => indexLeafHash(g, b, bin.subarray(0, PAYLOAD))));
    bins.forEach((bin, b) => bin.set(t.path(b), PAYLOAD));
    return t;
  });

  // CHUNK: one packed entry (entry_id 0) holding one UTXO.
  const entry = new Uint8Array(ENTRY_SIZE);
  entry[0] = 1; // one UTXO
  entry[1] = 0xab; // txid[0]
  entry[33] = 0; // vout
  entry[34] = 50; // amount
  const chunkTree = tree([entryLeafHash(0, entry.subarray(0, PAYLOAD))]);
  entry.set(chunkTree.path(0), PAYLOAD);

  const parts: Uint8Array[] = [];
  const count = new Uint8Array(4);
  new DataView(count.buffer).setUint32(0, K + 1, true);
  parts.push(count);
  for (const t of [...indexTrees, chunkTree]) {
    const head = new Uint8Array(12);
    const dv = new DataView(head.buffer);
    head[0] = IN_BIN_LEVELS;
    dv.setUint32(1, t.top.length, true);
    dv.setUint16(5, 2, true);
    head[7] = 1;
    dv.setUint32(8, t.top.length, true);
    parts.push(head, ...t.top);
  }
  const treeTopsBlob = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { treeTopsBlob.set(p, off); off += p.length; }

  const roots = indexTrees.map((t) => t.root);
  // An anchor over the same roots without the DB V3 domain: plain concatenation.
  const plainAnchor = sha256(Uint8Array.from([...roots, chunkTree.root].flatMap((r) => [...r])));
  const anchor = tamper === 'plain-anchor' ? plainAnchor : superRoot(roots, chunkTree.root);

  // What a cheating server returns instead of the committed bytes.
  if (tamper === 'index-slot') indexBins[group][targetBin][SLOT + 5] ^= 1; // another script's slot
  if (tamper === 'index-path') indexBins[group][targetBin][ENTRY_SIZE - 1] ^= 1;
  if (tamper === 'index-other-bin') {
    // A committed bin, served at the other position of the group.
    [indexBins[group][0], indexBins[group][1]] = [indexBins[group][1], indexBins[group][0]];
  }
  if (tamper === 'chunk-data') entry[34] = 51;
  if (tamper === 'chunk-path') entry[PAYLOAD] ^= 1;

  const onionpir = {
    total_packed_entries: 1,
    index_bins_per_table: BINS,
    chunk_bins_per_table: BINS,
    tag_seed: TAG_SEED.toString(),
    index_master_seed: INDEX_SEED.toString(),
    chunk_master_seed: CHUNK_SEED.toString(),
    index_k: K,
    chunk_k: K_CHUNK,
    index_slots_per_bin: SLOTS_PER_BIN,
    index_slot_size: SLOT,
    chunk_slots_per_bin: 1,
    chunk_slot_size: ENTRY_SIZE,
  };
  const infoJson = JSON.stringify({
    index_bins_per_table: BINS,
    chunk_bins_per_table: BINS,
    index_k: K,
    chunk_k: K_CHUNK,
    tag_seed: TAG_SEED.toString(),
    index_dpf_n: 1,
    chunk_dpf_n: 1,
    index_slots_per_bin: 4,
    index_slot_size: 13,
    chunk_slots_per_bin: 3,
    chunk_slot_size: 44,
    role: 'primary',
    onionpir,
    onionpir_merkle: {
      arity: 2,
      super_root: hex(anchor),
      tree_tops_hash: hex(sha256(treeTopsBlob)),
      tree_tops_size: treeTopsBlob.length,
      in_bin_levels: IN_BIN_LEVELS,
      index: { k: K },
      data: { k: 1 },
    },
  });
  return { indexBins, entry, treeTopsBlob, infoJson };
}

/** `catalogReply` is the body the server answers 0x16 with, or `'error'`
 * for a server that rejects that request. */
async function run(
  mode: Mode,
  tamper: Tamper = 'none',
  catalogReply: Uint8Array | 'error' = catalogBody(),
) {
  const target = Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 0xff);
  const scenario = buildScenario(target, mode, tamper);
  const sentOpcodes: number[] = [];

  const queryBytes = (bin: number) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, bin, true);
    return b;
  };
  const fheClient = {
    id: () => 1,
    exportSecretKey: () => new Uint8Array([1, 2, 3, 4]),
    galoisKeys: () => new Uint8Array([5, 6]),
    gswKey: () => new Uint8Array([7, 8]),
    generateQuery: queryBytes,
    decryptResponse: (resp: Uint8Array) => resp,
    delete: () => {},
  };
  (globalThis as { __onionpirWasmFactory?: unknown }).__onionpirWasmFactory = async () => ({
    OnionPirClient: class { constructor() { return fheClient; } },
    createClientFromSecretKey: () => fheClient,
    paramsInfo: (numEntries: number) => ({
      numEntries, entrySize: ENTRY_SIZE, numPlaintexts: 1, fstDimSz: 1, otherDimSz: 1,
      polyDegree: POLY_DEGREE, rnsModCount: 1, coeffValCnt: 1, dbSizeMB: 1, physicalSizeMB: 1,
    }),
    splitmix64: (x: number) => x,
    cuckooHashInt: () => 0,
    buildCuckooBs1: (entries: Uint32Array, keys: Uint32Array, numBins: number) => {
      const table = new Uint32Array(numBins).fill(0xffffffff);
      if (entries.length > 0 && keys.length >= 2) {
        const key0 = (BigInt(keys[1]) << 32n) | BigInt(keys[0]);
        table[Number(splitmix64((BigInt(entries[0]) ^ key0) & MASK64) % BigInt(numBins))] = entries[0];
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
      const frame = new Uint8Array(data);
      const op = frame[4];
      sentOpcodes.push(op);
      if (op === 0x03) {
        this.reply(encodeFrame(0x03, new TextEncoder().encode(scenario.infoJson)));
      } else if (op === 0x16 && catalogReply !== 'error') {
        this.reply(encodeFrame(0x16, catalogReply));
      } else if (op === 0x50) {
        this.reply(encodeFrame(0x50, new Uint8Array(0)));
      } else if (op === 0x51) {
        const { roundId, bins } = decodeBatchQueries(frame);
        this.reply(encodeBatchReply(0x51, roundId, bins.map((bin, qi) =>
          packOnionPlaintext(scenario.indexBins[Math.floor(qi / 2)][bin % BINS]))));
      } else if (op === 0x52) {
        const { roundId, bins } = decodeBatchQueries(frame);
        this.reply(encodeBatchReply(0x52, roundId, bins.map(() => packOnionPlaintext(scenario.entry))));
      } else if (op === 0x54 || op === 0x56) {
        this.reply(encodeFrame(op, scenario.treeTopsBlob));
      } else {
        // Anything else, the Merkle sibling queries included, is an error:
        // `[0xff][u32 length][message]`.
        const message = new TextEncoder().encode('unsupported');
        this.reply(encodeFrame(0xff, Uint8Array.from([message.length, 0, 0, 0, ...message])));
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
  try {
    const results = await client.queryBatch([target]);
    const profile = recorder.takeProfile('onion');
    const laterResults = await client.queryBatch([target]);
    const laterProfile = recorder.takeProfile('onion');
    return { results, profile, laterResults, laterProfile, sentOpcodes, catalog: client.getCatalog() };
  } catch (error) {
    // The frames sent up to the failure are part of what a caller checks.
    throw Object.assign(error as Error, { sentOpcodes, catalog: client.getCatalog() });
  } finally {
    client.disconnect();
  }
}

afterEach(() => {
  delete (globalThis as { __onionpirWasmFactory?: unknown }).__onionpirWasmFactory;
  vi.unstubAllGlobals();
});

describe('OnionPirWebClient on a DB V3 database (in-bin Merkle)', () => {
  it('verifies found, not-found and whale results without any sibling round', async () => {
    const found = await run('found');
    const foundSecondBin = await run('found-h1');
    const notFound = await run('not-found');
    const whale = await run('whale');

    expect(foundSecondBin.results[0]?.merkleVerified).toBe(true);
    expect(foundSecondBin.results[0]?.entries.length).toBe(1);
    expect(foundSecondBin.results[0]?.entries[0].amount).toBe(50n);

    expect(found.results[0]?.merkleVerified).toBe(true);
    expect(found.results[0]?.entries.length).toBe(1);
    expect(found.results[0]?.entries[0].amount).toBe(50n);
    expect(found.results[0]?.dataBinLeaves?.length).toBe(1);
    expect(notFound.results[0]?.merkleVerified).toBe(true);
    expect(notFound.results[0]?.entries.length).toBe(0);
    expect(notFound.results[0]?.dataBinLeaves?.length).toBe(0);
    expect(whale.results[0]?.merkleVerified).toBe(true);
    expect(whale.results[0]?.isWhale).toBe(true);
    for (const run of [found, foundSecondBin, notFound, whale]) {
      // Both probed INDEX bins are leaves, whatever the outcome.
      expect(run.results[0]?.indexBinLeaves?.length).toBe(2);
      expect(run.results[0]?.indexBinLeaves?.every((leaf) => leaf.path?.length === PATH_BYTES)).toBe(true);
      // Info, catalog, keys, INDEX, CHUNK, one tree-top fetch — and never
      // a sibling query.
      expect(run.sentOpcodes.filter((op) => op === 0x53 || op === 0x55)).toEqual([]);
      expect(run.sentOpcodes.filter((op) => op === 0x54 || op === 0x56).length).toBe(1);
    }

    // Constant shape: the outcomes send the same rounds, with the same
    // number of items and bytes, and the same frames in the same order.
    const shape = (rounds: typeof found.profile.rounds) =>
      rounds.map((r) => ({ kind: r.kind, items: r.items, request: r.request_bytes, response: r.response_bytes }));
    expect(shape(found.profile.rounds).map((r) => r.kind)).toEqual(
      ['onion_key_register', 'index', 'chunk', 'merkle_tree_tops'],
    );
    for (const other of [foundSecondBin, notFound, whale]) {
      expect(shape(other.profile.rounds)).toEqual(shape(found.profile.rounds));
      expect(shape(other.laterProfile.rounds)).toEqual(shape(found.laterProfile.rounds));
      expect(other.sentOpcodes).toEqual(found.sentOpcodes);
    }
    expect(found.profile.rounds[1].items).toEqual(new Array(K).fill(2));
    expect(found.profile.rounds[2].items).toEqual(new Array(K_CHUNK).fill(1));

    // A later batch on the connection: INDEX and CHUNK only.
    expect(found.laterProfile.rounds.map((r) => r.kind)).toEqual(['index', 'chunk']);
    expect(found.laterResults[0]?.merkleVerified).toBe(true);
  });

  it('returns unverified a script whose two cuckoo bins hold its tag with different entries', async () => {
    const found = await run('found');
    const ambiguous = await run('ambiguous');
    // Every proof passes (the database is built that way); the result is
    // still not reported verified, and the first match is what is returned.
    expect(ambiguous.results[0]?.indexEntryAmbiguous).toBe(true);
    expect(ambiguous.results[0]?.merkleVerified).toBe(false);
    expect(ambiguous.results[0]?.entries.length).toBe(1);
    // The rounds on the wire are those of an unambiguous found script.
    const shape = (rounds: typeof found.profile.rounds) =>
      rounds.map((r) => ({ kind: r.kind, items: r.items, request: r.request_bytes, response: r.response_bytes }));
    expect(shape(ambiguous.profile.rounds)).toEqual(shape(found.profile.rounds));
    expect(ambiguous.sentOpcodes).toEqual(found.sentOpcodes);
  });

  it('does not verify a result whose bins, paths or anchor were forged', async () => {
    for (const tamper of ['index-slot', 'index-path', 'index-other-bin', 'chunk-data', 'chunk-path', 'plain-anchor'] as const) {
      const forged = await run('found', tamper);
      expect(forged.results[0]?.merkleVerified, tamper).toBe(false);
      expect(forged.sentOpcodes.filter((op) => op === 0x53 || op === 0x55), tamper).toEqual([]);
    }
    // An absence claimed with a forged empty bin is not a verified absence.
    for (const tamper of ['index-path', 'index-other-bin'] as const) {
      const forged = await run('not-found', tamper);
      expect(forged.results[0]?.merkleVerified, tamper).toBe(false);
    }
  });
});

describe('OnionPirWebClient and a database that is not DB V3', () => {
  // Frames that carry a query: key registration, INDEX, CHUNK, tree-tops.
  const QUERY_OPCODES = [0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56];

  it('never queries a database the catalog lists in another schema', async () => {
    // A DB V2 catalog entry, a DB V3 version with 20-byte keys, an unknown schema.
    for (const schema of [[2, 20, 8], [3, 20, 8], [4, 32, 8]]) {
      const failure = await run('found', 'none', catalogBody(schema)).then(
        () => { throw new Error('the query must fail'); },
        (error: Error & { sentOpcodes: number[]; catalog: unknown }) => error,
      );
      expect(failure.message).toContain('No DB V3 database catalog from the server');
      // The catalog was rejected whole, and no script key left the client.
      expect(failure.catalog).toBeNull();
      expect(failure.sentOpcodes.filter((op) => QUERY_OPCODES.includes(op))).toEqual([]);
    }
  });

  it('never queries a server that has no schema-aware catalog', async () => {
    const failure = await run('found', 'none', 'error').then(
      () => { throw new Error('the query must fail'); },
      (error: Error & { sentOpcodes: number[]; catalog: unknown }) => error,
    );
    expect(failure.message).toContain('No DB V3 database catalog from the server');
    expect(failure.catalog).toBeNull();
    // One catalog request, 0x16; the server's refusal is not followed by 0x02.
    expect(failure.sentOpcodes.filter((op) => op === 0x16 || op === 0x02)).toEqual([0x16]);
    expect(failure.sentOpcodes.filter((op) => QUERY_OPCODES.includes(op))).toEqual([]);
  });
});

describe('what a database\'s Merkle root is worth', () => {
  it('is proven with a verified proof, advisory without pins, unanchored with pins and no proof', () => {
    expect(merkleRootTrust(true, true)).toBe('proven');
    expect(merkleRootTrust(false, true)).toBe('proven');
    expect(merkleRootTrust(false, false)).toBe('advisory');
    expect(merkleRootTrust(true, false)).toBe('unanchored');
  });
});
