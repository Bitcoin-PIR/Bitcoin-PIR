import { describe, it, expect } from 'vitest';
import {
  databaseCatalogFromWasmJson,
  decodeDatabaseCatalog,
  fetchDatabaseCatalog,
  parseServerInfoJson,
} from '../server-info.js';

describe('parseServerInfoJson', () => {
  const MINIMAL_JSON = JSON.stringify({
    index_bins_per_table: 1048576,
    chunk_bins_per_table: 2097152,
    index_k: 75,
    chunk_k: 80,
    tag_seed: '0x71a2ef38b4c90d15',
    index_dpf_n: 20,
    chunk_dpf_n: 21,
    index_slots_per_bin: 4,
    index_slot_size: 13,
    chunk_slots_per_bin: 3,
    chunk_slot_size: 44,
    role: 'primary',
  });

  it('parses minimal JSON (no onionpir)', () => {
    const info = parseServerInfoJson(MINIMAL_JSON);
    expect(info.index_bins_per_table).toBe(1048576);
    expect(info.chunk_bins_per_table).toBe(2097152);
    expect(info.index_k).toBe(75);
    expect(info.chunk_k).toBe(80);
    expect(info.tag_seed).toBe(0x71a2ef38b4c90d15n);
    expect(info.index_dpf_n).toBe(20);
    expect(info.chunk_dpf_n).toBe(21);
    expect(info.index_slots_per_bin).toBe(4);
    expect(info.index_slot_size).toBe(13);
    expect(info.chunk_slots_per_bin).toBe(3);
    expect(info.chunk_slot_size).toBe(44);
    expect(info.role).toBe('primary');
    expect(info.onionpir).toBeUndefined();
  });

  it('parses tag_seed as bigint from hex string', () => {
    const info = parseServerInfoJson(MINIMAL_JSON);
    expect(typeof info.tag_seed).toBe('bigint');
    expect(info.tag_seed).toBe(0x71a2ef38b4c90d15n);
  });

  it('parses full JSON with onionpir section', () => {
    const full = JSON.stringify({
      index_bins_per_table: 1048576,
      chunk_bins_per_table: 2097152,
      index_k: 75,
      chunk_k: 80,
      tag_seed: '0x71a2ef38b4c90d15',
      index_dpf_n: 20,
      chunk_dpf_n: 21,
      index_slots_per_bin: 4,
      index_slot_size: 13,
      chunk_slots_per_bin: 3,
      chunk_slot_size: 44,
      role: 'primary',
      onionpir: {
        total_packed_entries: 262144,
        index_bins_per_table: 8839,
        chunk_bins_per_table: 32562,
        tag_seed: '0xd4e5f6a7b8c91023',
        index_k: 75,
        chunk_k: 80,
        index_slots_per_bin: 256,
        index_slot_size: 15,
        chunk_slots_per_bin: 1,
        chunk_slot_size: 3840,
      },
    });

    const info = parseServerInfoJson(full);
    expect(info.onionpir).toBeDefined();
    expect(info.onionpir!.total_packed_entries).toBe(262144);
    expect(info.onionpir!.index_bins_per_table).toBe(8839);
    expect(info.onionpir!.chunk_bins_per_table).toBe(32562);
    expect(info.onionpir!.tag_seed).toBe(0xd4e5f6a7b8c91023n);
    expect(typeof info.onionpir!.tag_seed).toBe('bigint');
    expect(info.onionpir!.index_k).toBe(75);
    expect(info.onionpir!.chunk_k).toBe(80);
    expect(info.onionpir!.index_slots_per_bin).toBe(256);
    expect(info.onionpir!.index_slot_size).toBe(15);
    expect(info.onionpir!.chunk_slots_per_bin).toBe(1);
    expect(info.onionpir!.chunk_slot_size).toBe(3840);
  });

  it('parses secondary role', () => {
    const json = MINIMAL_JSON.replace('"primary"', '"secondary"');
    const info = parseServerInfoJson(json);
    expect(info.role).toBe('secondary');
  });

  it('handles different tag_seed values', () => {
    const json = MINIMAL_JSON.replace('0x71a2ef38b4c90d15', '0x0000000000000001');
    const info = parseServerInfoJson(json);
    expect(info.tag_seed).toBe(1n);
  });
});

// ─── decodeDatabaseCatalog ──────────────────────────────────────────────────

describe('decodeDatabaseCatalog', () => {
  /** Helper: build a catalog binary buffer. */
  function buildCatalogEntry(opts: {
    dbId: number; dbType: number; name: string;
    baseHeight: number; height: number;
    indexBins: number; chunkBins: number;
    indexK: number; chunkK: number;
    tagSeed: bigint; dpfNIndex: number; dpfNChunk: number;
    hasBucketMerkle?: boolean;
  }): Uint8Array {
    const nameBytes = new TextEncoder().encode(opts.name);
    const buf = new Uint8Array(3 + nameBytes.length + 4 + 4 + 4 + 4 + 1 + 1 + 8 + 1 + 1 + 1);
    const dv = new DataView(buf.buffer);
    let pos = 0;
    buf[pos++] = opts.dbId;
    buf[pos++] = opts.dbType;
    buf[pos++] = nameBytes.length;
    buf.set(nameBytes, pos); pos += nameBytes.length;
    dv.setUint32(pos, opts.baseHeight, true); pos += 4;
    dv.setUint32(pos, opts.height, true); pos += 4;
    dv.setUint32(pos, opts.indexBins, true); pos += 4;
    dv.setUint32(pos, opts.chunkBins, true); pos += 4;
    buf[pos++] = opts.indexK;
    buf[pos++] = opts.chunkK;
    dv.setBigUint64(pos, opts.tagSeed, true); pos += 8;
    buf[pos++] = opts.dpfNIndex;
    buf[pos++] = opts.dpfNChunk;
    buf[pos++] = opts.hasBucketMerkle ? 1 : 0;
    return buf;
  }

  it('decodes catalog with 1 full + 1 delta database', () => {
    const entry0 = buildCatalogEntry({
      dbId: 0, dbType: 0, name: 'main',
      baseHeight: 0, height: 940611,
      indexBins: 1048576, chunkBins: 2097152,
      indexK: 75, chunkK: 80,
      tagSeed: 0x71a2ef38b4c90d15n,
      dpfNIndex: 20, dpfNChunk: 21,
    });
    const entry1 = buildCatalogEntry({
      dbId: 1, dbType: 1, name: 'delta_940611_944000',
      baseHeight: 940611, height: 944000,
      indexBins: 4096, chunkBins: 8192,
      indexK: 75, chunkK: 80,
      tagSeed: 0xaabbccdd11223344n,
      dpfNIndex: 12, dpfNChunk: 13,
    });

    const data = new Uint8Array(1 + entry0.length + entry1.length);
    data[0] = 2; // num_databases
    data.set(entry0, 1);
    data.set(entry1, 1 + entry0.length);

    const catalog = decodeDatabaseCatalog(data);

    expect(catalog.databases).toHaveLength(2);

    const db0 = catalog.databases[0];
    expect(db0.dbId).toBe(0);
    expect(db0.dbType).toBe(0);
    expect(db0.name).toBe('main');
    expect(db0.baseHeight).toBe(0);
    expect(db0.height).toBe(940611);
    expect(db0.indexBinsPerTable).toBe(1048576);
    expect(db0.chunkBinsPerTable).toBe(2097152);
    expect(db0.tagSeed).toBe(0x71a2ef38b4c90d15n);
    expect(db0.dpfNIndex).toBe(20);
    expect(db0.dpfNChunk).toBe(21);
    expect(db0.hasBucketMerkle).toBe(false);

    const db1 = catalog.databases[1];
    expect(db1.dbId).toBe(1);
    expect(db1.dbType).toBe(1);
    expect(db1.name).toBe('delta_940611_944000');
    expect(db1.baseHeight).toBe(940611);
    expect(db1.height).toBe(944000);
    expect(db1.indexBinsPerTable).toBe(4096);
    expect(db1.chunkBinsPerTable).toBe(8192);
    expect(db1.tagSeed).toBe(0xaabbccdd11223344n);
    expect(db1.dpfNIndex).toBe(12);
    expect(db1.dpfNChunk).toBe(13);
    expect(db1.hasBucketMerkle).toBe(false);
  });

  it('decodes mixed V2/V3 schema extensions and rejects malformed tuples', () => {
    const entry0 = buildCatalogEntry({
      dbId: 0, dbType: 0, name: 'main',
      baseHeight: 0, height: 940611,
      indexBins: 1048576, chunkBins: 2097152,
      indexK: 75, chunkK: 80,
      tagSeed: 0x71a2ef38b4c90d15n,
      dpfNIndex: 20, dpfNChunk: 21,
    });
    const entry1 = buildCatalogEntry({
      dbId: 1, dbType: 1, name: 'v3',
      baseHeight: 940611, height: 944000,
      indexBins: 4096, chunkBins: 8192,
      indexK: 75, chunkK: 80,
      tagSeed: 0xaabbccdd11223344n,
      dpfNIndex: 12, dpfNChunk: 13,
    });
    const extension = Uint8Array.from([
      1, ...new Array(17 * 2).fill(0),
      2, 2, 20, 8, 3, 32, 16,
    ]);
    const data = new Uint8Array(1 + entry0.length + entry1.length + extension.length);
    data[0] = 2;
    data.set(entry0, 1);
    data.set(entry1, 1 + entry0.length);
    data.set(extension, 1 + entry0.length + entry1.length);
    const catalog = decodeDatabaseCatalog(data);
    expect(catalog.databases[0].schemaVersion).toBe(2);
    expect(catalog.databases[1].schemaVersion).toBe(3);
    expect(catalog.databases[1].scriptHashLength).toBe(32);
    expect(catalog.databases[1].tagSize).toBe(16);
    expect(catalog.databases[1].indexSlotSize).toBe(21);

    const invalid = data.slice();
    invalid[invalid.length - 1] = 15;
    expect(() => decodeDatabaseCatalog(invalid)).toThrow('Invalid catalog schema tuple');
  });

  it('decodes catalog with hasBucketMerkle flag', () => {
    const entry0 = buildCatalogEntry({
      dbId: 0, dbType: 0, name: 'main',
      baseHeight: 0, height: 940611,
      indexBins: 1048576, chunkBins: 2097152,
      indexK: 75, chunkK: 80,
      tagSeed: 0x71a2ef38b4c90d15n,
      dpfNIndex: 20, dpfNChunk: 21,
      hasBucketMerkle: true,
    });

    const data = new Uint8Array(1 + entry0.length);
    data[0] = 1;
    data.set(entry0, 1);

    const catalog = decodeDatabaseCatalog(data);
    expect(catalog.databases[0].hasBucketMerkle).toBe(true);
  });

  it('decodes empty catalog', () => {
    const data = new Uint8Array([0]); // num_databases = 0
    const catalog = decodeDatabaseCatalog(data);
    expect(catalog.databases).toHaveLength(0);
  });
});

// ─── fetchDatabaseCatalog ───────────────────────────────────────────────────

describe('fetchDatabaseCatalog', () => {
  /** A server answering each request with the next scripted frame. */
  function scripted(...frames: number[][]) {
    const opcodes: number[] = [];
    const ws = {
      async sendRaw(msg: Uint8Array): Promise<Uint8Array> {
        opcodes.push(msg[4]);
        const body = frames.shift();
        if (!body) throw new Error('no scripted frame');
        return Uint8Array.from([body.length, 0, 0, 0, ...body]);
      },
    };
    return { ws, opcodes };
  }
  const EMPTY = 0; // num_databases
  const ERROR = [0xff, 2, 0, 0, 0, 0x6e, 0x6f];

  it('asks for the schema-aware catalog', async () => {
    const { ws, opcodes } = scripted([0x16, EMPTY]);
    const rounds: number[][] = [];
    const catalog = await fetchDatabaseCatalog(ws, (req, resp) => rounds.push([req, resp]));
    expect(catalog.databases).toHaveLength(0);
    expect(opcodes).toEqual([0x16]);
    expect(rounds).toEqual([[5, 6]]);
  });

  it('falls back to the legacy catalog on a server without the new opcode', async () => {
    const { ws, opcodes } = scripted(ERROR, [0x02, EMPTY]);
    const rounds: number[][] = [];
    const catalog = await fetchDatabaseCatalog(ws, (req, resp) => rounds.push([req, resp]));
    expect(catalog.databases).toHaveLength(0);
    expect(opcodes).toEqual([0x16, 0x02]);
    expect(rounds).toHaveLength(2);
  });

  it('rejects an answer to the other opcode, and a second error', async () => {
    await expect(fetchDatabaseCatalog(scripted([0x02, EMPTY]).ws)).rejects.toThrow(
      'Unexpected database catalog response',
    );
    await expect(fetchDatabaseCatalog(scripted(ERROR, [0x16, EMPTY]).ws)).rejects.toThrow(
      'Unexpected database catalog response',
    );
    await expect(fetchDatabaseCatalog(scripted(ERROR, ERROR).ws)).rejects.toThrow(
      'Server returned error',
    );
  });
});

describe('databaseCatalogFromWasmJson', () => {
  it('preserves the post-channel native catalog fields used by sync planning', () => {
    const catalog = databaseCatalogFromWasmJson({
      databases: [{
        dbId: 1,
        dbType: 1,
        name: 'delta_940611_948454',
        baseHeight: 940611,
        height: 948454,
        indexBins: 4096,
        chunkBins: 8192,
        indexK: 75,
        chunkK: 80,
        tagSeed: '0xaabbccdd11223344',
        dpfNIndex: 12,
        dpfNChunk: 13,
        hasBucketMerkle: true,
        indexMasterSeed: '0x0102030405060708',
        chunkMasterSeed: '0x1112131415161718',
        anchorKind: 2,
        anchorHex: 'ab'.repeat(72),
      }],
    });

    expect(catalog.databases).toEqual([expect.objectContaining({
      dbId: 1,
      baseHeight: 940611,
      height: 948454,
      indexBinsPerTable: 4096,
      chunkBinsPerTable: 8192,
      tagSeed: 0xaabbccdd11223344n,
      indexMasterSeed: 0x0102030405060708n,
      chunkMasterSeed: 0x1112131415161718n,
      hasBucketMerkle: true,
      anchorKind: 2,
      anchorHex: 'ab'.repeat(72),
    })]);
  });

  it('rejects a malformed catalog instead of silently planning against defaults', () => {
    expect(() => databaseCatalogFromWasmJson({ databases: [{ dbId: -1 }] }))
      .toThrow(/invalid databases\[0\]\.dbId/);
    expect(() => databaseCatalogFromWasmJson({})).toThrow(/missing databases/);
  });
});
