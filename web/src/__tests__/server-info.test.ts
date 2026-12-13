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

  /** One entry of the seed section: master seeds and no anchor. */
  function seedExtension(indexSeed = 0n, chunkSeed = 0n): Uint8Array {
    const buf = new Uint8Array(17);
    const dv = new DataView(buf.buffer);
    dv.setBigUint64(0, indexSeed, true);
    dv.setBigUint64(8, chunkSeed, true);
    return buf;
  }

  const DB_V3 = [3, 32, 8];

  /** A catalog response: the entries, then the seed section (0x01) and the
   * schema section (0x02) when `schemas` is given. */
  function buildCatalog(
    entries: Uint8Array[],
    schemas: number[][] | null = entries.map(() => DB_V3),
    seeds: Uint8Array[] = entries.map(() => seedExtension()),
  ): Uint8Array {
    const bytes: number[] = [entries.length];
    for (const entry of entries) bytes.push(...entry);
    bytes.push(0x01);
    for (const seed of seeds) bytes.push(...seed);
    if (schemas) {
      bytes.push(0x02);
      for (const schema of schemas) bytes.push(...schema);
    }
    return Uint8Array.from(bytes);
  }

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

  it('decodes catalog with 1 full + 1 delta database', () => {
    const catalog = decodeDatabaseCatalog(buildCatalog(
      [entry0, entry1],
      [DB_V3, DB_V3],
      [seedExtension(0x0102030405060708n, 0x1112131415161718n), seedExtension()],
    ));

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
    expect(db0.indexMasterSeed).toBe(0x0102030405060708n);
    expect(db0.chunkMasterSeed).toBe(0x1112131415161718n);
    expect(db0.schemaVersion).toBe(3);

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
    expect(db1.schemaVersion).toBe(3);
  });

  it('rejects a catalog that lists a database of another schema', () => {
    // A DB V2 database beside a DB V3 one, in either position.
    expect(() => decodeDatabaseCatalog(buildCatalog([entry0, entry1], [[2, 20, 8], DB_V3])))
      .toThrow('db_id 0 is not a DB V3 database (schema tuple 2,20,8)');
    expect(() => decodeDatabaseCatalog(buildCatalog([entry0, entry1], [DB_V3, [2, 20, 8]])))
      .toThrow('db_id 1 is not a DB V3 database (schema tuple 2,20,8)');
    // Malformed tuples: a DB V3 version with another key or tag width, and
    // an unknown version.
    for (const tuple of [[3, 20, 8], [3, 32, 16], [4, 32, 8], [0, 0, 0]]) {
      expect(() => decodeDatabaseCatalog(buildCatalog([entry0], [tuple])))
        .toThrow('db_id 0 is not a DB V3 database');
    }
  });

  it('rejects a catalog without the schema section', () => {
    // What a server holding no DB V3 database answers: entries and seeds only.
    expect(() => decodeDatabaseCatalog(buildCatalog([entry0], null)))
      .toThrow('Database catalog has no schema section');
    // Entries alone.
    const bare = new Uint8Array(1 + entry0.length);
    bare[0] = 1;
    bare.set(entry0, 1);
    expect(() => decodeDatabaseCatalog(bare)).toThrow('Database catalog has no schema section');
  });

  it('rejects truncated sections', () => {
    const full = buildCatalog([entry0, entry1]);
    // The schema section cut inside the second tuple.
    expect(() => decodeDatabaseCatalog(full.slice(0, full.length - 1)))
      .toThrow('Truncated catalog schema extension');
    // The seed section cut inside the second entry.
    const seedsOnly = buildCatalog([entry0, entry1], null);
    expect(() => decodeDatabaseCatalog(seedsOnly.slice(0, seedsOnly.length - 1)))
      .toThrow('Truncated catalog seed extension');
  });

  it('decodes catalog with hasBucketMerkle flag', () => {
    const merkleEntry = buildCatalogEntry({
      dbId: 0, dbType: 0, name: 'main',
      baseHeight: 0, height: 940611,
      indexBins: 1048576, chunkBins: 2097152,
      indexK: 75, chunkK: 80,
      tagSeed: 0x71a2ef38b4c90d15n,
      dpfNIndex: 20, dpfNChunk: 21,
      hasBucketMerkle: true,
    });

    const catalog = decodeDatabaseCatalog(buildCatalog([merkleEntry]));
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

  it('never asks a server without that opcode for another catalog', async () => {
    // A second frame is scripted: a client that fell back would consume it.
    const { ws, opcodes } = scripted(ERROR, [0x02, EMPTY]);
    const rounds: number[][] = [];
    await expect(fetchDatabaseCatalog(ws, (req, resp) => rounds.push([req, resp])))
      .rejects.toThrow('does not serve DB V3 databases');
    expect(opcodes).toEqual([0x16]);
    expect(rounds).toHaveLength(1);
  });

  it('rejects an answer to another opcode', async () => {
    await expect(fetchDatabaseCatalog(scripted([0x02, EMPTY]).ws)).rejects.toThrow(
      'Unexpected database catalog response',
    );
  });
});

describe('databaseCatalogFromWasmJson', () => {
  const DB_V3_JSON = { schemaVersion: 3, scriptHashLength: 32, tagSize: 8, indexSlotSize: 13 };
  const entry = {
    dbId: 0, dbType: 0, name: 'main', baseHeight: 0, height: 976083,
    indexBins: 4096, chunkBins: 8192, indexK: 75, chunkK: 80, tagSeed: '0x1',
    dpfNIndex: 12, dpfNChunk: 13,
  };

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
        ...DB_V3_JSON,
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
      schemaVersion: 3,
    })]);
  });

  it('accepts DB V3 entries only', () => {
    expect(databaseCatalogFromWasmJson({ databases: [{ ...entry, ...DB_V3_JSON }] }).databases)
      .toEqual([expect.objectContaining({ dbId: 0, schemaVersion: 3 })]);
    // No schema fields is what a DB V2 entry looks like.
    expect(() => databaseCatalogFromWasmJson({ databases: [entry] }))
      .toThrow('db_id 0) is not a DB V3 database: schemaVersion is absent');
    for (const [field, value] of [
      ['schemaVersion', 2], ['scriptHashLength', 20], ['tagSize', 16], ['indexSlotSize', 21],
    ] as const) {
      expect(() => databaseCatalogFromWasmJson({
        databases: [{ ...entry, ...DB_V3_JSON, [field]: value }],
      })).toThrow(`is not a DB V3 database: ${field} is ${value}`);
    }
    // One other-schema entry rejects the whole catalog.
    expect(() => databaseCatalogFromWasmJson({
      databases: [
        { ...entry, ...DB_V3_JSON },
        { ...entry, dbId: 1, schemaVersion: 2, scriptHashLength: 20, tagSize: 8, indexSlotSize: 13 },
      ],
    })).toThrow('db_id 1) is not a DB V3 database');
  });

  it('rejects a malformed catalog instead of silently planning against defaults', () => {
    expect(() => databaseCatalogFromWasmJson({ databases: [{ dbId: -1 }] }))
      .toThrow(/invalid databases\[0\]\.dbId/);
    expect(() => databaseCatalogFromWasmJson({})).toThrow(/missing databases/);
  });
});
