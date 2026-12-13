/**
 * Shared server info fetching and parsing for all PIR backends.
 *
 * Sends REQ_GET_INFO_JSON (0x03) to the server and parses the JSON response.
 * All backends extract their parameters from the same JSON structure.
 */

import {
  DB_SCHEMA_VERSION, REQ_GET_INFO_JSON, REQ_GET_DB_CATALOG_V2, SCRIPT_KEY_LENGTH, TAG_SIZE,
} from './constants.js';
import type { ManagedWebSocket } from './ws.js';

// ─── Types ───────────────────────────────────────────────────────────────────

export interface OnionPirInfoJson {
  total_packed_entries: number;
  index_bins_per_table: number;
  chunk_bins_per_table: number;
  tag_seed: bigint;
  /**
   * INDEX/CHUNK cuckoo master seeds, derived from the chain anchor. `0n`
   * when the server info omits them: the catalog entry carries them.
   */
  index_master_seed: bigint;
  chunk_master_seed: bigint;
  index_k: number;
  chunk_k: number;
  index_slots_per_bin: number;
  index_slot_size: number;
  chunk_slots_per_bin: number;
  chunk_slot_size: number;
}

export interface ServerInfoJson {
  index_bins_per_table: number;
  chunk_bins_per_table: number;
  index_k: number;
  chunk_k: number;
  tag_seed: bigint;
  index_dpf_n: number;
  chunk_dpf_n: number;
  index_slots_per_bin: number;
  index_slot_size: number;
  chunk_slots_per_bin: number;
  chunk_slot_size: number;
  role: 'primary' | 'secondary';
  onionpir?: OnionPirInfoJson;
  merkle_bucket?: BucketMerkleInfoJson;
  onionpir_merkle?: OnionPirMerkleInfoJson;
  /** Per-database info (Merkle availability). Present when server has >1 DB or any DB has bucket Merkle. */
  databases?: PerDatabaseInfoJson[];
  /** Gas card and credits flags (docs/CREDITS.md), passed through raw for `credits.ts`. */
  gas?: unknown;
  credits?: {
    enabled: boolean;
    required: boolean;
    /** Per-backend access policy (docs/CREDITS.md "Access policy"), raw. */
    access?: unknown;
    free_queue_wait_ms?: number;
  };
}

export interface PerDatabaseInfoJson {
  db_id: number;
  has_bucket_merkle: boolean;
  /** Whether the server has OnionPIR data loaded for this DB. */
  has_onionpir?: boolean;
  /** Whether the server has per-bin OnionPIR Merkle data for this DB. */
  has_onionpir_merkle?: boolean;
  merkle_bucket?: BucketMerkleInfoJson;
  /** Per-DB OnionPIR params. When non-zero DBs have different bins_per_table
   * from main, the client must switch BFV params by reading this field. */
  onionpir?: OnionPirInfoJson;
  /** Per-DB OnionPIR per-bin Merkle info. Same shape as the top-level field. */
  onionpir_merkle?: OnionPirMerkleInfoJson;
}

// (The legacy global N-ary tree Merkle info — `MerkleInfoJson` / the
// `merkle` field — was removed: the server no longer emits a `"merkle"`
// section. Per-bucket bin Merkle below is the active scheme.)

// ─── Per-bucket bin Merkle info ──────────────────────────────────────────

export interface BucketMerkleLevelInfo {
  dpf_n: number;
  bins_per_table: number;
}

export interface BucketMerkleInfoJson {
  arity: number;
  index_levels: BucketMerkleLevelInfo[];
  chunk_levels: BucketMerkleLevelInfo[];
  index_roots: string[];   // 75 hex roots
  chunk_roots: string[];   // 80 hex roots
  super_root: string;      // hex super-root
  tree_tops_hash: string;  // SHA256 of tree-tops blob
  tree_tops_size: number;
}

/**
 * The OnionPIR Merkle trees of one kind (INDEX or DATA). Mirrors the Rust
 * `OnionMerkleKindInfo`.
 */
export interface OnionPirMerkleKindInfo {
  /** Number of trees: 75 for INDEX (one per PBC group), 1 for DATA (one
   * tree over the packed entries). */
  k: number;
  /** Plaintexts of a sibling database. 0: the bins carry their siblings. */
  num_pt: number;
}

/**
 * OnionPIR Merkle metadata for one DB: binary trees whose leaves are the
 * bins, each bin ending in the sibling hashes of its lowest
 * `in_bin_levels` levels. One tree per INDEX PBC group and one over the
 * packed DATA entries, anchored by a single `super_root` over their roots.
 * Mirrors the server's `append_onionpir_merkle_json` output and the Rust
 * `OnionMerkleInfo`.
 */
export interface OnionPirMerkleInfoJson {
  /** Merkle arity (children per internal node): 2. */
  arity: number;
  /** Sibling levels stored at the end of every bin: 8. */
  in_bin_levels?: number;
  /** Hash over the roots of every tree — the pinned anchor. */
  super_root: string;
  /** SHA256 of the whole tree-top blob (belt-and-suspenders). */
  tree_tops_hash: string;
  /** Byte length of the tree-top blob, as declared in the JSON. */
  tree_tops_size: number;
  /** INDEX trees. */
  index: OnionPirMerkleKindInfo;
  /** DATA trees. */
  data: OnionPirMerkleKindInfo;
}

// ─── JSON request message ────────────────────────────────────────────────────

/** Pre-built request: [4B len=1 LE][1B variant=REQ_GET_INFO_JSON] */
const INFO_JSON_REQUEST = new Uint8Array([1, 0, 0, 0, REQ_GET_INFO_JSON]);

// ─── Parser ──────────────────────────────────────────────────────────────────

function parseBucketMerkleInfo(mb: any): BucketMerkleInfoJson {
  return {
    arity: mb.arity ?? 8,
    index_levels: mb.index_levels ?? [],
    chunk_levels: mb.chunk_levels ?? [],
    index_roots: mb.index_roots ?? [],
    chunk_roots: mb.chunk_roots ?? [],
    super_root: mb.super_root ?? '',
    tree_tops_hash: mb.tree_tops_hash ?? '',
    tree_tops_size: mb.tree_tops_size ?? 0,
  };
}

/**
 * Parse a JSON server info string into a typed object.
 * Handles bigint conversion for tag_seed fields (hex string → bigint).
 */
export function parseServerInfoJson(jsonStr: string): ServerInfoJson {
  const raw = JSON.parse(jsonStr);

  const info: ServerInfoJson = {
    index_bins_per_table: raw.index_bins_per_table,
    chunk_bins_per_table: raw.chunk_bins_per_table,
    index_k: raw.index_k,
    chunk_k: raw.chunk_k,
    tag_seed: BigInt(raw.tag_seed),
    index_dpf_n: raw.index_dpf_n,
    chunk_dpf_n: raw.chunk_dpf_n,
    index_slots_per_bin: raw.index_slots_per_bin,
    index_slot_size: raw.index_slot_size,
    chunk_slots_per_bin: raw.chunk_slots_per_bin,
    chunk_slot_size: raw.chunk_slot_size,
    role: raw.role,
  };
  if (raw.gas !== undefined) info.gas = raw.gas;
  if (raw.credits && typeof raw.credits === 'object') {
    info.credits = { enabled: raw.credits.enabled === true, required: raw.credits.required === true };
    if (raw.credits.access !== undefined) info.credits.access = raw.credits.access;
    if (typeof raw.credits.free_queue_wait_ms === 'number') {
      info.credits.free_queue_wait_ms = raw.credits.free_queue_wait_ms;
    }
  }

  if (raw.onionpir) {
    info.onionpir = {
      total_packed_entries: raw.onionpir.total_packed_entries,
      index_bins_per_table: raw.onionpir.index_bins_per_table,
      chunk_bins_per_table: raw.onionpir.chunk_bins_per_table,
      tag_seed: BigInt(raw.onionpir.tag_seed),
      index_master_seed: raw.onionpir.index_master_seed != null ? BigInt(raw.onionpir.index_master_seed) : 0n,
      chunk_master_seed: raw.onionpir.chunk_master_seed != null ? BigInt(raw.onionpir.chunk_master_seed) : 0n,
      index_k: raw.onionpir.index_k,
      chunk_k: raw.onionpir.chunk_k,
      index_slots_per_bin: raw.onionpir.index_slots_per_bin,
      index_slot_size: raw.onionpir.index_slot_size,
      chunk_slots_per_bin: raw.onionpir.chunk_slots_per_bin,
      chunk_slot_size: raw.onionpir.chunk_slot_size,
    };
  }

  const parseOnionPirMerkle = (om: any): OnionPirMerkleInfoJson => {
    const parseKind = (st: any): OnionPirMerkleKindInfo => ({
      k: st.k ?? 0,
      num_pt: st.num_pt ?? 0,
    });
    return {
      arity: om.arity ?? 0,
      super_root: om.super_root ?? '',
      tree_tops_hash: om.tree_tops_hash ?? '',
      tree_tops_size: om.tree_tops_size ?? 0,
      ...(om.in_bin_levels ? { in_bin_levels: om.in_bin_levels } : {}),
      index: parseKind(om.index ?? {}),
      data: parseKind(om.data ?? {}),
    };
  };

  const parseOnionPir = (op: any): OnionPirInfoJson => ({
    total_packed_entries: op.total_packed_entries,
    index_bins_per_table: op.index_bins_per_table,
    chunk_bins_per_table: op.chunk_bins_per_table,
    tag_seed: BigInt(op.tag_seed),
    index_master_seed: op.index_master_seed != null ? BigInt(op.index_master_seed) : 0n,
    chunk_master_seed: op.chunk_master_seed != null ? BigInt(op.chunk_master_seed) : 0n,
    index_k: op.index_k,
    chunk_k: op.chunk_k,
    index_slots_per_bin: op.index_slots_per_bin,
    index_slot_size: op.index_slot_size,
    chunk_slots_per_bin: op.chunk_slots_per_bin,
    chunk_slot_size: op.chunk_slot_size,
  });

  if (raw.onionpir_merkle && typeof raw.onionpir_merkle === 'object') {
    info.onionpir_merkle = parseOnionPirMerkle(raw.onionpir_merkle);
  }

  if (raw.merkle_bucket && typeof raw.merkle_bucket === 'object') {
    const mb = raw.merkle_bucket;
    info.merkle_bucket = parseBucketMerkleInfo(mb);
  }

  if (Array.isArray(raw.databases)) {
    info.databases = raw.databases.map((db: any) => {
      const entry: PerDatabaseInfoJson = {
        db_id: db.db_id,
        has_bucket_merkle: db.has_bucket_merkle ?? false,
        has_onionpir: db.has_onionpir ?? false,
        has_onionpir_merkle: db.has_onionpir_merkle ?? false,
      };
      if (db.merkle_bucket && typeof db.merkle_bucket === 'object') {
        entry.merkle_bucket = parseBucketMerkleInfo(db.merkle_bucket);
      }
      if (db.onionpir && typeof db.onionpir === 'object') {
        entry.onionpir = parseOnionPir(db.onionpir);
      }
      if (db.onionpir_merkle && typeof db.onionpir_merkle === 'object') {
        entry.onionpir_merkle = parseOnionPirMerkle(db.onionpir_merkle);
      }
      return entry;
    });
  }

  return info;
}

// ─── Fetch ───────────────────────────────────────────────────────────────────

/**
 * Fetch JSON server info from a connected ManagedWebSocket.
 *
 * Wire format:
 *   Request:  [4B len=1 LE][1B 0x03]
 *   Response: [4B len LE][1B 0x03][JSON bytes...]
 */
export async function fetchServerInfoJson(
  ws: ManagedWebSocket,
  onRoundtrip?: (requestBytes: number, responseBytes: number) => void,
): Promise<ServerInfoJson> {
  const raw = await ws.sendRaw(INFO_JSON_REQUEST);
  onRoundtrip?.(INFO_JSON_REQUEST.length, raw.length);

  // Response: [4B length LE][1B variant][JSON payload...]
  if (raw.length < 6) {
    throw new Error('Server info response too short');
  }

  const variant = raw[4];
  if (variant === 0xFF) {
    throw new Error('Server returned error for GetInfoJson');
  }

  const jsonBytes = raw.slice(5);
  const jsonStr = new TextDecoder().decode(jsonBytes);
  return parseServerInfoJson(jsonStr);
}

// ─── Database Catalog ──────────────────────────────────────────────────────

export interface DatabaseCatalogEntry {
  dbId: number;
  /** 0 = full UTXO snapshot, 1 = delta between two heights. */
  dbType: number;
  name: string;
  /** Base height (0 for full snapshots, start height for deltas). */
  baseHeight: number;
  /** Tip height (snapshot height for full, end height for deltas). */
  height: number;
  indexBinsPerTable: number;
  chunkBinsPerTable: number;
  indexK: number;
  chunkK: number;
  tagSeed: bigint;
  dpfNIndex: number;
  dpfNChunk: number;
  /** Whether this database has per-bucket bin Merkle verification data. */
  hasBucketMerkle: boolean;
  /** INDEX/CHUNK cuckoo master seeds, derived from the chain anchor. */
  indexMasterSeed: bigint;
  chunkMasterSeed: bigint;
  /** Chain-anchor kind: 0 = none, 1 = snapshot, 2 = delta. */
  anchorKind: number;
  /** Hex of the raw anchor bytes (36/72), or "" without an anchor. */
  anchorHex: string;
  /**
   * DB schema the server reports. This client queries DB V3 only (32-byte
   * SHA-256 script keys, 8-byte tags): the catalog decoders reject a catalog
   * that lists any other schema, and `requireDbV3` guards every query.
   */
  schemaVersion: number;
}

/** INDEX slot bytes of the DPF/HarmonyPIR tables: the tag and 5 bytes that
 * locate the chunks. */
const INDEX_SLOT_SIZE = TAG_SIZE + 5;

/** Whether `db` is a DB V3 database. */
export function isDbV3(db: Pick<DatabaseCatalogEntry, 'schemaVersion'>): boolean {
  return db.schemaVersion === DB_SCHEMA_VERSION;
}

/**
 * Throw unless `db` is a DB V3 database. A script key is SHA-256(scriptPubKey)
 * and is meaningful to no other schema, so nothing else is queried or
 * verified.
 */
export function requireDbV3(db: Pick<DatabaseCatalogEntry, 'dbId' | 'schemaVersion'>): void {
  if (!isDbV3(db)) {
    throw new Error(
      `db_id ${db.dbId} is not a DB V3 database (schema ${db.schemaVersion ?? 'unspecified'}): ` +
      'this client queries DB V3 only',
    );
  }
}

/** The DB V3 database `dbId` of `catalog`. Throws when the catalog is
 * missing, does not list `dbId`, or lists it in another schema. */
export function requireDbV3Entry(
  catalog: DatabaseCatalog | null | undefined,
  dbId: number,
): DatabaseCatalogEntry {
  if (!catalog) {
    throw new Error(`No DB V3 database catalog from the server: db_id ${dbId} cannot be queried`);
  }
  const db = catalog.databases.find(entry => entry.dbId === dbId);
  if (!db) throw new Error(`db_id ${dbId} is not in the server's database catalog`);
  requireDbV3(db);
  return db;
}

/** The schema fields of a DB V3 entry in the WASM catalog JSON. */
const DB_V3_CATALOG_SCHEMA = {
  schemaVersion: DB_SCHEMA_VERSION,
  scriptHashLength: SCRIPT_KEY_LENGTH,
  tagSize: TAG_SIZE,
  indexSlotSize: INDEX_SLOT_SIZE,
} as const;

/** The schema fields of `db` for `WasmDatabaseCatalog.fromJson`. Throws
 * unless `db` is a DB V3 database. */
export function dbV3CatalogSchema(
  db: Pick<DatabaseCatalogEntry, 'dbId' | 'schemaVersion'>,
): typeof DB_V3_CATALOG_SCHEMA {
  requireDbV3(db);
  return DB_V3_CATALOG_SCHEMA;
}

export interface DatabaseCatalog {
  databases: DatabaseCatalogEntry[];
}

/**
 * Translate the catalog returned by `WasmDatabaseCatalog.toJson()` into the
 * web client's canonical catalog shape.
 */
export function databaseCatalogFromWasmJson(raw: any): DatabaseCatalog {
  if (!raw || !Array.isArray(raw.databases)) {
    throw new Error('WASM database catalog is missing databases');
  }

  const asBigInt = (value: unknown, field: string): bigint => {
    try {
      return BigInt(value as string | number | bigint);
    } catch {
      throw new Error(`WASM database catalog has invalid ${field}`);
    }
  };
  const asNumber = (value: unknown, field: string): number => {
    const result = Number(value);
    if (!Number.isInteger(result) || result < 0) {
      throw new Error(`WASM database catalog has invalid ${field}`);
    }
    return result;
  };

  const catalog: DatabaseCatalog = {
    databases: raw.databases.map((db: any, index: number): DatabaseCatalogEntry => {
      if (!db || typeof db !== 'object') {
        throw new Error(`WASM database catalog entry ${index} is invalid`);
      }
      return {
        dbId: asNumber(db.dbId, `databases[${index}].dbId`),
        dbType: asNumber(db.dbType, `databases[${index}].dbType`),
        name: typeof db.name === 'string' ? db.name : '',
        baseHeight: asNumber(db.baseHeight, `databases[${index}].baseHeight`),
        height: asNumber(db.height, `databases[${index}].height`),
        indexBinsPerTable: asNumber(
          db.indexBins ?? db.indexBinsPerTable,
          `databases[${index}].indexBins`,
        ),
        chunkBinsPerTable: asNumber(
          db.chunkBins ?? db.chunkBinsPerTable,
          `databases[${index}].chunkBins`,
        ),
        indexK: asNumber(db.indexK, `databases[${index}].indexK`),
        chunkK: asNumber(db.chunkK, `databases[${index}].chunkK`),
        tagSeed: asBigInt(db.tagSeed, `databases[${index}].tagSeed`),
        dpfNIndex: asNumber(db.dpfNIndex, `databases[${index}].dpfNIndex`),
        dpfNChunk: asNumber(db.dpfNChunk, `databases[${index}].dpfNChunk`),
        hasBucketMerkle: db.hasBucketMerkle === true,
        indexMasterSeed: asBigInt(
          db.indexMasterSeed ?? 0,
          `databases[${index}].indexMasterSeed`,
        ),
        chunkMasterSeed: asBigInt(
          db.chunkMasterSeed ?? 0,
          `databases[${index}].chunkMasterSeed`,
        ),
        anchorKind: asNumber(db.anchorKind ?? 0, `databases[${index}].anchorKind`),
        anchorHex: typeof db.anchorHex === 'string' ? db.anchorHex : '',
        schemaVersion: dbV3SchemaFromWasmJson(db, index),
      };
    }),
  };
  return catalog;
}

/** The schema of one WASM catalog entry, which must be the DB V3 tuple. */
function dbV3SchemaFromWasmJson(db: any, index: number): number {
  for (const [field, expected] of Object.entries(DB_V3_CATALOG_SCHEMA)) {
    if (db[field] !== expected) {
      throw new Error(
        `WASM database catalog entry ${index} (db_id ${db.dbId}) is not a DB V3 database: ` +
        `${field} is ${db[field] ?? 'absent'}, expected ${expected}`,
      );
    }
  }
  return DB_SCHEMA_VERSION;
}

/** Pre-built request: [4B len=1 LE][1B variant] */
const CATALOG_V2_REQUEST = new Uint8Array([1, 0, 0, 0, REQ_GET_DB_CATALOG_V2]);

/**
 * Decode a database catalog response.
 *
 * Wire format:
 *   [1B num_databases]
 *   Per database:
 *     [1B db_id][1B db_type][1B name_len][name bytes]
 *     [4B base_height LE][4B height LE]
 *     [4B index_bins LE][4B chunk_bins LE]
 *     [1B index_k][1B chunk_k][8B tag_seed LE]
 *     [1B dpf_n_index][1B dpf_n_chunk][1B has_bucket_merkle]
 *   [1B 0x01] per database: [8B index_master_seed LE][8B chunk_master_seed LE]
 *     [1B anchor_kind][36B snapshot anchor | 72B delta anchor | nothing]
 *   [1B 0x02] per database: [1B schema_version][1B script_hash_len][1B tag_size]
 *
 * Every database must be DB V3 (schema tuple 3, 32, 8): a catalog without
 * the schema block, or with any other tuple, is rejected.
 */
export function decodeDatabaseCatalog(data: Uint8Array): DatabaseCatalog {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let pos = 0;
  const numDatabases = data[pos++];
  const databases: DatabaseCatalogEntry[] = [];

  for (let i = 0; i < numDatabases; i++) {
    const dbId = data[pos++];
    const dbType = data[pos++];
    const nameLen = data[pos++];
    const name = new TextDecoder().decode(data.slice(pos, pos + nameLen));
    pos += nameLen;
    const baseHeight = dv.getUint32(pos, true); pos += 4;
    const height = dv.getUint32(pos, true); pos += 4;
    const indexBinsPerTable = dv.getUint32(pos, true); pos += 4;
    const chunkBinsPerTable = dv.getUint32(pos, true); pos += 4;
    const indexK = data[pos++];
    const chunkK = data[pos++];
    const tagSeed = dv.getBigUint64(pos, true); pos += 8;
    const dpfNIndex = data[pos++];
    const dpfNChunk = data[pos++];
    // has_bucket_merkle: always present in current wire format (1 byte, 0 or 1)
    const hasBucketMerkle = pos < data.length ? data[pos++] !== 0 : false;

    databases.push({
      dbId, dbType, name, baseHeight, height,
      indexBinsPerTable, chunkBinsPerTable,
      indexK, chunkK, tagSeed,
      dpfNIndex, dpfNChunk, hasBucketMerkle,
      // Set from the trailing sections below.
      indexMasterSeed: 0n, chunkMasterSeed: 0n, anchorKind: 0, anchorHex: "",
      schemaVersion: 0,
    });
  }

  // Trailing section CATALOG_EXT_V1 (0x01): per-entry master seeds + chain
  // anchor. Mirrors runtime::protocol::encode_db_catalog.
  const CATALOG_EXT_V1 = 0x01;
  if (pos < data.length && data[pos] === CATALOG_EXT_V1) {
    pos++;
    for (const db of databases) {
      if (pos + 17 > data.length) throw new Error('Truncated catalog seed extension');
      db.indexMasterSeed = dv.getBigUint64(pos, true); pos += 8;
      db.chunkMasterSeed = dv.getBigUint64(pos, true); pos += 8;
      const kind = data[pos++];
      db.anchorKind = kind;
      const n = kind === 1 ? 36 : kind === 2 ? 72 : 0;
      if (n > 0 && pos + n <= data.length) {
        const bytes = data.slice(pos, pos + n);
        db.anchorHex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
        pos += n;
      }
    }
  }

  // Trailing section CATALOG_EXT_V2 (0x02): per-entry schema tuple. A server
  // emits it when it holds a DB V3 database.
  const CATALOG_EXT_V2 = 0x02;
  if (pos < data.length && data[pos] === CATALOG_EXT_V2) {
    pos++;
    for (const db of databases) {
      if (pos + 3 > data.length) throw new Error('Truncated catalog schema extension');
      const [schemaVersion, scriptHashLength, tagSize] = data.subarray(pos, pos + 3);
      pos += 3;
      if (
        schemaVersion !== DB_SCHEMA_VERSION ||
        scriptHashLength !== SCRIPT_KEY_LENGTH ||
        tagSize !== TAG_SIZE
      ) {
        throw new Error(
          `db_id ${db.dbId} is not a DB V3 database (schema tuple ` +
          `${schemaVersion},${scriptHashLength},${tagSize}): this client queries DB V3 only`,
        );
      }
      db.schemaVersion = schemaVersion;
    }
  } else if (databases.length > 0) {
    throw new Error(
      'Database catalog has no schema section: the server lists no DB V3 database, ' +
      'and this client queries DB V3 only',
    );
  }
  return { databases };
}

/**
 * Fetch the database catalog from a connected server with
 * `REQ_GET_DB_CATALOG_V2` (0x16), the request a server that holds DB V3
 * databases answers. There is no other catalog request: a server that
 * rejects it cannot be queried.
 *
 * Wire format:
 *   Request:  [4B len=1 LE][1B 0x16]
 *   Response: [4B len LE][1B 0x16][catalog bytes...]
 */
export async function fetchDatabaseCatalog(
  ws: Pick<ManagedWebSocket, 'sendRaw'>,
  onRoundtrip?: (requestBytes: number, responseBytes: number) => void,
): Promise<DatabaseCatalog> {
  const request = CATALOG_V2_REQUEST;
  const raw = await ws.sendRaw(request);
  onRoundtrip?.(request.length, raw.length);
  if (raw.length >= 5 && raw[4] === 0xFF) {
    throw new Error(
      'Server rejected the database catalog request (0x16): it does not serve DB V3 databases',
    );
  }
  if (raw.length < 6) {
    throw new Error('Database catalog response too short');
  }
  const variant = raw[4];
  if (variant !== request[4]) {
    throw new Error(`Unexpected database catalog response 0x${variant.toString(16)}`);
  }
  return decodeDatabaseCatalog(raw.slice(5));
}
