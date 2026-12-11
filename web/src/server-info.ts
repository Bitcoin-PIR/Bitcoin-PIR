/**
 * Shared server info fetching and parsing for all PIR backends.
 *
 * Sends REQ_GET_INFO_JSON (0x03) to the server and parses the JSON response.
 * All backends extract their parameters from the same JSON structure.
 */

import { REQ_GET_INFO_JSON, REQ_GET_DB_CATALOG, REQ_GET_DB_CATALOG_V2 } from './constants.js';
import type { ManagedWebSocket } from './ws.js';

// ─── Types ───────────────────────────────────────────────────────────────────

export interface OnionPirInfoJson {
  total_packed_entries: number;
  index_bins_per_table: number;
  chunk_bins_per_table: number;
  tag_seed: bigint;
  /**
   * INDEX/CHUNK cuckoo master seeds (chain-derived for v2 DBs). `0n`
   * when the server doesn't emit them (pre-ext server) — the client
   * then keeps its legacy-constant default.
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
 * Per-kind sibling-DB parameters for the per-group OnionPIR Merkle
 * (Phase 3 per-group redesign). One independent arity-`arity` Merkle
 * tree per PBC group; `k` = number of PBC groups = number of per-group
 * trees = FHE queries in one sibling pass; `num_pt` = plaintexts in
 * each per-group sibling DB. Mirrors the Rust `OnionMerkleKindInfo`.
 */
export interface OnionPirMerkleKindInfo {
  /** Number of trees: the PBC groups in DB V2; in DB V3, 75 for INDEX and
   * 1 for DATA. */
  k: number;
  /** Plaintexts of each per-group sibling DB. 0 in DB V3, which has no
   * sibling DB. */
  num_pt: number;
}

/**
 * Per-group OnionPIR Merkle metadata for one DB (Phase 3 redesign).
 *
 * Replaces the old flat per-table trees: there is now one independent
 * Merkle tree per PBC group (75 INDEX + 80 DATA), anchored by a single
 * `super_root` = SHA256 of the 155 concatenated per-group roots. Mirrors
 * the server's `append_onionpir_merkle_json` output and the Rust
 * `OnionMerkleInfo`.
 */
export interface OnionPirMerkleInfoJson {
  /** Merkle arity (children per internal node) — same for every tree. */
  arity: number;
  /** Sibling levels stored at the end of every bin: 8 for a DB V3 database
   * (binary trees, no sibling DB), absent for DB V2. */
  in_bin_levels?: number;
  /** SHA256 of the 155 concatenated per-group roots — the pinned anchor. */
  super_root: string;
  /** SHA256 of the whole 155-tree tree-top blob (belt-and-suspenders). */
  tree_tops_hash: string;
  /** Byte length of the tree-top blob, as declared in the JSON. */
  tree_tops_size: number;
  /** INDEX per-group sibling-DB parameters. */
  index: OnionPirMerkleKindInfo;
  /** DATA per-group sibling-DB parameters. */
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
  /**
   * INDEX/CHUNK cuckoo master seeds delivered by the server (chain-derived
   * for v2 DBs). 0n for a legacy server that doesn't emit the ext section.
   */
  indexMasterSeed: bigint;
  chunkMasterSeed: bigint;
  /** Chain-anchor kind: 0 = none (legacy), 1 = snapshot, 2 = delta. */
  anchorKind: number;
  /** Hex of the raw anchor bytes (36/72), or "" for legacy DBs. */
  anchorHex: string;
  /** Defaults to V2 when an old server omits schema metadata. */
  schemaVersion?: 2 | 3;
  scriptHashLength?: 20 | 32;
  tagSize?: 8 | 16;
  indexSlotSize?: 13 | 21;
}

export function catalogSchemaVersion(db: DatabaseCatalogEntry): 2 | 3 {
  const schemaVersion = db.schemaVersion ?? 2;
  const scriptHashLength = db.scriptHashLength ?? (schemaVersion === 3 ? 32 : 20);
  const tagSize = db.tagSize ?? (schemaVersion === 3 ? 16 : 8);
  const indexSlotSize = db.indexSlotSize ?? tagSize + 5;
  if (
    (schemaVersion !== 2 && schemaVersion !== 3) ||
    (schemaVersion === 2 && (scriptHashLength !== 20 || tagSize !== 8 || indexSlotSize !== 13)) ||
    (schemaVersion === 3 && (scriptHashLength !== 32 || tagSize !== 16 || indexSlotSize !== 21))
  ) {
    throw new Error(`Invalid DB schema tuple for db_id ${db.dbId}`);
  }
  return schemaVersion;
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
        schemaVersion: asNumber(db.schemaVersion ?? 2, `databases[${index}].schemaVersion`) as 2 | 3,
        scriptHashLength: asNumber(
          db.scriptHashLength ?? 20,
          `databases[${index}].scriptHashLength`,
        ) as 20 | 32,
        tagSize: asNumber(db.tagSize ?? 8, `databases[${index}].tagSize`) as 8 | 16,
        indexSlotSize: asNumber(
          db.indexSlotSize ?? 13,
          `databases[${index}].indexSlotSize`,
        ) as 13 | 21,
      };
    }),
  };
  catalog.databases.forEach(catalogSchemaVersion);
  return catalog;
}

/** Pre-built requests: [4B len=1 LE][1B variant] */
const CATALOG_REQUEST = new Uint8Array([1, 0, 0, 0, REQ_GET_DB_CATALOG]);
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
 *     [1B dpf_n_index][1B dpf_n_chunk]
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
      // Patched from the trailing ext section below; defaults for a
      // legacy server that doesn't emit it.
      indexMasterSeed: 0n, chunkMasterSeed: 0n, anchorKind: 0, anchorHex: "",
      schemaVersion: 2, scriptHashLength: 20, tagSize: 8, indexSlotSize: 13,
    });
  }

  // Trailing ext section (CATALOG_EXT_V1 = 0x01): per-entry master seeds
  // + chain anchor. Mirrors runtime::protocol::encode_db_catalog. A
  // pre-ext server stops after the entries above, leaving the defaults.
  const CATALOG_EXT_V1 = 0x01;
  if (pos < data.length && data[pos] === CATALOG_EXT_V1) {
    pos++;
    for (const db of databases) {
      if (pos + 17 > data.length) break; // truncated ext — keep defaults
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

  const CATALOG_EXT_V2 = 0x02;
  if (pos < data.length && data[pos] === CATALOG_EXT_V2) {
    pos++;
    for (const db of databases) {
      if (pos + 3 > data.length) throw new Error('Truncated catalog schema extension');
      const tuple = [data[pos], data[pos + 1], data[pos + 2]];
      pos += 3;
      if (tuple[0] === 2 && tuple[1] === 20 && tuple[2] === 8) {
        Object.assign(db, { schemaVersion: 2, scriptHashLength: 20, tagSize: 8, indexSlotSize: 13 });
      } else if (tuple[0] === 3 && tuple[1] === 32 && tuple[2] === 16) {
        Object.assign(db, { schemaVersion: 3, scriptHashLength: 32, tagSize: 16, indexSlotSize: 21 });
      } else {
        throw new Error(`Invalid catalog schema tuple for db_id ${db.dbId}: ${tuple.join(',')}`);
      }
    }
  }
  databases.forEach(catalogSchemaVersion);
  return { databases };
}

/**
 * Fetch the database catalog from a connected server.
 *
 * Asks for the schema-aware catalog (0x16) first. A server that predates it
 * answers RESP_ERROR and keeps the connection; the legacy catalog (0x02) is
 * then all such a server can hold, DB V2 entries.
 *
 * Wire format:
 *   Request:  [4B len=1 LE][1B variant]
 *   Response: [4B len LE][1B variant][catalog bytes...]
 */
export async function fetchDatabaseCatalog(
  ws: Pick<ManagedWebSocket, 'sendRaw'>,
  onRoundtrip?: (requestBytes: number, responseBytes: number) => void,
): Promise<DatabaseCatalog> {
  let request = CATALOG_V2_REQUEST;
  let raw = await ws.sendRaw(request);
  onRoundtrip?.(request.length, raw.length);
  if (raw.length >= 5 && raw[4] === 0xFF) {
    request = CATALOG_REQUEST;
    raw = await ws.sendRaw(request);
    onRoundtrip?.(request.length, raw.length);
  }
  if (raw.length < 6) {
    throw new Error('Database catalog response too short');
  }
  const variant = raw[4];
  if (variant === 0xFF) {
    throw new Error('Server returned error for database catalog request');
  }
  if (variant !== request[4]) {
    throw new Error(`Unexpected database catalog response 0x${variant.toString(16)}`);
  }
  return decodeDatabaseCatalog(raw.slice(5));
}
