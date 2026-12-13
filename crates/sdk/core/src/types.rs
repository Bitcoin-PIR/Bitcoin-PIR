//! Core types for PIR SDK.
//!
//! These types are shared between server and client implementations.

use pir_core::params::TableParams;

/// A 20-byte DB V2 script hash (HASH160 of the script).
pub type ScriptHash = [u8; 20];
/// A 32-byte DB V3 script hash (SHA-256 of the script).
pub type ScriptHashV3 = [u8; 32];

/// Script key accepted by dual-schema clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ScriptKey {
    Hash160([u8; 20]),
    Sha256([u8; 32]),
}

impl ScriptKey {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Hash160(hash) => hash,
            Self::Sha256(hash) => hash,
        }
    }

    pub const fn schema(&self) -> DbSchema {
        match self {
            Self::Hash160(_) => DbSchema::V2,
            Self::Sha256(_) => DbSchema::V3,
        }
    }

    pub fn schema_version(&self) -> u8 {
        match self {
            Self::Hash160(_) => 2,
            Self::Sha256(_) => 3,
        }
    }

    pub fn derive_groups(&self, k: usize) -> [usize; 3] {
        match self {
            Self::Hash160(hash) => pir_core::hash::derive_groups_3(hash, k),
            Self::Sha256(hash) => pir_core::hash::derive_groups_3_v3(hash, k),
        }
    }

    pub fn cuckoo_hash(&self, key: u64, bins: usize) -> usize {
        match self {
            Self::Hash160(hash) => pir_core::hash::cuckoo_hash(hash, key, bins),
            Self::Sha256(hash) => pir_core::hash::cuckoo_hash_v3(hash, key, bins),
        }
    }

    /// The 8-byte fingerprint tag of this key under `seed`.
    pub fn tag(&self, seed: u64) -> [u8; 8] {
        match self {
            Self::Hash160(hash) => pir_core::hash::compute_tag(seed, hash).to_le_bytes(),
            Self::Sha256(hash) => pir_core::hash::compute_tag_v3(seed, hash),
        }
    }
}

impl From<ScriptHash> for ScriptKey {
    fn from(hash: ScriptHash) -> Self {
        Self::Hash160(hash)
    }
}

impl From<ScriptHashV3> for ScriptKey {
    fn from(hash: ScriptHashV3) -> Self {
        Self::Sha256(hash)
    }
}

/// Database script-key and INDEX tag layout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DbSchema {
    #[default]
    V2,
    V3,
}

/// A single UTXO entry returned from a PIR query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UtxoEntry {
    /// Transaction ID (32 bytes, little-endian).
    pub txid: [u8; 32],
    /// Output index within the transaction.
    pub vout: u32,
    /// Amount in satoshis.
    pub amount_sats: u64,
}

/// A reference to one cuckoo bin inspected during a PIR query.
///
/// Populated into [`QueryResult::index_bins`] / [`QueryResult::chunk_bins`]
/// by release-safe verified inspector queries for audit/debug output. These
/// fields are evidence metadata, not a standalone caller-supplied proof API;
/// the client binds them to the exact query inputs and verifies them before
/// releasing a positive result.
///
/// The `bin_content` is the XOR-reconstructed bin payload (all slots, not
/// just the matched slot) — i.e. exactly what the Merkle leaf hash is
/// computed over (`SHA256(bin_index_le || bin_content)`). Rebuilding a
/// `BucketMerkleItem` from this struct is a direct field copy.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BucketRef {
    /// PBC group this bin belongs to (0..k).
    pub pbc_group: u32,
    /// Cuckoo bin index within the group's flat table.
    pub bin_index: u32,
    /// XOR-reconstructed bin content (slots_per_bin × slot_size bytes).
    pub bin_content: Vec<u8>,
}

impl UtxoEntry {
    /// Create a new UTXO entry.
    pub fn new(txid: [u8; 32], vout: u32, amount_sats: u64) -> Self {
        Self {
            txid,
            vout,
            amount_sats,
        }
    }

    /// Returns the outpoint as a 36-byte array (txid || vout_le).
    pub fn outpoint(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..32].copy_from_slice(&self.txid);
        out[32..36].copy_from_slice(&self.vout.to_le_bytes());
        out
    }
}

/// Type of PIR database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DatabaseKind {
    /// Full UTXO set snapshot at a single height.
    Full,
    /// Delta (new + spent UTXOs) between two heights.
    Delta {
        /// Starting height of the delta.
        base_height: u32,
    },
}

impl DatabaseKind {
    /// Returns true if this is a full snapshot.
    pub fn is_full(&self) -> bool {
        matches!(self, DatabaseKind::Full)
    }

    /// Returns true if this is a delta.
    pub fn is_delta(&self) -> bool {
        matches!(self, DatabaseKind::Delta { .. })
    }

    /// Returns the base height for deltas, or 0 for full snapshots.
    pub fn base_height(&self) -> u32 {
        match self {
            DatabaseKind::Full => 0,
            DatabaseKind::Delta { base_height } => *base_height,
        }
    }
}

/// Information about a database available on the server.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DatabaseInfo {
    /// Database ID (index in the server's database list).
    pub db_id: u8,
    /// Whether this is a full snapshot or delta.
    pub kind: DatabaseKind,
    /// Human-readable name (e.g., "main", "delta_940611_944000").
    pub name: String,
    /// Tip height (snapshot height for full, end height for deltas).
    pub height: u32,
    /// INDEX-level bins per table.
    pub index_bins: u32,
    /// CHUNK-level bins per table.
    pub chunk_bins: u32,
    /// INDEX-level group count (K).
    pub index_k: u8,
    /// CHUNK-level group count (K).
    pub chunk_k: u8,
    /// Tag seed for INDEX-level fingerprints.
    pub tag_seed: u64,
    /// DPF domain exponent for INDEX level.
    pub dpf_n_index: u8,
    /// DPF domain exponent for CHUNK level.
    pub dpf_n_chunk: u8,
    /// Whether this database has per-bucket bin Merkle verification data.
    pub has_bucket_merkle: bool,
    /// INDEX cuckoo master seed, delivered by the server (read from the
    /// DB header). The client computes cuckoo placements with THIS value,
    /// not a hardcoded constant — required since the build-side const was
    /// zeroed in favour of chain-derived seeds.
    pub index_master_seed: u64,
    /// CHUNK cuckoo master seed, delivered by the server.
    pub chunk_master_seed: u64,
    /// Chain-anchor kind: 0 = none (legacy DB), 1 = snapshot, 2 = delta.
    /// Stored as a primitive (+ `anchor_bytes`) rather than a typed
    /// `HeaderAnchor` so `DatabaseInfo` stays trivially serde-serializable.
    pub anchor_kind: u8,
    /// Raw anchor bytes matching `anchor_kind` (empty / 36 / 72). Use
    /// [`DatabaseInfo::chain_anchor`] to reconstruct the typed anchor.
    pub anchor_bytes: Vec<u8>,
    /// Script-key schema. Missing metadata defaults to DB V2.
    #[cfg_attr(feature = "serde", serde(default))]
    pub schema: DbSchema,
}

impl DatabaseInfo {
    /// Whether `other` describes the same database: the same `db_id` and
    /// every parameter a query depends on. The name is a label a server
    /// chooses and is not compared.
    pub fn same_database(&self, other: &Self) -> bool {
        self.db_id == other.db_id
            && self.kind == other.kind
            && self.height == other.height
            && self.index_bins == other.index_bins
            && self.chunk_bins == other.chunk_bins
            && self.index_k == other.index_k
            && self.chunk_k == other.chunk_k
            && self.tag_seed == other.tag_seed
            && self.dpf_n_index == other.dpf_n_index
            && self.dpf_n_chunk == other.dpf_n_chunk
            && self.has_bucket_merkle == other.has_bucket_merkle
            && self.index_master_seed == other.index_master_seed
            && self.chunk_master_seed == other.chunk_master_seed
            && self.anchor_kind == other.anchor_kind
            && self.anchor_bytes == other.anchor_bytes
            && self.schema == other.schema
    }

    pub fn schema_version(&self) -> u8 {
        match self.schema {
            DbSchema::V2 => 2,
            DbSchema::V3 => 3,
        }
    }

    pub fn script_hash_len(&self) -> usize {
        match self.schema {
            DbSchema::V2 => 20,
            DbSchema::V3 => 32,
        }
    }

    pub fn tag_size(&self) -> usize {
        match self.schema {
            DbSchema::V2 => 8,
            DbSchema::V3 => 8,
        }
    }

    pub fn index_slot_size(&self) -> usize {
        self.tag_size() + 4 + 1
    }

    pub fn onion_index_slot_size(&self) -> usize {
        self.tag_size() + 4 + 2 + 1
    }

    /// Returns the base height (0 for full snapshots).
    pub fn base_height(&self) -> u32 {
        self.kind.base_height()
    }

    /// Reconstruct the typed chain anchor from `anchor_kind` + `anchor_bytes`.
    /// `None` for legacy databases (kind 0) or malformed bytes.
    pub fn chain_anchor(&self) -> Option<pir_core::cuckoo::HeaderAnchor> {
        use pir_core::cuckoo::HeaderAnchor;
        use pir_core::seeds::{ChainAnchor, DeltaAnchor};
        match self.anchor_kind {
            1 => ChainAnchor::from_bytes(&self.anchor_bytes)
                .ok()
                .map(HeaderAnchor::Snapshot),
            2 => DeltaAnchor::from_bytes(&self.anchor_bytes)
                .ok()
                .map(HeaderAnchor::Delta),
            _ => None,
        }
    }

    /// Verify the server-delivered cuckoo seeds were honestly derived from
    /// the chain anchor.
    ///
    /// For a v2 database (anchor present), recomputes the INDEX + CHUNK
    /// master seeds (and the INDEX tag seed) from `(block_hash, height)`
    /// and checks they equal the seeds the server sent. Returns `Ok(())`
    /// for legacy databases (no anchor) or on a match; `Err(reason)` on
    /// mismatch — callers should refuse to query.
    ///
    /// This proves the seeds are a deterministic function of the anchor.
    /// To make it trustless, the caller must independently confirm the
    /// anchor block hash (see [`DatabaseInfo::anchor_display`]) against
    /// its own view of the Bitcoin chain.
    pub fn verify_anchor_seeds(&self) -> Result<(), String> {
        use pir_core::cuckoo::{verify_anchor_seeds, CuckooHeader};
        use pir_core::seeds::domain;
        let Some(anchor) = self.chain_anchor() else {
            return Ok(()); // legacy DB — nothing to verify
        };
        let index_hdr = CuckooHeader {
            schema_version: self.schema_version(),
            bins_per_table: self.index_bins as usize,
            master_seed: self.index_master_seed,
            tag_seed: self.tag_seed,
            anchor: Some(anchor),
            header_size: 0,
        };
        verify_anchor_seeds(
            &index_hdr,
            domain::INDEX_CUCKOO_MASTER,
            Some(domain::INDEX_TAG_FINGERPRINT),
        )?;
        let chunk_hdr = CuckooHeader {
            schema_version: self.schema_version(),
            bins_per_table: self.chunk_bins as usize,
            master_seed: self.chunk_master_seed,
            tag_seed: 0,
            anchor: Some(anchor),
            header_size: 0,
        };
        verify_anchor_seeds(&chunk_hdr, domain::CHUNK_CUCKOO_MASTER, None)?;
        Ok(())
    }

    /// Human-readable chain anchor `(block_hash_hex, block_height)` for
    /// surfacing to the user, who can independently confirm the block hash
    /// (e.g. against a block explorer or their own node). `None` for
    /// legacy databases. For deltas, returns the `to` (tip) endpoint.
    pub fn anchor_display(&self) -> Option<(String, u32)> {
        use pir_core::cuckoo::HeaderAnchor;
        let (hash, height) = match self.chain_anchor()? {
            HeaderAnchor::Snapshot(a) => (a.block_hash, a.block_height),
            HeaderAnchor::Delta(d) => (d.to.block_hash, d.to.block_height),
        };
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        Some((hex, height))
    }

    /// Build TableParams for the INDEX level.
    pub fn index_params(&self) -> TableParams {
        TableParams {
            k: self.index_k as usize,
            num_hashes: 3,
            master_seed: self.index_master_seed,
            slots_per_bin: 4,
            cuckoo_num_hashes: 2,
            slot_size: self.index_slot_size(),
            dpf_n: self.dpf_n_index,
            magic: pir_core::params::INDEX_PARAMS.magic,
            header_size: pir_core::params::INDEX_PARAMS.header_size,
            has_tag_seed: true,
        }
    }

    /// Build TableParams for the CHUNK level.
    pub fn chunk_params(&self) -> TableParams {
        TableParams {
            k: self.chunk_k as usize,
            num_hashes: 3,
            master_seed: self.chunk_master_seed,
            slots_per_bin: 3,
            cuckoo_num_hashes: 2,
            slot_size: pir_core::params::CHUNK_SLOT_SIZE,
            dpf_n: self.dpf_n_chunk,
            magic: pir_core::params::CHUNK_PARAMS.magic,
            header_size: pir_core::params::CHUNK_PARAMS.header_size,
            has_tag_seed: false,
        }
    }
}

/// A catalog of all databases available on a server.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DatabaseCatalog {
    /// All available databases.
    pub databases: Vec<DatabaseInfo>,
}

impl DatabaseCatalog {
    /// Create an empty catalog.
    pub fn new() -> Self {
        Self {
            databases: Vec::new(),
        }
    }

    /// Find a database by ID.
    pub fn get(&self, db_id: u8) -> Option<&DatabaseInfo> {
        self.databases.iter().find(|db| db.db_id == db_id)
    }

    /// The databases a two-server backend can query: the entries of `self`
    /// that `other` lists as well, as [`DatabaseInfo::same_database`] tells.
    /// The servers of a pair answer for their own catalogs, and one of them
    /// may serve a database the other does not.
    pub fn shared_with(&self, other: &Self) -> Self {
        Self {
            databases: self
                .databases
                .iter()
                .filter(|db| {
                    other
                        .get(db.db_id)
                        .is_some_and(|theirs| db.same_database(theirs))
                })
                .cloned()
                .collect(),
        }
    }

    /// The databases of one script-key schema, each under its own `db_id`.
    pub fn with_schema(&self, schema: DbSchema) -> Self {
        Self {
            databases: self
                .databases
                .iter()
                .filter(|db| db.schema == schema)
                .cloned()
                .collect(),
        }
    }

    /// Get all full snapshot databases.
    pub fn full_snapshots(&self) -> impl Iterator<Item = &DatabaseInfo> {
        self.databases.iter().filter(|db| db.kind.is_full())
    }

    /// Get all delta databases.
    pub fn deltas(&self) -> impl Iterator<Item = &DatabaseInfo> {
        self.databases.iter().filter(|db| db.kind.is_delta())
    }

    /// Find the best (highest height) full snapshot.
    pub fn best_full_snapshot(&self) -> Option<&DatabaseInfo> {
        self.full_snapshots().max_by_key(|db| db.height)
    }

    /// Get the latest tip height across all databases.
    pub fn latest_tip(&self) -> Option<u32> {
        self.databases.iter().map(|db| db.height).max()
    }

    /// Find deltas that start at the given base height.
    pub fn deltas_from(&self, base_height: u32) -> impl Iterator<Item = &DatabaseInfo> {
        self.databases
            .iter()
            .filter(move |db| db.kind.base_height() == base_height)
    }
}

/// Result of a single PIR query for one script hash.
///
/// `merkle_verified` is true when the query's per-bucket Merkle proofs were
/// checked and passed. A result whose proofs fail keeps its entries with
/// `merkle_verified = false`; a not-found query whose absence proof fails is
/// [`QueryResult::merkle_failed`].
///
/// A `None` in `SyncResult::results` still means "not found" — if the
/// database has Merkle commitments, absence is proved by the symmetric
/// INDEX bin probes (`INDEX_CUCKOO_NUM_HASHES=2` per query, see
/// CLAUDE.md "Merkle INDEX Item-Count Symmetry").
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct QueryResult {
    /// Decoded UTXO entries.
    pub entries: Vec<UtxoEntry>,
    /// Whether this address is a "whale" (too many UTXOs to fit in chunks).
    pub is_whale: bool,
    /// Whether the query's Merkle proofs were checked and passed.
    #[cfg_attr(feature = "serde", serde(default))]
    pub merkle_verified: bool,
    /// Raw chunk data for delta merging (only populated for delta queries).
    #[cfg_attr(feature = "serde", serde(skip))]
    pub raw_chunk_data: Option<Vec<u8>>,
    /// Inspector state: every INDEX cuckoo bin the client probed for this
    /// query. Populated only by the clients' `query_batch_with_inspector`;
    /// the main `sync` and `query_batch` paths leave this empty to keep the
    /// hot path lean.
    ///
    /// For not-found queries this always contains `INDEX_CUCKOO_NUM_HASHES=2`
    /// bins (the absence-proof invariant). For found queries it contains
    /// every position up to and including the matched one. See CLAUDE.md
    /// "Merkle INDEX Item-Count Symmetry" for why the wire count is always
    /// 2 — the observable invariant is enforced at the Merkle-item layer
    /// (`run_merkle_verification`), not here.
    #[cfg_attr(feature = "serde", serde(default))]
    pub index_bins: Vec<BucketRef>,
    /// Inspector state: every CHUNK cuckoo bin that backed a decoded UTXO.
    /// Empty for not-found, whale, and zero-chunk matches. Populated only
    /// by the inspector path.
    #[cfg_attr(feature = "serde", serde(default))]
    pub chunk_bins: Vec<BucketRef>,
    /// If this query resolved to a match, the index within
    /// [`index_bins`](Self::index_bins) of the matching bin. `None` for
    /// not-found / whale / inspector-free paths.
    #[cfg_attr(feature = "serde", serde(default))]
    pub matched_index_idx: Option<usize>,
}

impl Default for QueryResult {
    fn default() -> Self {
        Self::empty()
    }
}

impl QueryResult {
    /// Create an empty result (`merkle_verified = false`).
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            is_whale: false,
            merkle_verified: false,
            raw_chunk_data: None,
            index_bins: Vec::new(),
            chunk_bins: Vec::new(),
            matched_index_idx: None,
        }
    }

    /// Create a result with entries.
    ///
    /// Defaults `merkle_verified` to `false`.
    pub fn with_entries(entries: Vec<UtxoEntry>) -> Self {
        Self {
            entries,
            is_whale: false,
            merkle_verified: false,
            raw_chunk_data: None,
            index_bins: Vec::new(),
            chunk_bins: Vec::new(),
            matched_index_idx: None,
        }
    }

    /// A not-found query whose absence proof FAILED Merkle verification.
    ///
    /// Entries are empty and `merkle_verified` is `false`. Emitted by the
    /// per-backend `run_merkle_verification` paths, so the failure stays
    /// distinct from a verified absence (`None`).
    pub fn merkle_failed() -> Self {
        Self {
            entries: Vec::new(),
            is_whale: false,
            merkle_verified: false,
            raw_chunk_data: None,
            index_bins: Vec::new(),
            chunk_bins: Vec::new(),
            matched_index_idx: None,
        }
    }

    /// Total balance in satoshis.
    pub fn total_balance(&self) -> u64 {
        self.entries.iter().map(|e| e.amount_sats).sum()
    }

    /// Number of UTXOs.
    pub fn utxo_count(&self) -> usize {
        self.entries.len()
    }
}

/// Result of a sync operation (potentially multiple steps).
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SyncResult {
    /// Merged results for each queried script hash (in same order as input).
    pub results: Vec<Option<QueryResult>>,
    /// Final synced height.
    pub synced_height: u32,
    /// Whether this was a fresh sync (started from a full snapshot).
    pub was_fresh_sync: bool,
}

impl SyncResult {
    /// Get the result for a specific script hash by index.
    pub fn get(&self, index: usize) -> Option<&QueryResult> {
        self.results.get(index).and_then(|r| r.as_ref())
    }
}

/// PIR backend type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PirBackendType {
    /// DPF-PIR: Two-server, stateless, Distributed Point Functions.
    Dpf,
    /// HarmonyPIR: Two-server (hint + query), stateful per-group hints.
    Harmony,
    /// OnionPIR: Single-server, FHE-based.
    Onion,
}

impl PirBackendType {
    /// Returns the number of servers required for this backend.
    pub fn required_servers(&self) -> usize {
        match self {
            PirBackendType::Dpf => 2,
            PirBackendType::Harmony => 2,
            PirBackendType::Onion => 1,
        }
    }

    /// Returns true if this backend is stateful (requires setup phase).
    pub fn is_stateful(&self) -> bool {
        match self {
            PirBackendType::Dpf => false,
            PirBackendType::Harmony => true,
            PirBackendType::Onion => true,
        }
    }
}
