use crate::cli::ServerRole;
use crate::front::{Engines, Frame, Front};
use crate::onion::{OnionPirInfo, OnionPirMerkleInfo, PirCommand};
use libdpf::DpfKey;
use pir_core::params;
use runtime::protocol::*;
use runtime::table::{MappedDatabase, MappedSubTable};
use std::future::Future;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

// ─── Server state ───────────────────────────────────────────────────────────

pub(crate) struct UnifiedServerData {
    /// Shares one table scan among concurrent DPF queries.
    pub(crate) dpf_scans: crate::scan_batch::ScanBatcher,
    /// The shared half; `Deref` exposes its fields (`state`, `access`, …).
    pub(crate) front: Front,
    /// OnionPIR worker channels indexed by db_id.
    /// Each entry is `None` if that DB has no OnionPIR data (or if secondary role).
    /// Length matches `state.databases.len()`.
    pub(crate) onionpir_txs: Vec<Option<Arc<mpsc::Sender<PirCommand>>>>,
    /// Per-DB OnionPIR parameters (None if that DB has no OnionPIR data).
    /// Length matches `state.databases.len()`.
    pub(crate) onionpir_infos: Vec<Option<OnionPirInfo>>,
    /// OnionPIR per-bin Merkle info indexed by db_id.
    /// Each entry is `None` if that DB has no OnionPIR Merkle data (no
    /// `merkle_onion_tree_tops.bin` on disk).
    /// Length matches `state.databases.len()`.
    pub(crate) onionpir_merkle: Vec<Option<OnionPirMerkleInfo>>,
}

impl std::ops::Deref for UnifiedServerData {
    type Target = Front;
    fn deref(&self) -> &Front {
        &self.front
    }
}

impl Engines for UnifiedServerData {
    fn front(&self) -> &Front {
        &self.front
    }

    fn info_json(&self) -> String {
        self.server_info_json()
    }

    fn listening_lines(&self) -> Vec<String> {
        vec![format!(
            "OnionPIR: {}",
            if self.has_any_onionpir() {
                "enabled"
            } else if self.role == ServerRole::Secondary {
                "disabled (secondary role never loads OnionPIR)"
            } else {
                "disabled (no database has OnionPIR tables and tables derived from them)"
            }
        )]
    }

    fn handle<S>(self: Arc<Self>, frame: Frame<'_, S>) -> impl Future<Output = ()> + Send
    where
        S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
            + Unpin
            + Send,
    {
        crate::dispatch::handle_variant(self, frame)
    }
}

impl UnifiedServerData {
    /// Whether ANY database has OnionPIR data loaded (used as a request guard).
    pub(crate) fn has_any_onionpir(&self) -> bool {
        self.onionpir_txs.iter().any(|t| t.is_some())
    }

    /// Look up the OnionPIR worker channel for a specific db_id.
    /// Returns `None` if the db_id is out of range or if that DB has no OnionPIR data.
    pub(crate) fn onionpir_tx_for(&self, db_id: u8) -> Option<&Arc<mpsc::Sender<PirCommand>>> {
        self.onionpir_txs
            .get(db_id as usize)
            .and_then(|o| o.as_ref())
    }

    /// Look up the OnionPIR per-bin Merkle info for a specific db_id.
    /// Returns `None` if the db_id is out of range or if that DB has no Merkle data.
    pub(crate) fn onionpir_merkle_for(&self, db_id: u8) -> Option<&OnionPirMerkleInfo> {
        self.onionpir_merkle
            .get(db_id as usize)
            .and_then(|o| o.as_ref())
    }

    /// Whether ANY database has OnionPIR Merkle data loaded.
    pub(crate) fn has_any_onionpir_merkle(&self) -> bool {
        self.onionpir_merkle.iter().any(|m| m.is_some())
    }
}

impl UnifiedServerData {
    /// Append a single `OnionPirMerkleInfo` object to `json` preceded by
    /// `prefix`: `arity`, `super_root`, the tree-top blob's hash and size,
    /// `in_bin_levels`, and per kind `k`, its number of trees.
    pub(crate) fn append_onionpir_merkle_json(
        json: &mut String,
        prefix: &str,
        om: &OnionPirMerkleInfo,
    ) {
        json.push_str(prefix);
        let top_hash = pir_core::merkle::sha256(&om.tree_tops);
        json.push_str(&format!(
            r#"{{"arity":{},"super_root":"{}","tree_tops_hash":"{}","tree_tops_size":{}"#,
            om.arity,
            om.super_root_hex,
            top_hash
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>(),
            om.tree_tops.len(),
        ));
        json.push_str(&format!(
            r#","in_bin_levels":{},"index":{{"k":{}}},"data":{{"k":{}}}}}"#,
            om.in_bin_levels, om.index_k, om.data_k,
        ));
    }

    /// `,"merkle_bucket":{…}` for a database with bucket Merkle: sibling
    /// levels, per-group roots, super-root and the tree-tops digest.
    pub(crate) fn append_bucket_merkle_json(json: &mut String, db: &MappedDatabase) {
        let (Some(roots), Some(super_root), Some(tops)) = (
            &db.bucket_merkle_roots,
            &db.bucket_merkle_root,
            &db.bucket_merkle_tree_tops,
        ) else {
            return;
        };
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{:02x}", b)).collect() };
        let levels = |sibs: &[MappedSubTable]| -> String {
            sibs.iter()
                .map(|sib| {
                    format!(
                        r#"{{"dpf_n":{},"bins_per_table":{}}}"#,
                        params::compute_dpf_n(sib.bins_per_table),
                        sib.bins_per_table
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        let root_list = |groups: std::ops::Range<usize>| -> String {
            groups
                .map(|g| format!("\"{}\"", hex(&roots[g * 32..(g + 1) * 32])))
                .collect::<Vec<_>>()
                .join(",")
        };
        let index_k = db.index.params.k;
        json.push_str(&format!(
            r#","merkle_bucket":{{"arity":8,"index_levels":[{}],"chunk_levels":[{}],"index_roots":[{}],"chunk_roots":[{}],"super_root":"{}","tree_tops_hash":"{}","tree_tops_size":{}}}"#,
            levels(&db.bucket_merkle_index_siblings),
            levels(&db.bucket_merkle_chunk_siblings),
            root_list(0..index_k),
            root_list(index_k..index_k + db.chunk.params.k),
            hex(super_root),
            hex(&pir_core::merkle::sha256(tops)),
            tops.len(),
        ));
    }

    /// Build a JSON server info string covering all protocols.
    pub(crate) fn server_info_json(&self) -> String {
        let mut json = self.front.info_json_head();
        // The script-key schema of the main DB: DB V3. `info_json_head`
        // already carries its `index_slot_size`.
        json.push_str(r#","schema_version":3,"script_hash_len":32,"tag_size":8"#);

        if let Some(Some(ref opi)) = self.onionpir_infos.first() {
            json.push_str(&format!(
                r#","onionpir":{{"total_packed_entries":{},"index_bins_per_table":{},"chunk_bins_per_table":{},"tag_seed":"0x{:016x}","index_master_seed":"0x{:016x}","chunk_master_seed":"0x{:016x}","index_k":{},"chunk_k":{},"index_slots_per_bin":{},"index_slot_size":{},"chunk_slots_per_bin":1,"chunk_slot_size":{}}}"#,
                opi.total_packed_entries, opi.index_bins_per_table, opi.chunk_bins_per_table,
                opi.tag_seed, opi.index_master_seed, opi.chunk_master_seed,
                opi.index_k, opi.chunk_k,
                opi.index_slots_per_bin, opi.index_slot_size, opi.chunk_slot_size,
            ));
        }

        // Top-level `onionpir_merkle` reflects the main DB (db_id=0) for
        // backward compatibility with clients that only look at the main
        // entry. Per-DB Merkle is also emitted under `databases[]` below.
        if let Some(om) = self.onionpir_merkle_for(0) {
            Self::append_onionpir_merkle_json(&mut json, ",\"onionpir_merkle\":", om);
        }

        Self::append_bucket_merkle_json(&mut json, self.main_db());

        // Per-database info array (Merkle availability + params for each DB)
        if self.state.databases.len() > 1
            || self.state.databases.iter().any(|db| db.has_bucket_merkle())
            || self.has_any_onionpir_merkle()
        {
            json.push_str(r#","databases":["#);
            for (i, db) in self.state.databases.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                let has_onionpir_merkle = self.onionpir_merkle_for(i as u8).is_some();
                let has_onionpir = self
                    .onionpir_txs
                    .get(i)
                    .map(|o| o.is_some())
                    .unwrap_or(false);
                json.push_str(&format!(
                    r#"{{"db_id":{},"has_bucket_merkle":{},"has_onionpir":{},"has_onionpir_merkle":{}"#,
                    i, db.has_bucket_merkle(), has_onionpir, has_onionpir_merkle
                ));

                json.push_str(
                    r#","schema_version":3,"script_hash_len":32,"tag_size":8,"index_slot_size":13"#,
                );

                // Per-DB OnionPIR parameters (so the web client can switch BFV
                // params when querying a delta with different bins_per_table).
                if let Some(Some(ref opi)) = self.onionpir_infos.get(i) {
                    json.push_str(&format!(
                        r#","onionpir":{{"total_packed_entries":{},"index_bins_per_table":{},"chunk_bins_per_table":{},"tag_seed":"0x{:016x}","index_k":{},"chunk_k":{},"index_slots_per_bin":{},"index_slot_size":{},"chunk_slots_per_bin":1,"chunk_slot_size":{}}}"#,
                        opi.total_packed_entries, opi.index_bins_per_table, opi.chunk_bins_per_table,
                        opi.tag_seed, opi.index_k, opi.chunk_k,
                        opi.index_slots_per_bin, opi.index_slot_size, opi.chunk_slot_size,
                    ));
                }

                Self::append_bucket_merkle_json(&mut json, db);

                // Per-DB OnionPIR per-bin Merkle, when this DB has it
                if let Some(om) = self.onionpir_merkle_for(i as u8) {
                    Self::append_onionpir_merkle_json(&mut json, ",\"onionpir_merkle\":", om);
                }

                json.push('}'); // close database entry
            }
            json.push(']'); // close databases array
        }

        json.push_str(&self.front.info_json_tail());
        json
    }

    /// DPF keys of a batch query, `keys[g]` for each group the table has.
    fn dpf_keys(query: &BatchQuery, table: &MappedSubTable, per_group: usize) -> Vec<Vec<DpfKey>> {
        query
            .keys
            .iter()
            .take(table.params.k)
            .map(|group| {
                group
                    .iter()
                    .take(per_group)
                    .map(|k| DpfKey::from_bytes(k).expect("bad dpf key"))
                    .collect()
            })
            .collect()
    }

    /// INDEX batch: two keys per group (the cuckoo positions).
    pub(crate) fn process_index_batch(
        &self,
        query: &BatchQuery,
        db: &MappedDatabase,
        pool: Option<&rayon::ThreadPool>,
    ) -> (BatchResult, std::time::Duration, std::time::Duration) {
        let keys = Self::dpf_keys(query, &db.index, params::INDEX_CUCKOO_NUM_HASHES);
        self.scan_batch(&db.index, pool, keys, 0, 0)
    }

    pub(crate) fn process_chunk_batch(
        &self,
        query: &BatchQuery,
        db: &MappedDatabase,
        pool: Option<&rayon::ThreadPool>,
    ) -> (BatchResult, std::time::Duration, std::time::Duration) {
        let keys = Self::dpf_keys(query, &db.chunk, usize::MAX);
        self.scan_batch(&db.chunk, pool, keys, 1, query.round_id)
    }

    /// Generic DPF batch evaluation against any MappedSubTable.
    pub(crate) fn process_generic_batch(
        &self,
        query: &BatchQuery,
        table: &MappedSubTable,
        pool: Option<&rayon::ThreadPool>,
    ) -> (BatchResult, std::time::Duration, std::time::Duration) {
        let keys = Self::dpf_keys(query, table, usize::MAX);
        self.scan_batch(table, pool, keys, query.level, query.round_id)
    }

    fn scan_batch(
        &self,
        table: &MappedSubTable,
        pool: Option<&rayon::ThreadPool>,
        keys: Vec<Vec<DpfKey>>,
        level: u8,
        round_id: u16,
    ) -> (BatchResult, std::time::Duration, std::time::Duration) {
        let r = self.dpf_scans.scan(table, pool, keys);
        (
            BatchResult {
                level,
                round_id,
                results: r.groups,
            },
            r.timing.dpf_eval,
            r.timing.fetch_xor,
        )
    }
}
