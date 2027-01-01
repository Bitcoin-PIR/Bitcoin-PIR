use crate::cli::ServerRole;
use crate::front::{Engines, Frame, Front};
use crate::onion::{OnionPirInfo, OnionPirMerkleInfo, PirCommand};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

// ─── Server state ───────────────────────────────────────────────────────────

pub(crate) struct UnifiedServerData {
    /// The shared half; `Deref` exposes its fields (`state`, `access`, …).
    pub(crate) front: Front,
    /// OnionPIR worker channels indexed by db_id.
    /// Each entry is `None` if that DB has no OnionPIR data (or if secondary role).
    /// Length matches `state.databases.len()`.
    pub(crate) onionpir_txs: Vec<Option<Arc<mpsc::Sender<PirCommand>>>>,
    /// Per-DB flag set before enqueueing `PirCommand::ReleaseMemory`.
    pub(crate) onionpir_release_flags: Vec<Option<Arc<AtomicBool>>>,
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
        vec![
            format!(
                "OnionPIR: {}",
                if self.has_any_onionpir() {
                    "enabled"
                } else if self.role == ServerRole::Secondary {
                    "disabled (secondary role never loads OnionPIR)"
                } else {
                    "disabled (no database has OnionPIR tables and tables derived from them)"
                }
            ),
            format!(
                "Memory pressure yield: {}",
                if self.memory_pressure.is_enabled() {
                    "enabled"
                } else {
                    "disabled"
                }
            ),
        ]
    }

    fn handle<S>(self: Arc<Self>, frame: Frame<'_, S>) -> impl Future<Output = ()> + Send
    where
        S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
            + Unpin
            + Send,
    {
        crate::dispatch::handle_variant(self, frame)
    }

    fn on_client_disconnect(&self, client_id: u64) {
        for tx in self.onionpir_txs.iter().flatten() {
            let _ = tx.try_send(PirCommand::RemoveClient { client_id });
        }
    }

    fn release_memory(&self) {
        for flag in self.onionpir_release_flags.iter().flatten() {
            flag.store(true, Ordering::Release);
        }
        for tx in self.onionpir_txs.iter().flatten() {
            let _ = tx.try_send(PirCommand::ReleaseMemory);
        }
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

    /// Build a JSON server info string covering OnionPIR.
    pub(crate) fn server_info_json(&self) -> String {
        let mut json = self.front.info_json_head();
        json.push_str(r#","schema_version":4,"script_hash_len":32,"tag_size":8"#);

        if let Some(Some(ref opi)) = self.onionpir_infos.first() {
            json.push_str(&format!(
                r#","onionpir":{{"total_packed_entries":{},"index_bins_per_table":{},"chunk_bins_per_table":{},"tag_seed":"0x{:016x}","index_master_seed":"0x{:016x}","chunk_master_seed":"0x{:016x}","index_k":{},"chunk_k":{},"index_slots_per_bin":{},"index_slot_size":{},"chunk_slots_per_bin":1,"chunk_slot_size":{}}}"#,
                opi.total_packed_entries, opi.index_bins_per_table, opi.chunk_bins_per_table,
                opi.tag_seed, opi.index_master_seed, opi.chunk_master_seed,
                opi.index_k, opi.chunk_k,
                opi.index_slots_per_bin, opi.index_slot_size, opi.chunk_slot_size,
            ));
        }

        if let Some(om) = self.onionpir_merkle_for(0) {
            Self::append_onionpir_merkle_json(&mut json, ",\"onionpir_merkle\":", om);
        }

        if self.state.databases.len() > 1 || self.has_any_onionpir_merkle() {
            json.push_str(r#","databases":["#);
            for (i, _db) in self.state.databases.iter().enumerate() {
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
                    r#"{{"db_id":{},"has_onionpir":{},"has_onionpir_merkle":{},"schema_version":4,"script_hash_len":32,"tag_size":8"#,
                    i, has_onionpir, has_onionpir_merkle
                ));

                if let Some(Some(ref opi)) = self.onionpir_infos.get(i) {
                    json.push_str(&format!(
                        r#","onionpir":{{"total_packed_entries":{},"index_bins_per_table":{},"chunk_bins_per_table":{},"tag_seed":"0x{:016x}","index_k":{},"chunk_k":{},"index_slots_per_bin":{},"index_slot_size":{},"chunk_slots_per_bin":1,"chunk_slot_size":{}}}"#,
                        opi.total_packed_entries, opi.index_bins_per_table, opi.chunk_bins_per_table,
                        opi.tag_seed, opi.index_k, opi.chunk_k,
                        opi.index_slots_per_bin, opi.index_slot_size, opi.chunk_slot_size,
                    ));
                }

                if let Some(om) = self.onionpir_merkle_for(i as u8) {
                    Self::append_onionpir_merkle_json(&mut json, ",\"onionpir_merkle\":", om);
                }

                json.push('}');
            }
            json.push(']');
        }

        json.push_str(&self.front.info_json_tail());
        json
    }
}
