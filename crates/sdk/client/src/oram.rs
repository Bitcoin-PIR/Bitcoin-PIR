//! Native TEE ORAM client.
//!
//! This client speaks the `REQ_ORAM_LOOKUP` opcode exposed by `oram_server`
//! when it is configured with ORAM-backed INDEX + CHUNK tables. The current production
//! direction is the direct-entry layout (`utxo_chunks_index_nodust.bin` plus
//! `utxo_chunks_nodust.bin`), while the server still supports the older
//! PBC-expanded cuckoo image for comparison. The request carries plaintext
//! scripthashes, so callers must authenticate the server and upgrade the
//! transport to the encrypted channel before calling [`OramClient::lookup_raw`]
//! or [`OramClient::query_batch`]. The server rejects cleartext ORAM lookup
//! frames as a second line of defense.

#[cfg(not(target_arch = "wasm32"))]
use crate::connection::WsConnection;
use crate::db_proof::{
    fetch_database_proof_v2, verify_database_proof_v2, DatabaseProofPolicy, VerifiedDatabaseRoots,
};
use crate::protocol::{encode_request, request_catalog, validate_script_keys, RESP_ERROR};
use crate::transport::PirTransport;
use crate::verified_roots::VerifiedRootState;
#[cfg(target_arch = "wasm32")]
use crate::wasm_transport::WasmWebSocketTransport;
use pir_core::params::SCRIPT_HASH_SIZE;
use pir_sdk::{
    DatabaseCatalog, DatabaseInfo, DbSchema, PirError, PirMetrics, PirResult, QueryResult,
    ScriptHash, ScriptKey, UtxoEntry,
};
use std::sync::Arc;

const REQ_ORAM_LOOKUP: u8 = 0x60;
const REQ_ORAM_LOOKUP_V2: u8 = 0x61;
const RESP_ORAM_LOOKUP: u8 = 0x60;
const RESP_ORAM_LOOKUP_V2: u8 = 0x61;
const MAX_ORAM_LOOKUP_SCRIPTHASHES: usize = 256;
const ORAM_LOOKUP_PADDED_MARKER: u16 = u16::MAX;

/// One request slot in a padded ORAM lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OramLookupSlot {
    pub script_hash: ScriptHash,
    pub present: bool,
}

impl OramLookupSlot {
    pub const fn present(script_hash: ScriptHash) -> Self {
        Self {
            script_hash,
            present: true,
        }
    }

    pub const fn empty() -> Self {
        Self {
            script_hash: [0u8; SCRIPT_HASH_SIZE],
            present: false,
        }
    }
}

/// One typed dual-schema request slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OramKeySlot {
    pub script_key: ScriptKey,
    pub present: bool,
}

impl OramKeySlot {
    pub const fn present(script_key: ScriptKey) -> Self {
        Self {
            script_key,
            present: true,
        }
    }

    pub const fn empty(schema: DbSchema) -> Self {
        Self {
            script_key: match schema {
                DbSchema::V2 => ScriptKey::Hash160([0; 20]),
                DbSchema::V3 => ScriptKey::Sha256([0; 32]),
            },
            present: false,
        }
    }
}

/// One decoded item from `RESP_ORAM_LOOKUP`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OramLookupItem {
    pub found: bool,
    pub whale: bool,
    pub start_chunk_id: u32,
    pub num_chunks: u8,
    /// Raw concatenated chunk payloads in chunk-id order. Empty for not-found
    /// and whale results.
    pub raw_chunk_data: Vec<u8>,
}

/// Decoded ORAM lookup response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OramLookupResult {
    pub db_id: u8,
    pub items: Vec<OramLookupItem>,
}

/// Single-server ORAM client for the attested TEE backend.
pub struct OramClient {
    server_url: String,
    conn: Option<Box<dyn PirTransport>>,
    catalog: Option<DatabaseCatalog>,
    metrics_recorder: Option<Arc<dyn PirMetrics>>,
    verified_roots: VerifiedRootState,
}

impl OramClient {
    /// Create a client for one `unified_server` endpoint.
    pub fn new(server_url: &str) -> Self {
        Self {
            server_url: server_url.to_string(),
            conn: None,
            catalog: None,
            metrics_recorder: None,
            verified_roots: VerifiedRootState::default(),
        }
    }

    /// Install or replace a metrics recorder.
    pub fn set_metrics_recorder(&mut self, recorder: Option<Arc<dyn PirMetrics>>) {
        self.metrics_recorder = recorder.clone();
        if let Some(conn) = &mut self.conn {
            conn.set_metrics_recorder(recorder, "oram");
        }
    }

    /// Install a pre-built transport, mainly for tests.
    pub fn connect_with_transport(&mut self, conn: Box<dyn PirTransport>) {
        self.conn = Some(conn);
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(conn) = &mut self.conn {
                conn.set_metrics_recorder(Some(rec), "oram");
            }
        }
        self.fire_connect();
    }

    /// Open the WebSocket transport.
    pub async fn connect(&mut self) -> PirResult<()> {
        #[cfg(not(target_arch = "wasm32"))]
        let conn: Box<dyn PirTransport> = Box::new(WsConnection::connect(&self.server_url).await?);

        #[cfg(target_arch = "wasm32")]
        let conn: Box<dyn PirTransport> =
            Box::new(WasmWebSocketTransport::connect(&self.server_url).await?);

        self.conn = Some(conn);
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(conn) = &mut self.conn {
                conn.set_metrics_recorder(Some(rec), "oram");
            }
        }
        self.fire_connect();
        Ok(())
    }

    /// Close the transport and clear cached catalog state.
    pub async fn disconnect(&mut self) -> PirResult<()> {
        if let Some(conn) = &mut self.conn {
            let _ = conn.close().await;
        }
        self.conn = None;
        self.catalog = None;
        self.verified_roots.clear();
        self.fire_disconnect();
        Ok(())
    }

    pub fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    /// Fetch and cache the server catalog. This may be called before or after
    /// encrypted-channel upgrade; it does not reveal a queried scripthash.
    pub async fn fetch_catalog(&mut self) -> PirResult<DatabaseCatalog> {
        let catalog = request_catalog(self.conn_mut()?.as_mut(), &mut Vec::new()).await?;
        self.catalog = Some(catalog.clone());
        Ok(catalog)
    }

    /// Fetch and verify the V2 attested-builder proof bundle for `db_id`.
    ///
    /// Direct ORAM is bound to the native V2 layout and must not silently
    /// consume the legacy V1 proof slot used by DPF/Harmony clients.
    pub async fn verify_database_proof(
        &mut self,
        db_id: u8,
        policy: &DatabaseProofPolicy,
    ) -> PirResult<VerifiedDatabaseRoots> {
        if !self.is_connected() {
            return Err(PirError::NotConnected);
        }
        let catalog = match &self.catalog {
            Some(c) => c.clone(),
            None => self.fetch_catalog().await?,
        };
        let db_info = catalog
            .databases
            .iter()
            .find(|db| db.db_id == db_id)
            .cloned()
            .ok_or_else(|| PirError::Protocol(format!("db_id {} not present in catalog", db_id)))?;
        let bundle = fetch_database_proof_v2(self.conn_mut()?.as_mut(), db_id).await?;
        verify_database_proof_v2(&db_info, &bundle, policy)
    }

    pub fn install_verified_database_roots(
        &mut self,
        roots: VerifiedDatabaseRoots,
    ) -> PirResult<()> {
        let catalog = self
            .catalog
            .as_ref()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?;
        self.verified_roots.install(catalog, roots)
    }

    pub fn verified_database_roots(&self, db_id: u8) -> Option<&VerifiedDatabaseRoots> {
        self.verified_roots.get(db_id)
    }

    pub fn cached_catalog(&self) -> Option<&DatabaseCatalog> {
        self.catalog.as_ref()
    }

    /// Run REQ_ATTEST on the current connection.
    pub async fn attest(
        &mut self,
        nonce: [u8; 32],
    ) -> PirResult<crate::attest::AttestVerification> {
        crate::attest::attest(self.conn_mut()?.as_mut(), nonce).await
    }

    /// Hybrid counterpart of [`Self::attest`] (`REQ_ATTEST_V3`). See
    /// [`crate::DpfClient::attest_v3`].
    pub async fn attest_v3(
        &mut self,
        nonce: [u8; 32],
    ) -> PirResult<crate::attest::AttestV3Verification> {
        crate::attest::attest_v3(self.conn_mut()?.as_mut(), nonce).await
    }

    /// Run REQ_ATTEST with the nonce bound to the handshake ephemeral pubkey.
    pub async fn attest_with_eph_binding(
        &mut self,
        eph_seed: [u8; 32],
        random_32: [u8; 32],
    ) -> PirResult<crate::attest::AttestVerification> {
        crate::attest::attest_with_eph_binding(self.conn_mut()?.as_mut(), eph_seed, random_32).await
    }

    /// Run REQ_ANNOUNCE on the current connection.
    pub async fn announce(&mut self) -> PirResult<crate::announce::AnnounceVerification> {
        crate::announce::announce(self.conn_mut()?.as_mut()).await
    }

    /// Pay the server's metered frames from `provider` when it requires
    /// credits; see [`crate::DpfClient::enable_credits`].
    pub async fn enable_credits(
        &mut self,
        provider: std::sync::Arc<dyn crate::credit_transport::CreditProvider>,
    ) -> PirResult<crate::credit_transport::CreditStatus> {
        let conn = self.conn.take().ok_or_else(|| {
            PirError::Protocol("enable_credits: ORAM server not connected".into())
        })?;
        let (conn, status) =
            crate::credit_transport::enable_credits(conn, provider, pir_credit::Backend::Oram)
                .await;
        self.conn = Some(conn);
        status
    }

    /// Present credits (`kind` and `payload` per [`crate::credits`]) on the
    /// current connection and return the server's receipt. Bearer material:
    /// call after the secure-channel upgrade.
    pub async fn present_credits(
        &mut self,
        kind: u8,
        payload: &[u8],
    ) -> PirResult<crate::credits::CreditReceipt> {
        crate::credits::present_credits(self.conn_mut()?.as_mut(), kind, payload).await
    }

    /// Present an operator-issued API key; see
    /// [`crate::DpfClient::present_api_key`].
    pub async fn present_api_key(&mut self, key: &str) -> PirResult<()> {
        crate::credits::present_api_key(self.conn_mut()?.as_mut(), key).await
    }

    /// Upgrade the existing connection to the encrypted channel.
    ///
    /// The `server_static_pub` must come from a verified attestation or
    /// operator-signed announcement. This overload mints fresh handshake
    /// material internally; use [`Self::upgrade_to_secure_channel_with_seeds`]
    /// when binding the same ephemeral public key into an attestation nonce.
    pub async fn upgrade_to_secure_channel(
        &mut self,
        server_static_pub: [u8; 32],
    ) -> PirResult<()> {
        let mut eph_seed = [0u8; 32];
        let mut hs_nonce = [0u8; 32];
        getrandom::getrandom(&mut eph_seed)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        getrandom::getrandom(&mut hs_nonce)
            .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        self.upgrade_to_secure_channel_with_seeds(server_static_pub, eph_seed, hs_nonce)
            .await
    }

    /// Upgrade with caller-supplied handshake seed and HKDF salt.
    pub async fn upgrade_to_secure_channel_with_seeds(
        &mut self,
        server_static_pub: [u8; 32],
        eph_seed: [u8; 32],
        hs_nonce: [u8; 32],
    ) -> PirResult<()> {
        let raw = self
            .conn
            .take()
            .ok_or_else(|| PirError::Protocol("upgrade: ORAM server not connected".into()))?;
        let wrapped = crate::channel::establish(raw, server_static_pub, eph_seed, hs_nonce).await?;
        self.conn = Some(Box::new(wrapped));
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(conn) = &mut self.conn {
                conn.set_metrics_recorder(Some(rec), "oram");
            }
        }
        Ok(())
    }

    /// Upgrade the ORAM connection using the 1-RTT hybrid X25519 + ML-KEM-768
    /// channel handshake (`REQ_HANDSHAKE_V2`).
    pub async fn upgrade_to_secure_channel_v2(
        &mut self,
        server_static_pub: [u8; 32],
        server_static_kem_ek: &[u8; crate::channel::MLKEM768_EK_LEN],
    ) -> PirResult<()> {
        let mut x25519_seed = [0u8; 32];
        let mut kem_seed = [0u8; crate::channel::MLKEM768_SEED_LEN];
        let mut encap_rand = [0u8; crate::channel::MLKEM768_ENCAP_RAND_LEN];
        let mut hs_nonce = [0u8; 32];
        for buf in [
            &mut x25519_seed[..],
            &mut kem_seed[..],
            &mut encap_rand[..],
            &mut hs_nonce[..],
        ] {
            getrandom::getrandom(buf)
                .map_err(|e| PirError::Protocol(format!("getrandom: {}", e)))?;
        }
        self.upgrade_to_secure_channel_v2_with_seeds(
            server_static_pub,
            server_static_kem_ek,
            x25519_seed,
            kem_seed,
            encap_rand,
            hs_nonce,
        )
        .await
    }

    /// Binding-friendly hybrid upgrade for ORAM.
    pub async fn upgrade_to_secure_channel_v2_with_seeds(
        &mut self,
        server_static_pub: [u8; 32],
        server_static_kem_ek: &[u8; crate::channel::MLKEM768_EK_LEN],
        x25519_seed: [u8; 32],
        kem_seed: [u8; crate::channel::MLKEM768_SEED_LEN],
        static_encap_rand: [u8; crate::channel::MLKEM768_ENCAP_RAND_LEN],
        hs_nonce: [u8; 32],
    ) -> PirResult<()> {
        let raw = self
            .conn
            .take()
            .ok_or_else(|| PirError::Protocol("upgrade: ORAM server not connected".into()))?;
        let wrapped = crate::channel::establish_v2(
            raw,
            server_static_pub,
            server_static_kem_ek,
            x25519_seed,
            kem_seed,
            static_encap_rand,
            hs_nonce,
        )
        .await?;
        self.conn = Some(Box::new(wrapped));
        if let Some(rec) = self.metrics_recorder.clone() {
            if let Some(conn) = &mut self.conn {
                conn.set_metrics_recorder(Some(rec), "oram");
            }
        }
        Ok(())
    }

    /// Send one raw ORAM lookup request and return the decoded response.
    ///
    /// This request leaks `script_hashes.len()` by design. Callers that need a
    /// fixed batch shape should pad the input at their layer.
    pub async fn lookup_raw(
        &mut self,
        script_hashes: &[ScriptHash],
        db_id: u8,
    ) -> PirResult<OramLookupResult> {
        self.require_hash160_database(db_id)?;
        let request = encode_oram_lookup_request(db_id, script_hashes)?;
        let response = self.conn_mut()?.roundtrip(&request).await?;
        let result = decode_oram_lookup_response(&response)?;
        if result.db_id != db_id {
            return Err(PirError::Decode(format!(
                "ORAM response db_id {} does not match request db_id {}",
                result.db_id, db_id
            )));
        }
        Ok(result)
    }

    /// Send one raw padded ORAM lookup request and return the decoded padded
    /// response. Empty slots are explicit, so the TEE can spend the same INDEX
    /// access schedule without interpreting padding as real script hashes.
    pub async fn lookup_raw_slots(
        &mut self,
        slots: &[OramLookupSlot],
        db_id: u8,
    ) -> PirResult<OramLookupResult> {
        self.require_hash160_database(db_id)?;
        let request = encode_oram_lookup_slots_request(db_id, slots)?;
        let response = self.conn_mut()?.roundtrip(&request).await?;
        let result = decode_oram_lookup_response(&response)?;
        if result.db_id != db_id {
            return Err(PirError::Decode(format!(
                "ORAM response db_id {} does not match request db_id {}",
                result.db_id, db_id
            )));
        }
        Ok(result)
    }

    /// Dual-schema lookup. The catalog selects 0x60 or 0x61; key/schema
    /// mismatches fail before any request is sent.
    pub async fn lookup_raw_keys(
        &mut self,
        script_keys: &[ScriptKey],
        db_id: u8,
    ) -> PirResult<OramLookupResult> {
        let db_info = self.database_info(db_id)?;
        validate_script_keys(&db_info, script_keys)?;
        let request = encode_oram_lookup_keys_request(db_id, script_keys, &db_info)?;
        let response = self.conn_mut()?.roundtrip(&request).await?;
        let result = decode_oram_lookup_response_version(&response, db_info.schema)?;
        Self::check_lookup_db_id(result, db_id)
    }

    /// Dual-schema padded lookup with explicit dummy slots.
    pub async fn lookup_raw_key_slots(
        &mut self,
        slots: &[OramKeySlot],
        db_id: u8,
    ) -> PirResult<OramLookupResult> {
        let db_info = self.database_info(db_id)?;
        let request = encode_oram_lookup_key_slots_request(db_id, slots, &db_info)?;
        let response = self.conn_mut()?.roundtrip(&request).await?;
        let result = decode_oram_lookup_response_version(&response, db_info.schema)?;
        Self::check_lookup_db_id(result, db_id)
    }

    fn check_lookup_db_id(result: OramLookupResult, db_id: u8) -> PirResult<OramLookupResult> {
        if result.db_id != db_id {
            return Err(PirError::Decode(format!(
                "ORAM response db_id {} does not match request db_id {}",
                result.db_id, db_id
            )));
        }
        Ok(result)
    }

    /// Dual-schema SDK query with catalog-selected opcode.
    pub async fn query_keys(
        &mut self,
        script_keys: &[ScriptKey],
        db_id: u8,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        let started_at = self.fire_query_start(db_id, script_keys.len());
        let raw = self.lookup_raw_keys(script_keys, db_id).await;
        let success = raw.is_ok();
        self.fire_query_end(db_id, script_keys.len(), success, started_at);
        let raw = raw?;
        if raw.items.len() != script_keys.len() {
            return Err(PirError::Decode(format!(
                "ORAM response item count {} does not match request count {}",
                raw.items.len(),
                script_keys.len()
            )));
        }
        let is_delta = self.is_delta_db(db_id);
        raw.items
            .into_iter()
            .map(|item| lookup_item_to_query_result(item, is_delta))
            .collect()
    }

    /// Dual-schema padded SDK query.
    pub async fn query_keys_padded(
        &mut self,
        script_keys: &[ScriptKey],
        padded_slots: usize,
        db_id: u8,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        if script_keys.len() > padded_slots || padded_slots > MAX_ORAM_LOOKUP_SCRIPTHASHES {
            return Err(PirError::Protocol("invalid ORAM padded slot count".into()));
        }
        let schema = self.database_info(db_id)?.schema;
        let mut slots = Vec::with_capacity(padded_slots);
        slots.extend(script_keys.iter().copied().map(OramKeySlot::present));
        slots.resize(padded_slots, OramKeySlot::empty(schema));
        let started_at = self.fire_query_start(db_id, padded_slots);
        let raw = self.lookup_raw_key_slots(&slots, db_id).await;
        let success = raw.is_ok();
        self.fire_query_end(db_id, padded_slots, success, started_at);
        let raw = raw?;
        if raw.items.len() != padded_slots {
            return Err(PirError::Decode(format!(
                "ORAM padded response item count {} does not match padded slot count {}",
                raw.items.len(),
                padded_slots
            )));
        }
        let is_delta = self.is_delta_db(db_id);
        raw.items
            .into_iter()
            .take(script_keys.len())
            .map(|item| lookup_item_to_query_result(item, is_delta))
            .collect()
    }

    /// Query a database and decode found results into SDK `QueryResult`s.
    pub async fn query_batch(
        &mut self,
        script_hashes: &[ScriptHash],
        db_id: u8,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        let started_at = self.fire_query_start(db_id, script_hashes.len());
        let raw = self.lookup_raw(script_hashes, db_id).await;
        let success = raw.is_ok();
        self.fire_query_end(db_id, script_hashes.len(), success, started_at);
        let raw = raw?;
        if raw.items.len() != script_hashes.len() {
            return Err(PirError::Decode(format!(
                "ORAM response item count {} does not match request count {}",
                raw.items.len(),
                script_hashes.len()
            )));
        }
        let is_delta = self.is_delta_db(db_id);
        raw.items
            .into_iter()
            .map(|item| lookup_item_to_query_result(item, is_delta))
            .collect()
    }

    /// Query a database with a fixed padded slot count and decode only the
    /// real input script hashes. The request carries at most `padded_slots`
    /// script hashes; split a larger batch into several requests.
    pub async fn query_batch_padded(
        &mut self,
        script_hashes: &[ScriptHash],
        padded_slots: usize,
        db_id: u8,
    ) -> PirResult<Vec<Option<QueryResult>>> {
        if script_hashes.len() > padded_slots {
            return Err(PirError::Protocol(format!(
                "ORAM padded query has {} real script hashes but only {} padded slots",
                script_hashes.len(),
                padded_slots
            )));
        }
        let started_at = self.fire_query_start(db_id, padded_slots);
        let slots = padded_lookup_slots(script_hashes, padded_slots)?;
        let raw = self.lookup_raw_slots(&slots, db_id).await;
        let success = raw.is_ok();
        self.fire_query_end(db_id, padded_slots, success, started_at);
        let raw = raw?;
        if raw.items.len() != padded_slots {
            return Err(PirError::Decode(format!(
                "ORAM padded response item count {} does not match padded slot count {}",
                raw.items.len(),
                padded_slots
            )));
        }
        let is_delta = self.is_delta_db(db_id);
        raw.items
            .into_iter()
            .take(script_hashes.len())
            .map(|item| lookup_item_to_query_result(item, is_delta))
            .collect()
    }

    /// The HASH160 lookup entry points predate DB V3 and need no catalog.
    /// When the cached catalog lists `db_id` as a DB V3 database, they refuse
    /// before anything is sent: its keys are 32-byte SHA-256 hashes.
    fn require_hash160_database(&self, db_id: u8) -> PirResult<()> {
        match self.catalog.as_ref().and_then(|catalog| catalog.get(db_id)) {
            Some(db) if db.schema != DbSchema::V2 => Err(PirError::InvalidScriptHash(format!(
                "DB {db_id} uses schema {}; query it with 32-byte SHA-256 script keys",
                db.schema_version()
            ))),
            _ => Ok(()),
        }
    }

    fn database_info(&self, db_id: u8) -> PirResult<DatabaseInfo> {
        self.catalog
            .as_ref()
            .ok_or_else(|| PirError::InvalidState("no catalog".into()))?
            .get(db_id)
            .cloned()
            .ok_or(PirError::DatabaseNotFound(db_id))
    }

    /// Whether the cached catalog lists `db_id` as a delta database. With no
    /// catalog the results are decoded as UTXO lists.
    fn is_delta_db(&self, db_id: u8) -> bool {
        self.catalog.as_ref().is_some_and(|catalog| {
            catalog
                .databases
                .iter()
                .any(|db| db.db_id == db_id && db.kind.is_delta())
        })
    }

    fn conn_mut(&mut self) -> PirResult<&mut Box<dyn PirTransport>> {
        self.conn.as_mut().ok_or(PirError::NotConnected)
    }

    fn fire_connect(&self) {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_connect("oram", &self.server_url);
        }
    }

    fn fire_disconnect(&self) {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_disconnect("oram");
        }
    }

    fn fire_query_start(&self, db_id: u8, num_queries: usize) -> Option<pir_sdk::Instant> {
        if let Some(rec) = &self.metrics_recorder {
            rec.on_query_start("oram", db_id, num_queries);
            Some(pir_sdk::Instant::now())
        } else {
            None
        }
    }

    fn fire_query_end(
        &self,
        db_id: u8,
        num_queries: usize,
        success: bool,
        started_at: Option<pir_sdk::Instant>,
    ) {
        if let Some(rec) = &self.metrics_recorder {
            let duration = started_at.map(|t| t.elapsed()).unwrap_or_default();
            rec.on_query_end("oram", db_id, num_queries, success, duration);
        }
    }
}

fn encode_oram_lookup_keys_request(
    db_id: u8,
    script_keys: &[ScriptKey],
    db_info: &DatabaseInfo,
) -> PirResult<Vec<u8>> {
    validate_script_keys(db_info, script_keys)?;
    if script_keys.len() > MAX_ORAM_LOOKUP_SCRIPTHASHES {
        return Err(PirError::Protocol("ORAM lookup batch is too large".into()));
    }
    let mut payload = Vec::with_capacity(3 + script_keys.len() * db_info.script_hash_len());
    payload.push(db_id);
    payload.extend_from_slice(&(script_keys.len() as u16).to_le_bytes());
    for key in script_keys {
        payload.extend_from_slice(key.as_bytes());
    }
    let opcode = if db_info.schema == DbSchema::V3 {
        REQ_ORAM_LOOKUP_V2
    } else {
        REQ_ORAM_LOOKUP
    };
    Ok(encode_request(opcode, &payload))
}

fn encode_oram_lookup_key_slots_request(
    db_id: u8,
    slots: &[OramKeySlot],
    db_info: &DatabaseInfo,
) -> PirResult<Vec<u8>> {
    if slots.len() > MAX_ORAM_LOOKUP_SCRIPTHASHES {
        return Err(PirError::Protocol("ORAM lookup batch is too large".into()));
    }
    let keys: Vec<ScriptKey> = slots.iter().map(|slot| slot.script_key).collect();
    validate_script_keys(db_info, &keys)?;
    if slots.iter().all(|slot| slot.present) {
        return encode_oram_lookup_keys_request(db_id, &keys, db_info);
    }
    let key_len = db_info.script_hash_len();
    let mut payload = Vec::with_capacity(5 + slots.len() * (1 + key_len));
    payload.push(db_id);
    payload.extend_from_slice(&ORAM_LOOKUP_PADDED_MARKER.to_le_bytes());
    payload.extend_from_slice(&(slots.len() as u16).to_le_bytes());
    for slot in slots {
        payload.push(u8::from(slot.present));
    }
    for slot in slots {
        payload.extend_from_slice(slot.script_key.as_bytes());
    }
    let opcode = if db_info.schema == DbSchema::V3 {
        REQ_ORAM_LOOKUP_V2
    } else {
        REQ_ORAM_LOOKUP
    };
    Ok(encode_request(opcode, &payload))
}

fn encode_oram_lookup_request(db_id: u8, script_hashes: &[ScriptHash]) -> PirResult<Vec<u8>> {
    if script_hashes.len() > MAX_ORAM_LOOKUP_SCRIPTHASHES {
        return Err(PirError::Protocol(format!(
            "ORAM lookup batch size {} exceeds maximum {}",
            script_hashes.len(),
            MAX_ORAM_LOOKUP_SCRIPTHASHES
        )));
    }
    let mut payload = Vec::with_capacity(3 + script_hashes.len() * SCRIPT_HASH_SIZE);
    payload.push(db_id);
    payload.extend_from_slice(&(script_hashes.len() as u16).to_le_bytes());
    for sh in script_hashes {
        payload.extend_from_slice(sh);
    }
    Ok(encode_request(REQ_ORAM_LOOKUP, &payload))
}

fn encode_oram_lookup_slots_request(db_id: u8, slots: &[OramLookupSlot]) -> PirResult<Vec<u8>> {
    if slots.len() > MAX_ORAM_LOOKUP_SCRIPTHASHES {
        return Err(PirError::Protocol(format!(
            "ORAM lookup slot count {} exceeds maximum {}",
            slots.len(),
            MAX_ORAM_LOOKUP_SCRIPTHASHES
        )));
    }
    if slots.iter().all(|slot| slot.present) {
        let script_hashes = slots
            .iter()
            .map(|slot| slot.script_hash)
            .collect::<Vec<_>>();
        return encode_oram_lookup_request(db_id, &script_hashes);
    }

    let mut payload = Vec::with_capacity(5 + slots.len() * (1 + SCRIPT_HASH_SIZE));
    payload.push(db_id);
    payload.extend_from_slice(&ORAM_LOOKUP_PADDED_MARKER.to_le_bytes());
    payload.extend_from_slice(&(slots.len() as u16).to_le_bytes());
    for slot in slots {
        payload.push(u8::from(slot.present));
    }
    for slot in slots {
        payload.extend_from_slice(&slot.script_hash);
    }
    Ok(encode_request(REQ_ORAM_LOOKUP, &payload))
}

fn padded_lookup_slots(
    script_hashes: &[ScriptHash],
    padded_slots: usize,
) -> PirResult<Vec<OramLookupSlot>> {
    if padded_slots > MAX_ORAM_LOOKUP_SCRIPTHASHES {
        return Err(PirError::Protocol(format!(
            "ORAM padded slot count {} exceeds maximum {}",
            padded_slots, MAX_ORAM_LOOKUP_SCRIPTHASHES
        )));
    }
    if script_hashes.len() > padded_slots {
        return Err(PirError::Protocol(format!(
            "ORAM padded slot count {} smaller than real script hash count {}",
            padded_slots,
            script_hashes.len()
        )));
    }
    let mut slots = Vec::with_capacity(padded_slots);
    slots.extend(script_hashes.iter().copied().map(OramLookupSlot::present));
    slots.resize(padded_slots, OramLookupSlot::empty());
    Ok(slots)
}

fn decode_oram_lookup_response(response: &[u8]) -> PirResult<OramLookupResult> {
    decode_oram_lookup_response_version(response, DbSchema::V2)
}

fn decode_oram_lookup_response_version(
    response: &[u8],
    schema: DbSchema,
) -> PirResult<OramLookupResult> {
    if response.is_empty() {
        return Err(PirError::Protocol("empty ORAM lookup response".into()));
    }
    let expected = if schema == DbSchema::V3 {
        RESP_ORAM_LOOKUP_V2
    } else {
        RESP_ORAM_LOOKUP
    };
    if response[0] == expected {
        return decode_oram_lookup_result(&response[1..]);
    }
    if response[0] == RESP_ERROR {
        return Err(match decode_error_response(response) {
            PirError::ServerError(message) => {
                PirError::ServerError(explain_chunk_budget_refusal(message))
            }
            other => other,
        });
    }
    Err(PirError::UnexpectedResponse {
        expected: if schema == DbSchema::V3 {
            "RESP_ORAM_LOOKUP_V2 (0x61)"
        } else {
            "RESP_ORAM_LOOKUP (0x60)"
        },
        actual: format!("0x{:02x}", response[0]),
    })
}

fn decode_oram_lookup_result(data: &[u8]) -> PirResult<OramLookupResult> {
    if data.len() < 3 {
        return Err(PirError::Decode("ORAM lookup result too short".into()));
    }
    let db_id = data[0];
    let count = u16::from_le_bytes(data[1..3].try_into().unwrap()) as usize;
    let mut pos = 3;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 10 > data.len() {
            return Err(PirError::Decode("truncated ORAM lookup item".into()));
        }
        let flags = data[pos];
        pos += 1;
        let start_chunk_id = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let num_chunks = data[pos];
        pos += 1;
        let data_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + data_len > data.len() {
            return Err(PirError::Decode("truncated ORAM lookup chunk data".into()));
        }
        items.push(OramLookupItem {
            found: flags & 0x01 != 0,
            whale: flags & 0x02 != 0,
            start_chunk_id,
            num_chunks,
            raw_chunk_data: data[pos..pos + data_len].to_vec(),
        });
        pos += data_len;
    }
    Ok(OramLookupResult { db_id, items })
}

/// A delta record is spent/new outpoints, not a UTXO list: for a delta
/// database the bytes are kept for the merge and not decoded as one.
fn lookup_item_to_query_result(
    item: OramLookupItem,
    is_delta: bool,
) -> PirResult<Option<QueryResult>> {
    if !item.found {
        return Ok(None);
    }
    if item.whale {
        let mut qr = QueryResult::empty();
        qr.is_whale = true;
        return Ok(Some(qr));
    }
    let entries = if is_delta {
        Vec::new()
    } else {
        decode_utxo_entries(&item.raw_chunk_data)?
    };
    let mut qr = QueryResult::with_entries(entries);
    qr.raw_chunk_data = Some(item.raw_chunk_data);
    Ok(Some(qr))
}

fn decode_utxo_entries(data: &[u8]) -> PirResult<Vec<UtxoEntry>> {
    let mut entries = Vec::new();
    if data.is_empty() {
        return Ok(entries);
    }
    let (count, mut pos) = pir_core::codec::try_read_varint(data)
        .map_err(|e| PirError::Decode(format!("UTXO count varint: {}", e)))?;
    for _ in 0..count {
        if pos + 32 > data.len() {
            break;
        }
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;
        if pos >= data.len() {
            break;
        }
        let (vout, vr) = pir_core::codec::try_read_varint(&data[pos..])
            .map_err(|e| PirError::Decode(format!("UTXO vout varint: {}", e)))?;
        pos += vr;
        if pos >= data.len() {
            break;
        }
        let (amount, ar) = pir_core::codec::try_read_varint(&data[pos..])
            .map_err(|e| PirError::Decode(format!("UTXO amount varint: {}", e)))?;
        pos += ar;
        entries.push(UtxoEntry {
            txid,
            vout: vout as u32,
            amount_sats: amount,
        });
    }
    Ok(entries)
}

/// A lookup frame has a fixed number of ORAM accesses, and the CHUNK reads
/// of all its scripts share what the INDEX reads leave. The server refuses a
/// frame whose scripts need more (`apps/oram-server`: "chunk demand N exceeds
/// remaining access budget M"); say what that means for the caller.
fn explain_chunk_budget_refusal(message: String) -> String {
    let numbers = message
        .split_once("chunk demand ")
        .and_then(|(_, rest)| rest.split_once(" exceeds remaining access budget "))
        .and_then(|(demand, budget)| {
            let budget = budget
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or("");
            Some((demand.parse::<u64>().ok()?, budget.parse::<u64>().ok()?))
        });
    let Some((demand, budget)) = numbers else {
        return message;
    };
    format!(
        "{message}. The scripts of this request hold {demand} chunks of UTXO data; one Direct \
         ORAM lookup reads at most {budget}, for all its scripts together. An address with more \
         chunks than that cannot be served by Direct ORAM: query it with DPF-PIR, HarmonyPIR \
         or OnionPIR. Several smaller addresses fit when sent in separate requests."
    )
}

fn decode_error_response(response: &[u8]) -> PirError {
    if response.len() >= 5 {
        let len = u32::from_le_bytes(response[1..5].try_into().unwrap()) as usize;
        if 5 + len <= response.len() {
            return PirError::ServerError(
                String::from_utf8_lossy(&response[5..5 + len]).to_string(),
            );
        }
        return PirError::ServerError("<truncated error message>".into());
    }
    PirError::ServerError(String::from_utf8_lossy(&response[1..]).to_string())
}

#[cfg(test)]
mod tests;
