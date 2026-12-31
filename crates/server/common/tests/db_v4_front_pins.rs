//! What the shared front of a server answers for a DB V4 database:
//! catalog, info, info JSON (geometry, gas table, credits) and the database
//! proof. Every expected value is a literal.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::Sink;
use pir_core::cuckoo::{HeaderAnchor, ANCHOR_MAGIC_V4_SNAPSHOT_XOR};
use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
use pir_credit::gas::{DatabaseGeometry, OnionGeometry, OramGeometry};
use pir_credit::GasParams;
use pir_runtime_core::channel::ChannelKeypair;
use pir_runtime_core::manifest::DbManifest;
use pir_runtime_core::protocol::{DatabaseProofBundle, Response};
use pir_runtime_core::table::{
    DatabaseDescriptor, DatabaseType, MappedDatabase, ONION_CHUNK_CUCKOO_FILE, ONION_CHUNK_MAGIC,
    ONION_INDEX_META_FILE, ONION_INDEX_META_MAGIC,
};
use pir_server_common::cli::parse_args_from;
use pir_server_common::credit_gate::GasBalanceV1;
use pir_server_common::credit_meter::CreditMeterV1;
use pir_server_common::front::{build_server_state, handle_shared, Engines, Frame, Front};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const INDEX_BINS: usize = 8;
const CHUNK_BINS: usize = 16;
const PACKED_ENTRIES: usize = 100;

const ANCHOR: ChainAnchor = ChainAnchor {
    block_hash: [0x5A; 32],
    block_height: 976_083,
};

/// A minimal DB V4 snapshot database directory with `onion_index_meta.bin`
/// and `onion_chunk_cuckoo.bin` headers carrying the snapshot anchor.
fn write_database(dir: &std::path::Path) {
    let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
    let mut meta = (ONION_INDEX_META_MAGIC ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR)
        .to_le_bytes()
        .to_vec();
    for word in [75u32, 2, 494, INDEX_BINS as u32] {
        meta.extend_from_slice(&word.to_le_bytes());
    }
    meta.extend_from_slice(&seeds.index_master.to_le_bytes());
    meta.extend_from_slice(&seeds.index_tag.to_le_bytes());
    meta.extend_from_slice(&15u32.to_le_bytes());
    meta.extend_from_slice(&ANCHOR.to_bytes());
    std::fs::write(dir.join(ONION_INDEX_META_FILE), meta).unwrap();

    let mut chunk = (ONION_CHUNK_MAGIC ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR)
        .to_le_bytes()
        .to_vec();
    for word in [80u32, 6, CHUNK_BINS as u32] {
        chunk.extend_from_slice(&word.to_le_bytes());
    }
    chunk.extend_from_slice(&seeds.chunk_master.to_le_bytes());
    chunk.extend_from_slice(&(PACKED_ENTRIES as u32).to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes());
    chunk.extend_from_slice(&ANCHOR.to_bytes());
    std::fs::write(dir.join(ONION_CHUNK_CUCKOO_FILE), chunk).unwrap();
}

fn proof() -> DatabaseProofBundle {
    DatabaseProofBundle {
        db_id: 0,
        build_evidence: vec![0xE0; 9],
        root_bundle_payload: vec![0xB0; 7],
        sev_snp_report: vec![0x50; 5],
        database_manifest_sha256: b"d\n".to_vec(),
        all_artifacts_manifest_sha256: b"a\n".to_vec(),
        server_db_manifest_toml: b"[manifest]\nversion = 1\n".to_vec(),
    }
}

struct Server {
    front: Front,
}

impl Engines for Server {
    fn front(&self) -> &Front {
        &self.front
    }

    fn info_json(&self) -> String {
        self.front.info_json_head() + &self.front.info_json_tail()
    }

    fn listening_lines(&self) -> Vec<String> {
        Vec::new()
    }

    async fn handle<S>(self: Arc<Self>, _frame: Frame<'_, S>)
    where
        S: Sink<Message, Error = WsError> + Unpin + Send,
    {
    }
}

async fn server() -> (tempfile::TempDir, Arc<Server>) {
    let dir = tempfile::tempdir().unwrap();
    write_database(dir.path());
    DbManifest::write_for_dir(dir.path(), "2026-01-01T00:00:00Z").unwrap();
    let mut db = MappedDatabase::try_load(
        dir.path(),
        DatabaseDescriptor {
            name: "main".into(),
            db_type: DatabaseType::Full,
            base_height: 0,
            height: 976_083,
        },
    )
    .unwrap_or_else(|error| panic!("{error}"));
    db.db_proof_v2 = Some(proof());

    let args = parse_args_from(vec!["server".into()]);
    let keypair = ChannelKeypair::generate();
    let (state, identity) = build_server_state(&args, vec![db], keypair.public_bytes(), false);
    let onion = [Some(OnionGeometry {
        index_ntt_bytes: 11_206_659_668,
        chunk_ntt_bytes: 13_340_016_640,
    })];
    let mut front = Front::new(
        &args,
        state,
        identity,
        keypair,
        &onion,
        &BTreeMap::new(),
        false,
    )
    .await;
    front.started_at_unix = 1_700_000_000;
    (dir, Arc::new(Server { front }))
}

/// Collects the WebSocket messages a handler writes.
#[derive(Default)]
struct Outbox(Vec<Vec<u8>>);

impl Sink<Message> for Outbox {
    type Error = WsError;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), WsError> {
        self.0.push(item.into_data());
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsError>> {
        Poll::Ready(Ok(()))
    }
}

async fn shared_answer(server: &Arc<Server>, request: &[u8]) -> Option<Vec<u8>> {
    let mut outbox = Outbox::default();
    let mut session = None;
    let mut gas = GasBalanceV1::new();
    let frame = Frame {
        payload: request,
        sink: &mut outbox,
        channel_session: &mut session,
        request_was_encrypted: false,
        role_name: "primary",
        client_id: 1,
        peer: "127.0.0.1:1".parse().unwrap(),
        gas_balance: &mut gas,
        client_supports_chunks: false,
        free_pool: None,
    };
    if handle_shared(server, frame).await.is_some() {
        assert!(outbox.0.is_empty());
        return None;
    }
    Some(outbox.0.concat())
}

const INFO_JSON: &str = r#"{"index_bins_per_table":8,"chunk_bins_per_table":16,"index_k":75,"chunk_k":80,"tag_seed":"0x44b9646a0dc68049","role":"primary","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"onion_tree_tops":5}}},"credits":{"enabled":false,"required":false,"access":{"onion":{"mode":"free"},"oram":{"mode":"free"}},"free_queue_wait_ms":10000},"started_at_unix":1700000000}"#;
const PROOF: &str = "4c0000000c02000009000000e0e0e0e0e0e0e0e0e007000000b0b0b0b0b0b0b005000000505050505002000000640a02000000610a170000005b6d616e69666573745d0a76657273696f6e203d20310a";

#[tokio::test]
async fn the_shared_front_answers_a_db_v4_client_with_these_bytes() {
    let (_dir, server) = server().await;

    let catalog = shared_answer(&server, &[0x16]).await.unwrap();
    assert_eq!(
        catalog,
        Response::DbCatalogV2(server.front.build_catalog()).encode()
    );
    assert_eq!(&catalog[catalog.len() - 3..], &[4, 32, 8]);
    let Response::DbCatalogV2(decoded) = Response::decode(&catalog[4..]).unwrap() else {
        panic!("expected DbCatalogV2");
    };
    assert_eq!(decoded.databases.len(), 1);
    let entry = &decoded.databases[0];
    assert_eq!(entry.name, "main");
    assert_eq!(entry.height, 976_083);
    assert_eq!(entry.index_bins_per_table, INDEX_BINS as u32);
    assert_eq!(entry.chunk_bins_per_table, CHUNK_BINS as u32);
    assert_eq!((entry.index_k, entry.chunk_k), (75, 80));
    assert_eq!(entry.anchor, Some(HeaderAnchor::Snapshot(ANCHOR)));

    let info = shared_answer(&server, &[0x01]).await.unwrap();
    assert_eq!(info, Response::Info(server.front.server_info()).encode());

    let json = shared_answer(&server, &[0x03]).await.unwrap();
    assert_eq!(json[4], 0x03);
    assert_eq!(
        u32::from_le_bytes(json[..4].try_into().unwrap()) as usize,
        json.len() - 4
    );
    assert_eq!(std::str::from_utf8(&json[5..]).unwrap(), INFO_JSON);

    let proof = shared_answer(&server, &[0x0c, 0]).await.unwrap();
    assert_eq!(hex::encode(&proof), PROOF);
    assert_eq!(
        shared_answer(&server, &[0x0c, 1]).await.unwrap(),
        Response::Error("db proof v2 not configured for db_id 1".into()).encode()
    );
    assert_eq!(
        shared_answer(&server, &[0x0c]).await.unwrap(),
        Response::Error("malformed REQ_GET_DB_PROOF_V2: expected one db_id byte".into()).encode()
    );

    assert_eq!(
        shared_answer(&server, &[0x00]).await.unwrap(),
        [1, 0, 0, 0, 0]
    );
    assert_eq!(shared_answer(&server, &[0x99]).await, None);
}

const GAS_JSON: &str = r#","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"onion_tree_tops":5},"1":{"oram_lookup":512}}}"#;

#[test]
fn the_gas_table_of_a_production_size_db_v4_database() {
    let mut databases = BTreeMap::new();
    databases.insert(
        0,
        DatabaseGeometry {
            onion: Some(OnionGeometry {
                index_ntt_bytes: 11_206_659_668,
                chunk_ntt_bytes: 13_340_016_640,
            }),
            oram: None,
        },
    );
    databases.insert(
        1,
        DatabaseGeometry {
            onion: None,
            oram: Some(OramGeometry {
                slots_per_lookup: 256,
            }),
        },
    );
    let meter = CreditMeterV1::new(GasParams::PRODUCTION_2026_09, databases);
    assert_eq!(meter.info_json_fragment(), GAS_JSON);
}
