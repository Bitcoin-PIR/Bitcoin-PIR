//! Integration test for `--yield-on-memory-pressure`: while yielding,
//! `GET_INFO_JSON` advertises the pause, `REQ_PING` stays responsive,
//! query-bearing frames return `server overloaded` before credit admission,
//! and closing the connection invokes `Engines::on_client_disconnect`.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::Sink;
use pir_core::cuckoo::ANCHOR_MAGIC_V4_SNAPSHOT_XOR;
use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
use pir_credit::gas::OnionGeometry;
use pir_credit::{Access, AccessPolicy};
use pir_runtime_core::channel::ChannelKeypair;
use pir_runtime_core::manifest::DbManifest;
use pir_runtime_core::onionpir::REQ_ONIONPIR_INDEX_QUERY;
use pir_runtime_core::table::{
    DatabaseDescriptor, DatabaseType, MappedDatabase, ONION_CHUNK_CUCKOO_FILE, ONION_CHUNK_MAGIC,
    ONION_INDEX_META_FILE, ONION_INDEX_META_MAGIC,
};
use pir_sdk_client::WsConnection;
use pir_server_common::access_gate::AccessGateV1;
use pir_server_common::cli::parse_args_from;
use pir_server_common::front::{build_server_state, Engines, Frame, Front};
use pir_server_common::serve::serve_connections;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const ANCHOR: ChainAnchor = ChainAnchor {
    block_hash: [0x42; 32],
    block_height: 976_083,
};

fn write_database(dir: &std::path::Path) {
    let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
    let mut meta = (ONION_INDEX_META_MAGIC ^ ANCHOR_MAGIC_V4_SNAPSHOT_XOR)
        .to_le_bytes()
        .to_vec();
    for word in [75u32, 2, 494, 8u32] {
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
    for word in [80u32, 6, 16u32] {
        chunk.extend_from_slice(&word.to_le_bytes());
    }
    chunk.extend_from_slice(&seeds.chunk_master.to_le_bytes());
    chunk.extend_from_slice(&100u32.to_le_bytes());
    chunk.extend_from_slice(&0u32.to_le_bytes());
    chunk.extend_from_slice(&ANCHOR.to_bytes());
    std::fs::write(dir.join(ONION_CHUNK_CUCKOO_FILE), chunk).unwrap();
}

struct TestServer {
    front: Front,
    handled: AtomicUsize,
    disconnects: AtomicUsize,
}

impl Engines for TestServer {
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
        self.handled.fetch_add(1, Ordering::SeqCst);
    }

    fn on_client_disconnect(&self, _client_id: u64) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn decode_error(payload: &[u8]) -> String {
    assert_eq!(payload.first(), Some(&0xff));
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    String::from_utf8(payload[5..5 + len].to_vec()).unwrap()
}

#[tokio::test]
async fn yielding_refuses_queries_without_charging_and_notifies_disconnect() {
    let dir = tempfile::tempdir().unwrap();
    write_database(dir.path());
    DbManifest::write_for_dir(dir.path(), "2026-01-01T00:00:00Z").unwrap();
    let db = MappedDatabase::try_load(
        dir.path(),
        DatabaseDescriptor {
            name: "main".into(),
            db_type: DatabaseType::Full,
            base_height: 0,
            height: 976_083,
        },
    )
    .unwrap();

    let port = free_port();
    let args = parse_args_from(vec![
        "server".into(),
        "--bind-address".into(),
        "127.0.0.1".into(),
        "--port".into(),
        port.to_string(),
        "--serve-queries".into(),
        "--yield-on-memory-pressure".into(),
    ]);
    let keypair = ChannelKeypair::generate();
    let (state, identity) = build_server_state(&args, vec![db], keypair.public_bytes(), false);
    let onion = [Some(OnionGeometry {
        index_ntt_bytes: 1_000,
        chunk_ntt_bytes: 2_000,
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
    front.access = AccessGateV1::new(
        AccessPolicy::uniform(Access::Paid),
        true,
        1,
        Duration::from_secs(10),
    )
    .unwrap();
    let server = Arc::new(TestServer {
        front,
        handled: AtomicUsize::new(0),
        disconnects: AtomicUsize::new(0),
    });
    let server_for_task = Arc::clone(&server);
    let task = tokio::spawn(async move {
        serve_connections(&args, "primary".to_owned(), server_for_task).await;
    });
    let endpoint = format!("ws://127.0.0.1:{port}");
    let mut conn = {
        let mut last = None;
        for _ in 0..50 {
            match WsConnection::connect_once(&endpoint).await {
                Ok(c) => {
                    last = Some(c);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        last.expect("test server did not bind")
    };

    // Normal state keeps GET_INFO_JSON free of pause fields.
    let info_resp = conn.roundtrip(&[1, 0, 0, 0, 0x03]).await.unwrap();
    let info: serde_json::Value = serde_json::from_slice(&info_resp[1..]).unwrap();
    assert!(info.get("busy_reason").is_none());
    assert!(info.get("accepting_queries").is_none());

    // Enter yielding state: info reports pause, ping works, query returns
    // server overloaded before credit admission and without calling handle().
    server.front.memory_pressure.set_yielding(true);
    let info_resp = conn.roundtrip(&[1, 0, 0, 0, 0x03]).await.unwrap();
    let info: serde_json::Value = serde_json::from_slice(&info_resp[1..]).unwrap();
    assert_eq!(info["accepting_queries"], false);
    assert_eq!(info["busy_reason"], "memory_pressure");

    let ping = conn.roundtrip(&[1, 0, 0, 0, 0x00]).await.unwrap();
    assert_eq!(ping, vec![0x00]);

    let query = conn
        .roundtrip(&[1, 0, 0, 0, REQ_ONIONPIR_INDEX_QUERY])
        .await
        .unwrap();
    let err = decode_error(&query);
    assert!(pir_credit::is_server_overloaded(&err), "got: {err}");
    assert_eq!(server.handled.load(Ordering::SeqCst), 0);

    // Exiting yielding restores normal GET_INFO_JSON shape.
    server.front.memory_pressure.set_yielding(false);
    let info_resp = conn.roundtrip(&[1, 0, 0, 0, 0x03]).await.unwrap();
    let info: serde_json::Value = serde_json::from_slice(&info_resp[1..]).unwrap();
    assert!(info.get("busy_reason").is_none());
    assert!(info.get("accepting_queries").is_none());

    let _ = conn.close().await;
    for _ in 0..50 {
        if server.disconnects.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.disconnects.load(Ordering::SeqCst), 1);
    task.abort();
}
