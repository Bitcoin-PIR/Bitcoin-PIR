//! A real `unified_server` pair on 127.0.0.1 serving a database built here,
//! and one DPF query that finds its UTXO: start, `GET_INFO_JSON`, an INDEX
//! hit and the CHUNK it points to.
//!
//! The database is synthetic: one UTXO, 128 bins per table, no bucket-Merkle
//! tables, no database proof and no OnionPIR tables. It checks that the
//! server and the client work on this platform, not the published data.
//!
//! Ignored unless asked for: it needs a built server, named by
//! `BPIR_UNIFIED_SERVER`.

use pir_core::cuckoo::{self, HeaderAnchor};
use pir_core::hash;
use pir_core::params::{
    CHUNK_PARAMS, CHUNK_SIZE, INDEX_PARAMS, INDEX_RECORD_V3_SIZE, INDEX_SLOT_V3_SIZE,
    SCRIPT_HASH_V3_SIZE,
};
use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
use pir_node_manager::config::{NodeRole, ServiceSettings};
use pir_node_manager::health::probe;
use pir_node_manager::process::{Events, LogLine, ProcessManager, ProcessSnapshot, ProcessStatus};
use pir_runtime_core::manifest::DbManifest;
use pir_sdk_client::{DpfClient, PirClient, ScriptHash};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// Bins per table. A DPF key covers at least 2^7 bins.
const BINS: usize = 128;

const HEIGHT: u32 = 100;
const SCRIPT_PUBKEY: [u8; 22] = {
    let mut script = [0x11; 22];
    script[0] = 0x00;
    script[1] = 0x14;
    script
};
const TXID: [u8; 32] = [0x22; 32];
const VOUT: u8 = 1;
const AMOUNT_SATS: u64 = 123_456;

struct NoEvents;

impl Events for NoEvents {
    fn status(&self, _: &ProcessSnapshot) {}
    fn log(&self, _: &LogLine) {}
}

/// The one chunk of the database: a count, then txid, vout and amount, the
/// last three as varints.
fn chunk() -> [u8; CHUNK_SIZE] {
    let mut chunk = [0u8; CHUNK_SIZE];
    chunk[0] = 1;
    chunk[1..33].copy_from_slice(&TXID);
    chunk[33] = VOUT;
    // 123 456 in LEB128.
    chunk[34..37].copy_from_slice(&[0xc0, 0xc4, 0x07]);
    chunk
}

/// Write `dir/server-db` (INDEX table, CHUNK table, manifest) and
/// `dir/databases.toml`, the way the database builder lays tables out.
fn write_database(dir: &Path, script_hash: &ScriptHash) {
    let anchor = ChainAnchor {
        block_hash: [0x5a; 32],
        block_height: HEIGHT,
    };
    let seeds = SnapshotSeeds::derive_v3(&anchor);
    let header_anchor = HeaderAnchor::Snapshot(anchor);
    let db = dir.join("server-db");
    std::fs::create_dir_all(&db).unwrap();

    // INDEX: the script hash, in each of its three groups, points at chunk 0
    // and says it is one chunk long.
    let mut record = [0u8; INDEX_RECORD_V3_SIZE];
    record[..SCRIPT_HASH_V3_SIZE].copy_from_slice(script_hash);
    record[INDEX_RECORD_V3_SIZE - 1] = 1;
    let params = INDEX_PARAMS.with_master_seed(seeds.index_master);
    let mut groups = vec![Vec::<&[u8]>::new(); params.k];
    for group in hash::derive_groups_3_v3(script_hash, params.k) {
        groups[group].push(script_hash);
    }
    let mut index =
        cuckoo::write_header_with_anchor_v3(&params, BINS, seeds.index_tag, &header_anchor);
    for (group, entries) in groups.iter().enumerate() {
        let table = cuckoo::build_byte_keyed_table_v3(entries, group, &params, BINS);
        for slot in table.iter().take(BINS * params.slots_per_bin) {
            if *slot == cuckoo::EMPTY {
                index.resize(index.len() + INDEX_SLOT_V3_SIZE, 0);
            } else {
                let tag = hash::compute_tag_v3(seeds.index_tag, entries[*slot as usize]);
                index.extend_from_slice(&tag);
                index.extend_from_slice(&record[SCRIPT_HASH_V3_SIZE..]);
            }
        }
    }
    std::fs::write(db.join("batch_pir_cuckoo.bin"), index).unwrap();

    // CHUNK: chunk 0, in each of its three groups.
    let params = CHUNK_PARAMS.with_master_seed(seeds.chunk_master);
    let mut groups = vec![Vec::<u32>::new(); params.k];
    for group in hash::derive_int_groups_3(0, params.k) {
        groups[group].push(0);
    }
    let mut chunks = cuckoo::write_header_with_anchor_v3(&params, BINS, 0, &header_anchor);
    for (group, entries) in groups.iter().enumerate() {
        let table = cuckoo::build_int_keyed_table(entries, group, &params, BINS);
        for slot in table.iter().take(BINS * params.slots_per_bin) {
            if *slot == cuckoo::EMPTY {
                chunks.resize(chunks.len() + 4 + CHUNK_SIZE, 0);
            } else {
                chunks.extend_from_slice(&entries[*slot as usize].to_le_bytes());
                chunks.extend_from_slice(&chunk());
            }
        }
    }
    std::fs::write(db.join("chunk_pir_cuckoo.bin"), chunks).unwrap();

    DbManifest::write_for_dir(&db, "2026-01-01T00:00:00Z").unwrap();
    std::fs::write(
        dir.join("databases.toml"),
        format!(
            "[[database]]\nname = \"smoke\"\ntype = \"full\"\npath = \"server-db\"\nbase_height = 0\nheight = {HEIGHT}\n"
        ),
    )
    .unwrap();
}

/// A port nothing listens on.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Start a server of `role` on the database in `dir` and wait until it
/// listens.
async fn serve(dir: &Path, role: NodeRole) -> (Arc<ProcessManager>, String) {
    let mut settings = ServiceSettings::new(
        match role {
            NodeRole::Primary => "primary",
            NodeRole::Secondary => "secondary",
        },
        free_port(),
    );
    settings.role = role;
    settings.serve_queries = true;
    settings.active_catalog = Some(dir.join("databases.toml"));
    let manager = Arc::new(ProcessManager::new(
        Arc::new(NoEvents),
        Vec::new(),
        &settings,
    ));
    let endpoint = manager.start(settings).await.unwrap().endpoint;
    let listening = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let snapshot = manager.snapshot().await.unwrap();
            match snapshot.status {
                ProcessStatus::Running => return Ok(()),
                ProcessStatus::Starting => tokio::time::sleep(Duration::from_millis(50)).await,
                _ => return Err(snapshot.last_error),
            }
        }
    })
    .await;
    if !matches!(listening, Ok(Ok(()))) {
        panic!(
            "the server did not listen: {listening:?}\n{}",
            manager.logs().await.join("\n")
        );
    }
    (manager, endpoint)
}

#[tokio::test]
#[ignore = "needs a built server: set BPIR_UNIFIED_SERVER to unified_server"]
async fn a_dpf_query_against_two_local_servers_finds_the_utxo() {
    assert!(
        std::env::var_os("BPIR_UNIFIED_SERVER").is_some(),
        "set BPIR_UNIFIED_SERVER to a built unified_server"
    );
    let directory = tempfile::tempdir().unwrap();
    let script_hash: ScriptHash = Sha256::digest(SCRIPT_PUBKEY).into();
    assert_eq!(
        hex::encode(script_hash),
        "82d2c7b9ded542f3024bfe1babe73021e1a4894db8b8be6215f96be6737c975b"
    );
    write_database(directory.path(), &script_hash);

    let (primary, endpoint0) = serve(directory.path(), NodeRole::Primary).await;
    let (secondary, endpoint1) = serve(directory.path(), NodeRole::Secondary).await;
    for (endpoint, role) in [(&endpoint0, "primary"), (&endpoint1, "secondary")] {
        let info = probe(endpoint.clone()).await.unwrap().info;
        assert_eq!(info["role"], role, "{info}");
        assert_eq!(info["index_bins_per_table"], BINS, "{info}");
        assert_eq!(info["chunk_bins_per_table"], BINS, "{info}");
        assert_eq!(info["index_dpf_n"], 7, "{info}");
        assert_eq!(info["chunk_dpf_n"], 7, "{info}");
    }

    let mut client = DpfClient::new(&endpoint0, &endpoint1);
    client.connect().await.unwrap();
    let absent: ScriptHash = [0x33; 32];
    let synced = client.sync(&[script_hash, absent], None).await.unwrap();
    client.disconnect().await.unwrap();
    assert_eq!(synced.synced_height, HEIGHT);
    let found = synced.results[0].as_ref().expect("the UTXO's script hash");
    assert_eq!(found.entries.len(), 1);
    assert_eq!(found.entries[0].txid, TXID);
    assert_eq!(found.entries[0].vout, u32::from(VOUT));
    assert_eq!(found.entries[0].amount_sats, AMOUNT_SATS);
    assert_eq!(found.total_balance(), AMOUNT_SATS);
    assert!(synced.results[1]
        .as_ref()
        .is_none_or(|result| result.entries.is_empty()));

    for server in [primary, secondary] {
        assert_eq!(server.stop().await.unwrap().status, ProcessStatus::Stopped);
    }
}
