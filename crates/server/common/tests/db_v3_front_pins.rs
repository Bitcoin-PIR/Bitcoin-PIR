//! What the shared front of a server answers for a DB V3 database, byte for
//! byte: catalog, info, info JSON (geometry, gas table, credits) and the
//! database proof. Every expected value is a literal.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::Sink;
use pir_core::cuckoo::{write_header_with_anchor_v3, HeaderAnchor};
use pir_core::params::{TableParams, CHUNK_PARAMS, INDEX_PARAMS};
use pir_core::seeds::{ChainAnchor, SnapshotSeeds};
use pir_credit::gas::{
    CuckooGeometry, DatabaseGeometry, OnionGeometry, OramGeometry, SubTableGeometry,
};
use pir_credit::GasParams;
use pir_runtime_core::channel::ChannelKeypair;
use pir_runtime_core::manifest::DbManifest;
use pir_runtime_core::protocol::{DatabaseProofBundle, Response};
use pir_runtime_core::table::{DatabaseDescriptor, DatabaseType, MappedDatabase};
use pir_server_common::cli::parse_args_from;
use pir_server_common::credit_gate::GasBalanceV1;
use pir_server_common::credit_meter::CreditMeterV1;
use pir_server_common::front::{build_server_state, handle_shared, Engines, Frame, Front};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const INDEX_BINS: usize = 8;
const CHUNK_BINS: usize = 16;
const SIBLING_ROWS: usize = 2;

const ANCHOR: ChainAnchor = ChainAnchor {
    block_hash: [0x5A; 32],
    block_height: 976_083,
};

/// `k` tables of `bins` bins, every byte position distinguishable.
fn body(params: &TableParams, bins: usize) -> Vec<u8> {
    (0..params.k * params.table_byte_size(bins))
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0])
        .collect()
}

/// A DB V3 snapshot database directory: INDEX and CHUNK tables, one CHUNK
/// bucket-Merkle sibling level, tree tops, roots and super-root.
fn write_database(dir: &std::path::Path) {
    let seeds = SnapshotSeeds::derive_v3(&ANCHOR);
    let anchor = HeaderAnchor::Snapshot(ANCHOR);
    let table = |name: &str, params: &TableParams, bins: usize, tag_seed: u64| {
        let mut bytes = write_header_with_anchor_v3(params, bins, tag_seed, &anchor);
        bytes.extend(body(params, bins));
        std::fs::write(dir.join(name), bytes).unwrap();
    };
    table(
        "batch_pir_cuckoo.bin",
        &INDEX_PARAMS.with_master_seed(seeds.index_master),
        INDEX_BINS,
        seeds.index_tag,
    );
    table(
        "chunk_pir_cuckoo.bin",
        &CHUNK_PARAMS.with_master_seed(seeds.chunk_master),
        CHUNK_BINS,
        0,
    );

    // [magic][k][slots_per_bin = 1][rows][num_hashes = 0][seed = 0], then
    // `k` tables of `rows` 256-byte rows.
    let mut sibling = (0xBA7C_B000_0000_0000u64 | (1u64 << 40))
        .to_le_bytes()
        .to_vec();
    for word in [CHUNK_PARAMS.k as u32, 1, SIBLING_ROWS as u32, 0] {
        sibling.extend(word.to_le_bytes());
    }
    sibling.extend([0u8; 8]);
    sibling.extend((0..CHUNK_PARAMS.k * SIBLING_ROWS * 256).map(|i| (i % 251) as u8));
    std::fs::write(dir.join("merkle_bucket_chunk_sib_L0.bin"), sibling).unwrap();

    let groups = INDEX_PARAMS.k + CHUNK_PARAMS.k;
    std::fs::write(dir.join("merkle_bucket_tree_tops.bin"), vec![0x77u8; 640]).unwrap();
    std::fs::write(
        dir.join("merkle_bucket_roots.bin"),
        vec![0x88u8; groups * 32],
    )
    .unwrap();
    std::fs::write(dir.join("merkle_bucket_root.bin"), [0x99u8; 32]).unwrap();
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

#[allow(clippy::needless_update)]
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
            index_params: INDEX_PARAMS,
            chunk_params: CHUNK_PARAMS,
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
        ..Default::default()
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

/// The bytes the shared front writes for `request`, or `None` when it
/// leaves the request to the binary's engines.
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

const CATALOG: &str = "6000000016010000046d61696e00000000d3e40e0008000000100000004b504980c60d6a64b944030401015b079d89a844b84d81d17776011c3550015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5ad3e40e0002032008";
const INFO: &str = "480000000108000000100000004b504980c60d6a64b9445b079d89a844b84d81d17776011c3550015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5ad3e40e00";
const INFO_JSON: &str = r#"{"index_bins_per_table":8,"chunk_bins_per_table":16,"index_k":75,"chunk_k":80,"tag_seed":"0x44b9646a0dc68049","index_dpf_n":3,"chunk_dpf_n":4,"index_slots_per_bin":4,"index_slot_size":13,"chunk_slots_per_bin":3,"chunk_slot_size":44,"role":"primary","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"dpf_index_round":0,"dpf_chunk_round":0,"dpf_index_sibling_pass":[],"dpf_chunk_sibling_pass":[0],"tree_tops":5,"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"harmony_pool_entry":2,"harmony_index_sibling_set":[],"harmony_chunk_sibling_set":[0],"harmony_query_index":0,"harmony_query_chunk":0}}},"credits":{"enabled":false,"required":false,"access":{"dpf":{"mode":"free"},"harmony":{"mode":"free"},"onion":{"mode":"free"},"oram":{"mode":"free"}},"free_queue_wait_ms":10000},"started_at_unix":1700000000}"#;
const PROOF: &str = "4c0000000c02000009000000e0e0e0e0e0e0e0e0e007000000b0b0b0b0b0b0b005000000505050505002000000640a02000000610a170000005b6d616e69666573745d0a76657273696f6e203d20310a";

#[tokio::test]
async fn the_shared_front_answers_a_db_v3_client_with_these_bytes() {
    let (_dir, server) = server().await;

    let catalog = shared_answer(&server, &[0x16]).await.unwrap();
    assert_eq!(hex::encode(&catalog), CATALOG);
    assert_eq!(
        catalog,
        Response::DbCatalogV2(server.front.build_catalog()).encode()
    );

    let info = shared_answer(&server, &[0x01]).await.unwrap();
    assert_eq!(hex::encode(&info), INFO);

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
    // A request no server knows is left to the binary's engines, which
    // answer it with their unsupported-request error.
    assert_eq!(shared_answer(&server, &[0x99]).await, None);
}

fn tables(bins: u64, groups: u64, bin_bytes: u64) -> SubTableGeometry {
    SubTableGeometry {
        bins_per_group: bins,
        groups,
        bytes: bins * groups * bin_bytes,
    }
}

const GAS_JSON: &str = r#","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"dpf_index_round":1406,"dpf_chunk_round":4633,"dpf_index_sibling_pass":[464,58,7],"dpf_chunk_sibling_pass":[930,116,15],"tree_tops":5,"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"harmony_pool_entry":132224,"harmony_index_sibling_set":[3843,480,60],"harmony_chunk_sibling_set":[7707,963,120],"harmony_query_index":8,"harmony_query_chunk":12},"1":{"dpf_index_sibling_pass":[],"dpf_chunk_sibling_pass":[],"harmony_index_sibling_set":[],"harmony_chunk_sibling_set":[],"oram_lookup":512}}}"#;

/// The gas table a server publishes for a database of production size and
/// for a database it serves through Direct ORAM only.
#[test]
#[allow(clippy::needless_update)]
fn the_gas_table_of_a_production_size_db_v3_database() {
    let mut databases = BTreeMap::new();
    databases.insert(
        0,
        DatabaseGeometry {
            cuckoo: Some(CuckooGeometry {
                index: tables(577_384, 75, 52),
                chunk: tables(1_085_476, 80, 132),
                index_siblings: vec![
                    tables(72_173, 75, 256),
                    tables(9_022, 75, 256),
                    tables(1_128, 75, 256),
                ],
                chunk_siblings: vec![
                    tables(135_685, 80, 256),
                    tables(16_961, 80, 256),
                    tables(2_121, 80, 256),
                ],
            }),
            onion: Some(OnionGeometry {
                index_ntt_bytes: 11_206_659_668,
                chunk_ntt_bytes: 13_340_016_640,
                ..Default::default()
            }),
            oram: None,
        },
    );
    databases.insert(
        1,
        DatabaseGeometry {
            cuckoo: None,
            onion: None,
            oram: Some(OramGeometry {
                slots_per_lookup: 256,
            }),
        },
    );
    let meter = CreditMeterV1::new(GasParams::PRODUCTION_2026_09, databases);
    assert_eq!(meter.info_json_fragment(), GAS_JSON);
}
