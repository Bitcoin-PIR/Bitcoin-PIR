//! Direct ORAM WebSocket server, for an AMD SEV-SNP guest: the one engine
//! of this binary on top of pir-server-common. It holds none of the PIR
//! table files. Each configured database is built from its V2 proof
//! (geometry, chain anchor, exact `server-db` manifest), and the attestation
//! carries `pir_core::attest::oram_only_manifest_root` of each manifest
//! root.
//!
//! `oram_server build-direct …` builds the Direct ORAM images the server then
//! opens (the `build-direct` command of `bitcoinpir_oram::ctl`), as its own
//! process: the measured run script runs it, waits for it to exit, and only
//! then starts the server.
//!
//! Usage: `oram_server --help` prints the flag reference; `oram_server
//! --version` prints the crate version, git revision, and binary sha256.
//! Production flags come from the measured run script.

mod oram;

/// A query-derived ORAM diagnostic (bin/chunk identifiers, backend error
/// text), built only in `test-only-unsafe-query-logging` builds.
#[cfg(feature = "test-only-unsafe-query-logging")]
macro_rules! unsafe_oram_detail {
    ($($arg:tt)*) => {{
        Some(format!($($arg)*))
    }};
}

#[cfg(not(feature = "test-only-unsafe-query-logging"))]
macro_rules! unsafe_oram_detail {
    ($($arg:tt)*) => {{
        None::<String>
    }};
}

pub(crate) use unsafe_oram_detail;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use pir_core::params::{self, CHUNK_PARAMS, INDEX_PARAMS};
use pir_runtime_core::config::ServerConfig;
use pir_runtime_core::db_proof::load_database_proof_bundle;
use pir_runtime_core::protocol::*;
use pir_runtime_core::table::{DatabaseDescriptor, DatabaseType, MappedDatabase};
use pir_server_common::cli::{fatal_cli, informational_argument_v1, parse_args, ServerRole};
use pir_server_common::front::{self, spawn_heavy, Engines, Frame, Front};
use pir_server_common::io::send_resp;
use pir_server_common::{serve, unsafe_debug_log};
use tokio_tungstenite::tungstenite::Message;

use oram::{direct_oram_response_padding_bytes, DirectOramTables};

/// Flag reference printed by `--help`. Production values come from the
/// measured run script, never from this text.
const USAGE: &str = "\
oram_server - BitcoinPIR Direct ORAM server (for an AMD SEV-SNP guest)

usage: oram_server [FLAGS]              production flags come from the measured run
                                        script (docs/PRODUCTION_OPERATIONS.md)
       oram_server build-direct ARGS    build the Direct ORAM images and exit
                                        (`oram_server build-direct --help`)
       oram_server --help | -h          print this text and exit
       oram_server --version | -V       print crate version, git revision, binary sha256

listener:      --bind-address ADDR  --port N  --role primary|secondary  --serve-queries
               --max-connections N  --connection-idle-timeout-ms MS
               --websocket-handshake-timeout-ms MS
databases:     --config databases.toml  (each database needs a proof_v2_dir)
attestation:   --vcek-dir DIR  --identity-key-path FILE  --identity-cert-path FILE
               --identity-server-id ID
credits:       --credit-issuer-url URL  --credit-issuer-pubkey FILE  --credit-server-id ID
               --require-credits
access:        --access oram=free|paid|best-effort[:N[:GAS_PER_HOUR]]  --free-threads N
               --free-queue-wait-ms MS
               --api-key-file FILE  (`SHA256HEX LABEL` per line; listed keys are unmetered)
direct oram:   --direct-oram-db ID=DIR  --direct-oram-trusted-state-db ID=DIR
               --direct-oram-drain-per-access N  --direct-oram-access-budget N
               --direct-oram-cache-levels N  --direct-oram-encrypted  --direct-oram-key-hex HEX
               --direct-oram-state-key-hex HEX  --direct-oram-auth-store
";

struct OramServerData {
    front: Front,
    /// Direct-entry ORAM lookup tables indexed by db_id.
    direct_oram: HashMap<u8, DirectOramTables>,
}

impl Engines for OramServerData {
    fn front(&self) -> &Front {
        &self.front
    }

    fn info_json(&self) -> String {
        let mut json = self.front.info_json_head();
        let databases = &self.front.state.databases;
        if databases.len() > 1 {
            json.push_str(r#","databases":["#);
            for (i, db) in databases.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                json.push_str(&format!(
                    r#"{{"db_id":{},"has_bucket_merkle":{},"has_onionpir":false,"has_onionpir_merkle":false}}"#,
                    i,
                    db.has_bucket_merkle()
                ));
            }
            json.push(']');
        }
        json.push_str(&self.front.info_json_tail());
        json
    }

    fn listening_lines(&self) -> Vec<String> {
        vec![format!(
            "Direct ORAM: {} database(s)",
            self.direct_oram.len()
        )]
    }

    fn handle<S>(self: Arc<Self>, frame: Frame<'_, S>) -> impl Future<Output = ()> + Send
    where
        S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
            + Unpin
            + Send,
    {
        handle_variant(self, frame)
    }
}

/// Direct ORAM lookups, and an error for every other request the shared
/// front does not answer.
async fn handle_variant<S>(server: Arc<OramServerData>, frame: Frame<'_, S>)
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send,
{
    let Frame {
        payload,
        sink,
        channel_session,
        request_was_encrypted,
        role_name,
        free_pool,
        ..
    } = frame;
    let variant = payload[0];
    match variant {
        REQ_ORAM_LOOKUP | REQ_ORAM_LOOKUP_V2 => {
            if !request_was_encrypted {
                let resp = Response::Error(
                    "REQ_ORAM_LOOKUP must be sent inside the encrypted channel".into(),
                );
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                return;
            }
            match Request::decode(payload) {
                Ok(Request::OramLookup(q)) => {
                    let s = Arc::clone(&server);
                    let resp = spawn_heavy(&free_pool, move || s.handle_oram_lookup(&q))
                        .await
                        .unwrap();
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                }
                Ok(Request::OramLookupV3(q)) => {
                    let s = Arc::clone(&server);
                    let resp = spawn_heavy(&free_pool, move || s.handle_oram_lookup_v3(&q))
                        .await
                        .unwrap();
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                }
                Ok(other) => {
                    let resp = Response::Error(format!(
                        "unexpected request type for ORAM lookup: {:?}",
                        other
                    ));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                }
                Err(e) => {
                    let resp = Response::Error(format!("ORAM lookup decode error: {}", e));
                    let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                }
            }
        }
        _ => {
            let resp = Response::Error(format!(
                "unsupported request 0x{:02x} for {} role",
                variant, role_name
            ));
            let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        }
    }
}

impl OramServerData {
    fn handle_oram_lookup(&self, query: &OramLookupRequest) -> Response {
        self.handle_oram_lookup_t(query)
    }

    fn handle_oram_lookup_v3(&self, query: &OramLookupRequestV3) -> Response {
        self.handle_oram_lookup_t(query)
    }

    fn handle_oram_lookup_t<const N: usize>(&self, query: &OramLookupRequestT<N>) -> Response {
        let schema_version = match N {
            20 => 2,
            32 => 3,
            _ => return Response::Error("unsupported ORAM script-key width".into()),
        };
        let Some(db) = self.front.state.get_db(query.db_id) else {
            return Response::Error(format!("unknown db_id {}", query.db_id));
        };
        if db.index.schema_version != schema_version {
            return Response::Error(format!(
                "ORAM opcode schema {} does not match DB {} schema {}",
                schema_version, query.db_id, db.index.schema_version
            ));
        }
        let Some(tables) = self.direct_oram.get(&query.db_id) else {
            return Response::Error(format!(
                "Direct ORAM not configured for db_id {}; start with --direct-oram-db {}=<dir>",
                query.db_id, query.db_id
            ));
        };
        let t = Instant::now();
        let lookup = match tables.lookup_batch(&query.script_hashes, &query.slot_present) {
            Ok(v) => v,
            Err(e) => return Response::Error(format!("Direct ORAM lookup failed: {}", e)),
        };
        unsafe_debug_log!(
            "[direct-oram-lookup] db={} slots={}, budget={} in {:.2?}",
            query.db_id,
            query.script_hashes.len(),
            tables.access_budget,
            t.elapsed(),
        );
        let actual_chunk_bytes = lookup.iter().try_fold(0usize, |acc, item| {
            acc.checked_add(item.raw_chunk_data.len())
                .ok_or_else(|| "direct ORAM response chunk byte count overflow".to_string())
        });
        let actual_chunk_bytes = match actual_chunk_bytes {
            Ok(bytes) => bytes,
            Err(e) => return Response::Error(e),
        };
        let trailing_padding_bytes = match direct_oram_response_padding_bytes(
            tables.access_budget,
            query.script_hashes.len(),
            tables.index.hash_fns,
            actual_chunk_bytes,
        ) {
            Ok(bytes) => bytes,
            Err(e) => return Response::Error(e),
        };
        let result = OramLookupResult {
            db_id: query.db_id,
            items: lookup
                .into_iter()
                .map(|item| OramLookupItem {
                    found: item.found,
                    whale: item.whale,
                    start_chunk_id: item.start_chunk_id.unwrap_or(0),
                    num_chunks: item.num_chunks,
                    raw_chunk_data: item.raw_chunk_data,
                })
                .collect(),
            trailing_padding_bytes,
        };
        if N == 32 {
            Response::OramLookupResultV3(result)
        } else {
            Response::OramLookupResult(result)
        }
    }
}

/// Load one database from its V2 proof alone (see
/// `MappedDatabase::direct_oram_only`). The manifest is the proof's exact
/// `server-db` manifest and must hash to the evidence's
/// `server_db_manifest_sha256`; the configured type and heights must match
/// the evidence, whose geometry and chain anchor the database then carries.
fn load_oram_only_database_v1(
    db_id: u8,
    proof_v2_dir: &Path,
    descriptor: DatabaseDescriptor,
) -> Result<MappedDatabase, String> {
    use pir_core::cuckoo::HeaderAnchor;
    use pir_core::seeds::{ChainAnchor, DeltaAnchor};
    use pir_db_attest::{BuildEvidence, BuildKind};

    let label = format!("[DB:{}]", descriptor.name);
    let bundle = pir_runtime_core::db_proof::load_database_proof_bundle(db_id, proof_v2_dir)
        .map_err(|error| format!("{label}: proof_v2_dir {}: {error}", proof_v2_dir.display()))?;
    let evidence = BuildEvidence::decode(&bundle.build_evidence)
        .map_err(|error| format!("{label}: build evidence: {error}"))?;
    let (manifest, manifest_root) = pir_runtime_core::manifest::DbManifest::parse(
        &bundle.server_db_manifest_toml,
        &format!("{}/server-db manifest", proof_v2_dir.display()),
    )
    .map_err(|error| format!("{label}: {error}"))?;
    if manifest_root != evidence.server_db_manifest_sha256 {
        return Err(format!(
            "{label}: server-db manifest hashes to {}, the build evidence binds {}",
            hex::encode(manifest_root),
            hex::encode(evidence.server_db_manifest_sha256)
        ));
    }
    let core = |anchor: pir_db_attest::ChainAnchor| ChainAnchor {
        block_hash: anchor.block_hash,
        block_height: anchor.height,
    };
    let anchor = match evidence.build_kind {
        BuildKind::Snapshot
            if descriptor.db_type == DatabaseType::Full
                && descriptor.height == evidence.anchor.height =>
        {
            HeaderAnchor::Snapshot(core(evidence.anchor))
        }
        BuildKind::Delta
            if descriptor.db_type == DatabaseType::Delta
                && descriptor.base_height == evidence.from_anchor.height
                && descriptor.height == evidence.anchor.height =>
        {
            HeaderAnchor::Delta(DeltaAnchor {
                from: core(evidence.from_anchor),
                to: core(evidence.anchor),
            })
        }
        kind => {
            return Err(format!(
                "{label}: configured {:?} {}..{} does not match the {kind:?} build evidence {}..{}",
                descriptor.db_type,
                descriptor.base_height,
                descriptor.height,
                evidence.from_anchor.height,
                evidence.anchor.height
            ))
        }
    };
    let schema_version = if evidence.version == pir_db_attest::EVIDENCE_VERSION_V3 {
        3
    } else {
        2
    };
    let mut db = MappedDatabase::direct_oram_only_with_schema(
        descriptor,
        manifest,
        manifest_root,
        evidence.index_bins_per_table as usize,
        evidence.chunk_bins_per_table as usize,
        anchor,
        schema_version,
    )?;
    db.db_proof_v2 = Some(bundle);
    Ok(db)
}

fn main() {
    // `build-direct` runs to completion before any server state exists, so
    // the memory it used is back with the OS when the server starts.
    if std::env::args().nth(1).as_deref() == Some("build-direct") {
        if let Err(error) = bitcoinpir_oram::ctl::run(std::env::args_os()) {
            eprintln!("Error: {error:?}");
            std::process::exit(1);
        }
        return;
    }
    serve();
}

#[tokio::main]
async fn serve() {
    if let Some(text) =
        informational_argument_v1(&std::env::args().collect::<Vec<_>>(), "oram_server", USAGE)
    {
        print!("{text}");
        return;
    }
    let args = parse_args();
    #[cfg(feature = "test-only-unsafe-query-logging")]
    eprintln!(
        "!!! test-only-unsafe-query-logging build: logs expose peer IPs, client IDs, request timing, database/group selections and byte sizes !!!"
    );
    let role_name = match args.role {
        ServerRole::Primary => "primary",
        ServerRole::Secondary => "secondary",
    };
    let Some(config_path) = args.config_path.as_ref() else {
        fatal_cli("oram_server needs --config: each database's proof_v2_dir supplies its geometry");
    };

    // The channel key is generated fresh at every boot and never touches
    // disk; the attestation report binds its public half.
    let channel_keypair = pir_runtime_core::channel::ChannelKeypair::generate();
    let channel_pubkey = channel_keypair.public_bytes();
    let channel_kem_ek = channel_keypair.kem_encapsulation_key_bytes().to_vec();

    println!("=== Direct ORAM Server ({}) ===", role_name);
    println!("  Bind:     {}:{}", args.bind_address, args.port);
    println!("  Config:   {}", config_path.display());
    println!();

    let total_start = Instant::now();

    // ── Load databases ─────────────────────────────────────────────────
    let mut all_databases: Vec<MappedDatabase> = Vec::new();
    let mut db_labels: Vec<(u8, String)> = Vec::new();
    let config = ServerConfig::load(config_path);
    println!(
        "[config] Loaded {} databases from {}",
        config.databases.len(),
        config_path.display()
    );
    for (i, db_cfg) in config.databases.iter().enumerate() {
        let db_type = match db_cfg.db_type.as_str() {
            "delta" => DatabaseType::Delta,
            _ => DatabaseType::Full,
        };
        let descriptor = DatabaseDescriptor {
            name: db_cfg.name.clone(),
            db_type,
            base_height: db_cfg.base_height,
            height: db_cfg.height,
            index_params: INDEX_PARAMS,
            chunk_params: CHUNK_PARAMS,
        };
        let proof_v2_dir = db_cfg.proof_v2_dir.as_ref().unwrap_or_else(|| {
            fatal_cli(format!(
                "database {} ({}) has no proof_v2_dir",
                i, db_cfg.name
            ))
        });
        let mut db = load_oram_only_database_v1(i as u8, proof_v2_dir, descriptor)
            .unwrap_or_else(|error| fatal_cli(error));
        if let Some(proof_dir) = db_cfg.proof_dir.as_ref() {
            db.db_proof = Some(
                load_database_proof_bundle(i as u8, proof_dir).unwrap_or_else(|e| {
                    panic!(
                        "[config] failed to load proof_dir for db {} from {}: {}",
                        db_cfg.name,
                        proof_dir.display(),
                        e
                    )
                }),
            );
            println!(
                "[config] DB proof loaded for db_id={} name={} from {}",
                i,
                db_cfg.name,
                proof_dir.display()
            );
        }
        let type_label = if db_type == DatabaseType::Delta {
            format!("Delta:{}→{}", db_cfg.base_height, db_cfg.height)
        } else {
            format!("Full:{}", db_cfg.height)
        };
        println!(
            "[{}] INDEX bins={}, CHUNK bins={}, dpf_n_index={}, dpf_n_chunk={}",
            type_label,
            db.index.bins_per_table,
            db.chunk.bins_per_table,
            params::compute_dpf_n(db.index.bins_per_table),
            params::compute_dpf_n(db.chunk.bins_per_table)
        );
        db_labels.push((i as u8, db_cfg.name.clone()));
        all_databases.push(db);
    }

    let direct_oram = {
        let trusted_state_dirs: BTreeMap<u8, PathBuf> =
            args.direct_oram_trusted_state_dbs.iter().cloned().collect();
        let mut opened = HashMap::new();
        for (db_id, oram_dir) in &args.direct_oram_dbs {
            let db_id = *db_id;
            let Some((_, db_label)) = db_labels.iter().find(|(id, _)| *id == db_id) else {
                fatal_cli(format!(
                    "Direct ORAM configured for unknown db_id={db_id} (loaded db_ids: {:?})",
                    db_labels.iter().map(|(id, _)| *id).collect::<Vec<_>>()
                ));
            };
            // Unencrypted or unauthenticated pages, or controller state kept
            // with the pages, would let the host learn which blocks a query reads.
            if !args.direct_oram_encrypted || !args.direct_oram_auth_store {
                fatal_cli(format!(
                    "Direct ORAM for db_id={db_id} needs --direct-oram-encrypted and --direct-oram-auth-store"
                ));
            }
            let Some(trusted_state_dir) = trusted_state_dirs.get(&db_id) else {
                fatal_cli(format!(
                    "Direct ORAM for db_id={db_id} needs --direct-oram-trusted-state-db {db_id}=<dir>"
                ));
            };
            println!(
                "  Direct ORAM: enabled for db_id={} name={}, dir={}, trusted_state_dir={}, access_budget={}, drain_per_access={}, cache_levels={}",
                db_id,
                db_label,
                oram_dir.display(),
                trusted_state_dir.display(),
                args.direct_oram_access_budget,
                args.direct_oram_drain_per_access,
                args.direct_oram_cache_levels,
            );
            let tables = DirectOramTables::open_with_trusted_state(
                oram_dir,
                Some(trusted_state_dir),
                args.direct_oram_drain_per_access,
                args.direct_oram_access_budget,
                args.direct_oram_encrypted,
                args.direct_oram_key_hex.as_deref(),
                args.direct_oram_state_key_hex.as_deref(),
                args.direct_oram_cache_levels,
                args.direct_oram_auth_store,
                true,
            )
            .unwrap_or_else(|e| {
                panic!(
                    "failed to open Direct ORAM for db_id={} ({}): {}",
                    db_id, db_label, e
                )
            });
            tables
                .validate_dataset_binding(&all_databases[db_id as usize])
                .unwrap_or_else(|error| {
                    panic!(
                        "failed to bind Direct ORAM to verified DB for db_id={} ({}): {}",
                        db_id, db_label, error
                    )
                });
            opened.insert(db_id, tables);
        }
        if opened.is_empty() {
            println!("  Direct ORAM: disabled (use --direct-oram-db <db_id>=<dir> to enable)");
        }
        opened
    };

    println!();
    println!("Data loaded in {:.2?}", total_start.elapsed());
    println!();

    // ── Channel key, VCEK chain, announcement bundle ────────────────────
    let (state, credit_identity) = front::build_server_state_with_kem(
        &args,
        all_databases,
        channel_pubkey,
        channel_kem_ek,
        true,
    );

    // Credits, access policy, API keys and the gas table.
    let oram_slots: BTreeMap<u8, u64> = direct_oram
        .iter()
        .map(|(db_id, tables)| (*db_id, tables.access_budget as u64))
        .collect();
    let front = Front::new(
        &args,
        state,
        credit_identity,
        channel_keypair,
        &[],
        &oram_slots,
        true,
    )
    .await;

    let server = Arc::new(OramServerData { front, direct_oram });
    front::spawn_meter_reports(Arc::clone(&server));

    serve::serve_connections(&args, role_name.to_string(), server).await;
}

#[cfg(test)]
mod tests;
