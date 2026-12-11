//! Unified PIR WebSocket server: DPF, OnionPIR and HarmonyPIR from one
//! process. `--serve-hints` / `--serve-queries` pick the request
//! set; `--role primary` also loads OnionPIR.
//!
//! Usage: `unified_server --help` prints the flag reference (`USAGE_V1`);
//! `unified_server --version` prints the crate version, git revision, and
//! binary sha256. Production flags come from the reviewed run scripts.

mod dispatch;
mod harmony_hints;
mod onion;
mod scan_batch;
mod state;
mod table_access;

// The connection loop, access policy, credits and shared requests live in
// pir-server-common; re-exported so `crate::io::…` and friends resolve.
#[allow(unused_imports)]
pub(crate) use pir_server_common::{
    access_gate, api_keys, cli, credit_gate, credit_issuer, credit_meter, front, io, serve,
};

pub(crate) use cli::*;
#[allow(unused_imports)]
pub(crate) use harmony_hints::*;
pub(crate) use io::*;
#[allow(unused_imports)]
pub(crate) use onion::*;
pub(crate) use pir_server_common::unsafe_debug_log;
pub(crate) use state::*;
#[allow(unused_imports)]
pub(crate) use table_access::*;

use runtime::config::ServerConfig;
use runtime::db_proof::load_database_proof_bundle;
use runtime::hint_pool;
use runtime::table::{DatabaseDescriptor, DatabaseType, MappedDatabase};

use pir_core::params::{self, CHUNK_PARAMS, INDEX_PARAMS};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Flag reference printed by `--help`. Production values come from the
/// reviewed run scripts and unit files, never from this text.
pub(crate) const USAGE_V1: &str = "\
unified_server - BitcoinPIR unified PIR server (DPF, OnionPIR, HarmonyPIR)

usage: unified_server [FLAGS]           production flags come from the reviewed run
                                        scripts and unit files (docs/PRODUCTION_OPERATIONS.md)
       unified_server --help | -h       print this text and exit
       unified_server --version | -V    print crate version, git revision, binary sha256

listener:      --bind-address ADDR  --port N  --role primary|secondary  --serve-hints
               --serve-queries  --max-connections N  --connection-idle-timeout-ms MS
               --websocket-handshake-timeout-ms MS
databases:     --config databases.toml | --data-dir DIR
onionpir:      --onion-derived-dir DIR  (tables onion_prepare derived from the --data-dir
               database; default DIR.onion-derived; with --config: onion_derived_dir per
               database)  --onion-skip-table-hashes
attestation:   --vcek-dir DIR  --identity-key-path FILE  --identity-cert-path FILE
               --identity-server-id ID
credits:       --credit-issuer-url URL  --credit-issuer-pubkey FILE  --credit-server-id ID
               --require-credits
access:        --access BACKEND=free|paid|best-effort[:N[:GAS_PER_HOUR]]  (BACKEND: dpf harmony
               onion; repeatable)  --free-threads N  --free-queue-wait-ms MS
               --api-key-file FILE  (`SHA256HEX LABEL` per line; listed keys are unmetered)
hint pool:     --pool-size N  --pool-dir DIR
";

/// `--help` / `--version` as the only argument: the text to print.
pub(crate) fn informational(args: &[String]) -> Option<String> {
    informational_argument_v1(args, "unified_server", USAGE_V1)
}

// ─── Main ───────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    if let Some(text) = informational(&std::env::args().collect::<Vec<_>>()) {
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

    // The channel key is generated fresh at every boot and never touches
    // disk; the attestation report binds its public half.
    let channel_keypair = pir_runtime_core::channel::ChannelKeypair::generate();
    let channel_pubkey = channel_keypair.public_bytes();
    let channel_kem_ek = channel_keypair.kem_encapsulation_key_bytes().to_vec();

    println!("=== Unified PIR Server ({}) ===", role_name);
    println!("  Bind:     {}:{}", args.bind_address, args.port);
    println!(
        "  Mode:     hints={}, queries={}",
        if args.serve_hints { "yes" } else { "no" },
        if args.serve_queries { "yes" } else { "no" },
    );
    if let Some(ref config_path) = args.config_path {
        println!("  Config:   {}", config_path.display());
    } else {
        println!("  Data dir: {}", args.data_dir.display());
    }
    println!();

    let total_start = Instant::now();

    // ── Load databases ─────────────────────────────────────────────────
    let mut all_databases: Vec<MappedDatabase> = Vec::new();
    // Per-DB directories for OnionPIR loading: (db_id, label, database
    // directory, directory of its derived OnionPIR tables). Populated
    // alongside `all_databases` so OnionPIR setup can iterate over every
    // loaded DB and look for its OnionPIR files.
    let mut db_paths: Vec<(u8, String, PathBuf, PathBuf)> = Vec::new();

    if let Some(ref config_path) = args.config_path {
        if args.onion_derived_dir.is_some() {
            fatal_cli("--onion-derived-dir cannot be used with --config; set onion_derived_dir per [[database]] entry");
        }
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
            let db_path = config.db_path(i);
            let descriptor = DatabaseDescriptor {
                name: db_cfg.name.clone(),
                db_type,
                base_height: db_cfg.base_height,
                height: db_cfg.height,
                index_params: INDEX_PARAMS,
                chunk_params: CHUNK_PARAMS,
            };
            let mut db = load_runtime_database_v1(&db_path, descriptor);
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
            if let Some(proof_dir) = db_cfg.proof_v2_dir.as_ref() {
                db.db_proof_v2 = Some(
                    load_database_proof_bundle(i as u8, proof_dir).unwrap_or_else(|e| {
                        panic!(
                            "[config] failed to load proof_v2_dir for db {} from {}: {}",
                            db_cfg.name,
                            proof_dir.display(),
                            e
                        )
                    }),
                );
                println!(
                    "[config] DB proof v2 loaded for db_id={} name={} from {}",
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
            db_paths.push((
                i as u8,
                db_cfg.name.clone(),
                db_path,
                config.onion_derived_dir(i),
            ));
            all_databases.push(db);
        }
    } else {
        let main_db = load_runtime_database_v1(
            &args.data_dir,
            DatabaseDescriptor {
                name: "main".to_string(),
                db_type: DatabaseType::Full,
                base_height: 0,
                height: 0,
                index_params: INDEX_PARAMS,
                chunk_params: CHUNK_PARAMS,
            },
        );
        let derived_dir = args.onion_derived_dir.clone().unwrap_or_else(|| {
            pir_runtime_core::onion_derived::default_derived_dir(&args.data_dir)
        });
        db_paths.push((0u8, "main".to_string(), args.data_dir.clone(), derived_dir));
        all_databases.push(main_db);
    }

    if !args.direct_oram_dbs.is_empty() || !args.direct_oram_trusted_state_dbs.is_empty() {
        fatal_cli("Direct ORAM is served by the oram_server binary, not unified_server");
    }

    let (onionpir_txs, onionpir_infos, onionpir_merkle_per_db) =
        crate::onion::setup_onionpir_workers(&args, &db_paths, &all_databases);

    // ── Build server state ──────────────────────────────────────────────
    // (OnionPIR per-bin Merkle info was built per-DB inside the loading
    // loop above; it's stored in `onionpir_merkle_per_db`.)

    println!();
    println!("Data loaded in {:.2?}", total_start.elapsed());
    println!();

    // ── Channel key, VCEK chain, announcement bundle ────────────────────
    let (state, credit_identity) = front::build_server_state_with_kem(
        &args,
        all_databases,
        channel_pubkey,
        channel_kem_ek,
        false,
    );

    // ── Initialize the HarmonyPIR V2 hint pool for database 0 (if enabled) ──
    let mut hint_pools = BTreeMap::new();
    if args.pool_size > 0 {
        let pool_config = hint_pool::HintPoolConfig {
            pool_size: args.pool_size,
            // Advertise exactly the backend compiled into this runtime:
            // FastPRP with the feature, HMR12 otherwise.
            prp_backend: hint_pool::default_prp_backend(),
            pool_dir: args.pool_dir.clone(),
        };
        let backend_name = match pool_config.prp_backend {
            harmonypir::remote::PRP_HMR12 => "HMR12",
            harmonypir::remote::PRP_FASTPRP => "FastPRP",
            harmonypir::remote::PRP_HMR12_256 => "HMR12-AES256",
            harmonypir::remote::PRP_FASTPRP_256 => "FastPRP-AES256",
            _ => "unknown",
        };
        println!(
            "  HarmonyPIR V2 hint pool: db_id=0, size={}, backend={}, dir={}",
            pool_config.pool_size,
            backend_name,
            pool_config
                .pool_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "memory-only".into())
        );
        let pool = hint_pool::HintPool::new(pool_config, 0, &state.databases[0])
            .unwrap_or_else(|e| panic!("HarmonyPIR hint pool init failed: {e}"));
        hint_pools.insert(0u8, pool);
    } else {
        println!("  HarmonyPIR V2 hint pool: disabled (use --pool-size to enable)");
    }

    // Credits, access policy, API keys and the gas table.
    let front = {
        let onion: Vec<_> = onionpir_infos
            .iter()
            .map(|info| info.as_ref().map(OnionPirInfo::geometry))
            .collect();
        front::Front::new(
            &args,
            state,
            credit_identity,
            channel_keypair,
            &onion,
            &BTreeMap::new(),
            false,
        )
        .await
    };

    let server = Arc::new(UnifiedServerData {
        front,
        onionpir_txs,
        onionpir_infos,
        onionpir_merkle: onionpir_merkle_per_db,
        hint_pools,
        v2_half_pending: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        dpf_scans: Default::default(),
    });
    // Background task: garbage-collect V2-half pending entries whose
    // matching second half never arrived. Runs every 10 s; entries
    // older than `V2_HALF_PENDING_TTL_SECS` are evicted (their pool
    // entry is dropped — the pool generator will refill).
    {
        let pending = Arc::clone(&server.v2_half_pending);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;
                let cutoff =
                    Instant::now().checked_sub(Duration::from_secs(V2_HALF_PENDING_TTL_SECS));
                let Some(cutoff) = cutoff else { continue };
                let mut map = pending.lock().await;
                let before = map.len();
                map.retain(|_token, pend| pend.created_at >= cutoff);
                let evicted = before.saturating_sub(map.len());
                if evicted > 0 {
                    unsafe_debug_log!(
                        "[v2-half-pending] evicted {} stale entr(ies), {} remaining",
                        evicted,
                        map.len()
                    );
                }
            }
        });
    }

    front::spawn_meter_reports(Arc::clone(&server));

    serve::serve_connections(&args, role_name.to_string(), server).await;
}

#[cfg(test)]
mod tests;
