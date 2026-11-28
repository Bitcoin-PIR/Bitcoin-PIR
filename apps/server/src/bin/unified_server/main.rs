//! Unified PIR WebSocket server: DPF, OnionPIR, HarmonyPIR and Direct ORAM
//! from one process. `--serve-hints` / `--serve-queries` pick the request
//! set; `--role primary` also loads OnionPIR.
//!
//! Usage: `unified_server --help` prints the flag reference (`cli::USAGE_V1`);
//! `unified_server --version` prints the crate version, git revision, and
//! binary sha256. Production flags come from the reviewed run scripts.

mod dispatch;
mod harmony_hints;
mod logging;
mod onion;
mod oram;
mod scan_batch;
mod state;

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
pub(crate) use logging::*;
#[allow(unused_imports)]
pub(crate) use onion::*;
#[allow(unused_imports)]
pub(crate) use oram::*;
pub(crate) use state::*;

use runtime::config::ServerConfig;
use runtime::db_proof::load_database_proof_bundle;
use runtime::hint_pool;
use runtime::table::{DatabaseDescriptor, DatabaseType, MappedDatabase};

use pir_core::params::{self, CHUNK_PARAMS, INDEX_PARAMS};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `--oram-only` answers Direct ORAM and nothing else that would read table
/// files the host does not hold.
fn validate_oram_only_cli_v1(args: &CliArgs) -> Result<(), String> {
    if !cfg!(feature = "cuckoo-oram") {
        return Err("--oram-only needs a build with --features cuckoo-oram".into());
    }
    if args.config_path.is_none() {
        return Err(
            "--oram-only needs --config: each database's proof_v2_dir supplies its geometry".into(),
        );
    }
    Ok(())
}

// ─── Main ───────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    if let Some(text) = informational_argument_v1(&std::env::args().collect::<Vec<_>>()) {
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

    if args.oram_only {
        validate_oram_only_cli_v1(&args).unwrap_or_else(|error| fatal_cli(error));
    }

    // The channel key is generated fresh at every boot and never touches
    // disk; the attestation report binds its public half.
    let channel_keypair = pir_runtime_core::channel::ChannelKeypair::generate();
    let channel_pubkey = channel_keypair.public_bytes();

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
    // Per-DB source directories for OnionPIR loading (db_id, label, path).
    // Populated alongside `all_databases` so OnionPIR setup can iterate over
    // every loaded DB and look for its OnionPIR files.
    let mut db_paths: Vec<(u8, String, PathBuf)> = Vec::new();

    if let Some(ref config_path) = args.config_path {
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
            let mut db = if args.oram_only {
                let proof_v2_dir = db_cfg.proof_v2_dir.as_ref().unwrap_or_else(|| {
                    fatal_cli(format!(
                        "--oram-only: database {} ({}) has no proof_v2_dir",
                        i, db_cfg.name
                    ))
                });
                io::load_oram_only_database_v1(i as u8, proof_v2_dir, descriptor)
                    .unwrap_or_else(|error| fatal_cli(error))
            } else {
                load_runtime_database_v1(&db_path, descriptor)
            };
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
            if let Some(proof_dir) = db_cfg.proof_v2_dir.as_ref().filter(|_| !args.oram_only) {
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
            db_paths.push((i as u8, db_cfg.name.clone(), db_path));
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
        db_paths.push((0u8, "main".to_string(), args.data_dir.clone()));
        all_databases.push(main_db);
    }

    #[cfg(not(feature = "cuckoo-oram"))]
    {
        let _ = (
            args.direct_oram_drain_per_access,
            args.direct_oram_access_budget,
            args.direct_oram_encrypted,
            args.direct_oram_key_hex.as_ref(),
            args.direct_oram_state_key_hex.as_ref(),
            args.direct_oram_cache_levels,
            args.direct_oram_auth_store,
            args.direct_oram_trusted_state_dbs.as_slice(),
        );
        if !args.direct_oram_dbs.is_empty() || !args.direct_oram_trusted_state_dbs.is_empty() {
            eprintln!(
                "ERROR: Direct ORAM flags require building unified_server with --features cuckoo-oram"
            );
            std::process::exit(2);
        }
    }

    #[cfg(feature = "cuckoo-oram")]
    let direct_oram = {
        let trusted_state_dirs: BTreeMap<u8, PathBuf> =
            args.direct_oram_trusted_state_dbs.iter().cloned().collect();
        let mut opened = HashMap::new();
        for (db_id, oram_dir) in &args.direct_oram_dbs {
            let db_id = *db_id;
            let Some((_, db_label, _)) = db_paths.iter().find(|(id, _, _)| *id == db_id) else {
                fatal_cli(format!(
                    "Direct ORAM configured for unknown db_id={db_id} (loaded db_ids: {:?})",
                    db_paths.iter().map(|(id, _, _)| *id).collect::<Vec<_>>()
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

    let (onionpir_txs, onionpir_infos, onionpir_merkle_per_db) =
        crate::onion::setup_onionpir_workers(&args, &db_paths);

    // ── Build server state ──────────────────────────────────────────────
    // (OnionPIR per-bin Merkle info was built per-DB inside the loading
    // loop above; it's stored in `onionpir_merkle_per_db`.)

    println!();
    println!("Data loaded in {:.2?}", total_start.elapsed());
    println!();

    // ── Channel key, VCEK chain, announcement bundle ────────────────────
    let (state, credit_identity) =
        front::build_server_state(&args, all_databases, channel_pubkey, args.oram_only);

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
        #[cfg(feature = "cuckoo-oram")]
        let oram_slots: BTreeMap<u8, u64> = direct_oram
            .iter()
            .map(|(db_id, tables)| (*db_id, tables.access_budget as u64))
            .collect();
        #[cfg(not(feature = "cuckoo-oram"))]
        let oram_slots: BTreeMap<u8, u64> = BTreeMap::new();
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
            &oram_slots,
            args.oram_only,
        )
        .await
    };

    let server = Arc::new(UnifiedServerData {
        front,
        onionpir_txs,
        onionpir_infos,
        onionpir_merkle: onionpir_merkle_per_db,
        hint_pools,
        #[cfg(feature = "cuckoo-oram")]
        direct_oram,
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
