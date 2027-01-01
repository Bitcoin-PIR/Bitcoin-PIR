//! The half of a server every binary shares: the databases it attests, the
//! boot-fresh channel key, the access policy with credits and API keys, and
//! the requests no engine owns (info, catalog, proofs, attest, announce,
//! handshake, credits). A binary adds its engines through [`Engines`].

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::Sink;
use pir_credit::gas::OnionGeometry;
use pir_runtime_core::channel::{ChannelKeypair, Session};
use pir_runtime_core::protocol::*;
use pir_runtime_core::table::{DatabaseType, MappedDatabase, ServerState};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroize;

use crate::access_gate::AccessGateV1;
use crate::api_keys::ApiKeysV1;
use crate::cli::{fatal_cli, CliArgs, ServerRole};
use crate::credit_gate::GasBalanceV1;
use crate::credit_issuer::CreditsV1;
use crate::credit_meter::{CreditMeterV1, METER_REPORT_INTERVAL};
use crate::io::*;

/// What every server binary holds, whatever engines it runs.
pub struct Front {
    pub state: ServerState,
    pub role: ServerRole,
    /// Long-lived X25519 keypair for the inner encrypted channel
    /// (cloudflared-blind WSS frames). Generated inside the SEV-SNP
    /// guest at startup; the public half is committed to REPORT_DATA
    /// via `pir_core::attest::build_report_data` (V2). The secret half
    /// is consumed by per-connection handshakes via
    /// `channel_keypair.new_handshake()` in the `REQ_HANDSHAKE` request.
    pub channel_keypair: ChannelKeypair,
    /// Gas table derived from the loaded databases plus the hourly meter
    /// (docs/CREDITS.md). Always present; informational until an issuer is
    /// configured.
    pub credit_meter: CreditMeterV1,
    /// Issuer client (`--credit-issuer-url`); `None` keeps
    /// `REQ_CREDIT_PRESENT` refused. What each backend charges is `access`.
    pub credits: Option<CreditsV1>,
    /// What each backend charges, and the best-effort free lanes
    /// (docs/CREDITS.md "Access policy").
    pub access: AccessGateV1,
    /// Operator-issued API keys (`--api-key-file`); `None` keeps
    /// `REQ_API_KEY` refused (docs/CREDITS.md "API keys").
    pub api_keys: Option<ApiKeysV1>,
    /// Whether this server accepts PIR query opcodes (OnionPIR / Direct ORAM).
    /// Mirrors `CliArgs::serve_queries`.
    pub serve_queries: bool,
    /// Host memory-pressure gate (`--yield-on-memory-pressure`).
    pub memory_pressure: Arc<crate::memory_pressure::MemoryPressureGate>,
    /// Direct ORAM only (the `oram_server` binary): the databases carry no
    /// table data, so every other query request is refused.
    pub oram_only: bool,
    /// When this process finished loading, in Unix seconds by the host's
    /// clock (`started_at_unix` in `GET_INFO_JSON`), so an operator can tell
    /// whether the server restarted. Informational.
    pub started_at_unix: u64,
}

/// One request frame on its connection, as the connection loop hands it to
/// the shared requests and then to the binary's engines.
pub struct Frame<'a, S> {
    /// The request, `payload[0]` being its variant byte.
    pub payload: &'a [u8],
    pub sink: &'a mut S,
    pub channel_session: &'a mut Option<Session>,
    pub request_was_encrypted: bool,
    pub role_name: &'a str,
    pub client_id: u64,
    pub peer: SocketAddr,
    pub gas_balance: &'a mut GasBalanceV1,
    pub client_supports_chunks: bool,
    /// The low-priority pool of the best-effort free lane this frame was
    /// admitted on, if any.
    pub free_pool: Option<Arc<rayon::ThreadPool>>,
}

/// Run a metered frame's heavy work off the async workers. A frame served
/// on a best-effort free lane (docs/CREDITS.md "Access policy") runs it on
/// that lane's small low-priority pool, so its rayon work cannot crowd out
/// paid frames; every other frame runs as before.
///
/// `work` must not wait for another frame: a pool thread waiting for a
/// stolen part of its job runs other queued jobs on top of it, so a job
/// that blocks on the one underneath never returns.
pub fn spawn_heavy<F, R>(
    free_pool: &Option<Arc<rayon::ThreadPool>>,
    work: F,
) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let pool = free_pool.clone();
    tokio::task::spawn_blocking(move || match pool {
        Some(pool) => pool.install(work),
        None => work(),
    })
}

/// What a server binary adds to the shared front.
pub trait Engines: Send + Sync + 'static {
    fn front(&self) -> &Front;

    /// Body of the `GET_INFO_JSON` response.
    fn info_json(&self) -> String;

    /// Engine lines printed with the listener banner at startup.
    fn listening_lines(&self) -> Vec<String>;

    /// Answer a request the shared front does not own. A variant no engine
    /// serves gets an error response.
    fn handle<S>(self: Arc<Self>, frame: Frame<'_, S>) -> impl Future<Output = ()> + Send
    where
        S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send;

    /// Called when a client WebSocket connection terminates.
    fn on_client_disconnect(&self, _client_id: u64) {}

    /// Release reclaimable caches and advise mapped pages cold under memory pressure.
    fn release_memory(&self) {}
}

/// The per-database roots this server attests and announces, in db_id
/// order. An ORAM-only server holds none of the table files its manifests
/// list, so it attests `oram_only_manifest_root` of each manifest root
/// instead of the root itself. A database without a manifest attests zeros.
pub fn attested_manifest_roots(databases: &[MappedDatabase], oram_only: bool) -> Vec<[u8; 32]> {
    databases
        .iter()
        .map(|db| match db.manifest_root {
            Some(root) if oram_only => pir_core::attest::oram_only_manifest_root(&root),
            Some(root) => root,
            None => [0u8; 32],
        })
        .collect()
}

/// Encode a JSON info response as a length-prefixed binary message.
pub fn encode_info_json_response(json: &str, variant: u8) -> Vec<u8> {
    let json_bytes = json.as_bytes();
    // Wire: [4B length LE][1B variant][json bytes]
    let payload_len = 1 + json_bytes.len();
    let mut msg = Vec::with_capacity(4 + payload_len);
    msg.extend_from_slice(&(payload_len as u32).to_le_bytes());
    msg.push(variant);
    msg.extend_from_slice(json_bytes);
    msg
}

impl Front {
    /// Main UTXO database (db_id=0). Always present.
    pub fn main_db(&self) -> &MappedDatabase {
        self.state.get_db(0).expect("main database must be loaded")
    }

    pub fn server_info(&self) -> ServerInfo {
        let db = self.main_db();
        ServerInfo {
            index_bins_per_table: db.index_bins_per_table as u32,
            chunk_bins_per_table: db.chunk_bins_per_table as u32,
            index_k: db.index_k as u8,
            chunk_k: db.chunk_k as u8,
            tag_seed: db.tag_seed,
            index_master_seed: db.index_master_seed,
            chunk_master_seed: db.chunk_master_seed,
            anchor: db.anchor,
        }
    }

    pub fn build_catalog(&self) -> DatabaseCatalog {
        DatabaseCatalog {
            databases: self
                .state
                .databases
                .iter()
                .enumerate()
                .map(|(i, db)| DatabaseCatalogEntry {
                    db_id: i as u8,
                    db_type: match db.descriptor.db_type {
                        DatabaseType::Full => 0,
                        DatabaseType::Delta => 1,
                    },
                    name: db.descriptor.name.clone(),
                    base_height: db.descriptor.base_height,
                    height: db.descriptor.height,
                    index_bins_per_table: db.index_bins_per_table as u32,
                    chunk_bins_per_table: db.chunk_bins_per_table as u32,
                    index_k: db.index_k as u8,
                    chunk_k: db.chunk_k as u8,
                    tag_seed: db.tag_seed,
                    index_master_seed: db.index_master_seed,
                    chunk_master_seed: db.chunk_master_seed,
                    anchor: db.anchor,
                })
                .collect(),
        }
    }

    /// Start of the `GET_INFO_JSON` object: geometry of database 0 and the
    /// role. The caller appends its engines' fields, then
    /// [`Front::info_json_tail`].
    pub fn info_json_head(&self) -> String {
        let db = self.main_db();
        format!(
            r#"{{"index_bins_per_table":{},"chunk_bins_per_table":{},"index_k":{},"chunk_k":{},"tag_seed":"0x{:016x}","role":"{}""#,
            db.index_bins_per_table,
            db.chunk_bins_per_table,
            db.index_k,
            db.chunk_k,
            db.tag_seed,
            match self.role {
                ServerRole::Primary => "primary",
                ServerRole::Secondary => "secondary",
            },
        )
    }

    /// End of the `GET_INFO_JSON` object, closing brace included.
    pub fn info_json_tail(&self) -> String {
        let mut json = String::new();
        // Gas per metered request kind, all public geometry (docs/CREDITS.md),
        // whether this server takes credits, and what each backend charges
        // (the access policy), so a client presents only where presenting
        // buys something. `required` is the legacy flag older clients read:
        // some backend always requires payment.
        json.push_str(&self.credit_meter.info_json_fragment());
        json.push_str(&format!(
            r#","credits":{{"enabled":{},"required":{},"access":{},"free_queue_wait_ms":{}}}"#,
            self.credits.is_some(),
            self.access.policy().any_paid(),
            serde_json::to_string(&self.access.policy().published())
                .expect("the access policy serializes"),
            self.access.queue_wait().as_millis()
        ));
        if self.memory_pressure.is_yielding() {
            json.push_str(r#","accepting_queries":false,"busy_reason":"memory_pressure""#);
        }
        json.push_str(&format!(r#","started_at_unix":{}"#, self.started_at_unix));
        json.push('}');
        json
    }

    /// Credits, access policy, API keys and the gas table, in the order the
    /// startup log prints them.
    pub async fn new(
        args: &CliArgs,
        state: ServerState,
        credit_identity: Option<(ed25519_dalek::SigningKey, pir_identity::IdentityCert)>,
        channel_keypair: ChannelKeypair,
        onion: &[Option<OnionGeometry>],
        oram_slots: &BTreeMap<u8, u64>,
        oram_only: bool,
    ) -> Self {
        // Credits (docs/CREDITS.md): the issuer client and, with
        // --require-credits, the per-connection gas gate. The issuer's published
        // parameters price this server's frames; the built-in set applies when
        // the issuer cannot be reached at startup.
        let credits =
            CreditsV1::from_cli(args, credit_identity).unwrap_or_else(|error| fatal_cli(error));
        let gas_params = match credits.as_ref() {
            Some(credits) => {
                println!("  {}", credits.startup_log_line());
                match credits.issuer.fetch_info().await {
                    Ok(info) => {
                        println!(
                        "  Credits: issuer parameters credit_sat={} gas_per_credit={} base_gas_per_frame={} egress_gas_per_mb={}",
                        info.credit_sat,
                        info.gas_per_credit,
                        info.base_gas_per_frame,
                        info.egress_gas_per_mb
                    );
                        info.gas_params()
                    }
                    Err(error) => {
                        eprintln!(
                        "  Credits: issuer info unavailable ({error}); pricing with the built-in 2026-09 parameters"
                    );
                        pir_credit::GasParams::PRODUCTION_2026_09
                    }
                }
            }
            None => pir_credit::GasParams::PRODUCTION_2026_09,
        };

        // Access policy (docs/CREDITS.md "Access policy"): per backend free,
        // paid, or free on a best-effort lane that paid frames overtake.
        let access = crate::cli::access_policy(args)
            .and_then(|policy| {
                AccessGateV1::new(
                    policy,
                    credits.is_some(),
                    args.free_threads,
                    Duration::from_millis(args.free_queue_wait_ms),
                )
            })
            .unwrap_or_else(|error| fatal_cli(error));
        for line in access.startup_lines() {
            println!("  {line}");
        }

        // Operator-issued API keys (docs/CREDITS.md "API keys").
        let api_keys = args.api_key_file.as_deref().map(|path| {
            let keys = ApiKeysV1::load(path).unwrap_or_else(|error| fatal_cli(error));
            println!(
                "  API keys: {} listed in {}; a connection that presents one is unmetered",
                keys.len(),
                path.display()
            );
            keys
        });

        // Gas table for every loaded database plus the hourly meter
        // (docs/CREDITS.md).
        let credit_meter = CreditMeterV1::from_loaded(gas_params, &state, onion, oram_slots);
        for line in credit_meter.startup_lines() {
            println!("  {line}");
        }

        Self {
            state,
            role: args.role,
            channel_keypair,
            credit_meter,
            credits,
            access,
            api_keys,
            serve_queries: args.serve_queries,
            memory_pressure: crate::memory_pressure::MemoryPressureGate::from_flag(
                args.yield_on_memory_pressure,
            ),
            oram_only,
            started_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
        }
    }
}

/// Poll OS memory pressure when `--yield-on-memory-pressure` is enabled.
pub fn spawn_memory_pressure_monitor<E: Engines>(server: Arc<E>) {
    if !server.front().memory_pressure.is_enabled() {
        return;
    }
    tokio::spawn(async move {
        let probe = crate::memory_pressure::SystemMemoryProbe::new();
        let mut tracker = crate::memory_pressure::PressureTracker::new(
            crate::memory_pressure::DEFAULT_RECOVERY_COOLDOWN,
        );
        let mut tick = tokio::time::interval(crate::memory_pressure::POLL_INTERVAL);
        let gate = Arc::clone(&server.front().memory_pressure);
        loop {
            tick.tick().await;
            let level = probe.sample();
            match tracker.update(level, Instant::now()) {
                crate::memory_pressure::Transition::EnteredYielding => {
                    gate.set_yielding(true);
                    println!(
                        "[memory-pressure] host memory pressure ({level:?}): pausing queries and releasing memory"
                    );
                    server.release_memory();
                    crate::memory_pressure::trim_process_working_set();
                }
                crate::memory_pressure::Transition::ReRelease => {
                    println!(
                        "[memory-pressure] host memory pressure escalated ({level:?}): releasing memory again"
                    );
                    server.release_memory();
                    crate::memory_pressure::trim_process_working_set();
                }
                crate::memory_pressure::Transition::ExitedYielding => {
                    gate.set_yielding(false);
                    println!("[memory-pressure] host memory pressure cleared: resuming queries");
                }
                crate::memory_pressure::Transition::None => {}
            }
        }
    });
}

/// The attestation half of the server state: the VCEK chain and the
/// operator-signed announcement bundle next to the loaded databases. Also
/// returns the identity key and certificate, which sign credit redeem
/// requests.
pub fn build_server_state(
    args: &CliArgs,
    databases: Vec<MappedDatabase>,
    channel_pubkey: [u8; 32],
    oram_only: bool,
) -> (
    ServerState,
    Option<(ed25519_dalek::SigningKey, pir_identity::IdentityCert)>,
) {
    build_server_state_with_kem(args, databases, channel_pubkey, Vec::new(), oram_only)
}

/// Variant of [`build_server_state`] that also records the server's boot-fresh
/// ML-KEM-768 encapsulation key for `REQ_ATTEST_V3`.
pub fn build_server_state_with_kem(
    args: &CliArgs,
    databases: Vec<MappedDatabase>,
    channel_pubkey: [u8; 32],
    server_static_kem_ek: Vec<u8>,
    oram_only: bool,
) -> (
    ServerState,
    Option<(ed25519_dalek::SigningKey, pir_identity::IdentityCert)>,
) {
    // ── Report the boot-fresh channel keypair ───────────────────────────
    // The announcement commits to this public key. The secret never
    // touches disk and remains owned by this process.
    //
    // Why on a non-SEV host (Hetzner) too? The channel layer is hosted
    // identically; only the attestation backing differs. Clients still
    // get an encrypted channel against pir1; they just don't get the
    // chip-signed binding.
    println!(
        "  Channel pubkey: {}",
        channel_pubkey
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    );

    // ── Load AMD VCEK chain (optional) ───────────────────────────────────
    // Operator places ARK + ASK + VCEK PEMs at --vcek-dir; server reads
    // once at startup and ships them in every AttestResult so the
    // browser can chain-validate the SNP report's signature back to
    // AMD's known root without talking to kdsintf.amd.com directly
    // (CORS-blocked from the browser).
    let (ark_pem, ask_pem, vcek_pem) = match args.vcek_dir.as_ref() {
        Some(dir) => match load_vcek_chain(dir) {
            Ok((ark, ask, vcek)) => {
                println!(
                    "  VCEK chain: loaded from {} (ark={}B ask={}B vcek={}B)",
                    dir.display(),
                    ark.len(),
                    ask.len(),
                    vcek.len(),
                );
                (ark, ask, vcek)
            }
            Err(e) => {
                eprintln!(
                    "  VCEK chain: failed to load from {}: {} — AttestResult will ship empty cert fields, browser falls back to V2-binding-only verification",
                    dir.display(),
                    e
                );
                (Vec::new(), Vec::new(), Vec::new())
            }
        },
        None => {
            println!("  VCEK chain: not configured (--vcek-dir unset) — AttestResult ships empty cert fields");
            (Vec::new(), Vec::new(), Vec::new())
        }
    };

    // ── Build the operator-signed announcement bundle, if configured ─
    // [HUMAN-decided 2026-05-21] When either file is missing or the
    // cert / key disagree, log a warning and serve without announce
    // (REQ_ANNOUNCE returns RESP_ERROR). Existing attest / handshake
    // / query paths are unaffected.
    // The identity key and certificate also sign credit redeem requests
    // (docs/CREDITS.md); keep a copy before the announcement consumes them.
    let mut credit_identity: Option<(ed25519_dalek::SigningKey, pir_identity::IdentityCert)> = None;
    let announcement_bundle: Option<Vec<u8>> = {
        match (
            args.identity_key_path.as_ref(),
            args.identity_cert_path.as_ref(),
            args.identity_server_id.as_deref(),
        ) {
            (Some(key_path), Some(cert_path), Some(server_id)) => {
                let identity_key = read_exact_secret_v1::<32>(key_path, "identity signing key")
                    .map(|mut seed| {
                        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
                        seed.zeroize();
                        key
                    });
                match identity_key.and_then(|sk| {
                    pir_runtime_core::identity::load_identity_cert(cert_path)
                        .map(|cert| (sk, cert))
                        .map_err(|error| error.to_string())
                }) {
                    Ok((sk, cert)) => {
                        credit_identity = Some((sk.clone(), cert.clone()));
                        // Manifest roots in db_id order — same as the V2
                        // attest layout, so the bundle and the SEV report
                        // commit to the same set.
                        let manifest_roots = attested_manifest_roots(&databases, oram_only);
                        let binary_sha256 = pir_runtime_core::attest::self_exe_sha256();
                        let git_rev = pir_runtime_core::attest::GIT_REV;
                        let issued_at = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        match pir_runtime_core::identity::build_announcement_bundle(
                            &sk,
                            cert,
                            server_id,
                            channel_pubkey,
                            binary_sha256,
                            git_rev,
                            manifest_roots,
                            issued_at,
                        ) {
                            Ok(id) => {
                                let id_short: String = id.cert.identity_pubkey[..8]
                                    .iter()
                                    .map(|b| format!("{:02x}", b))
                                    .collect();
                                println!(
                                "  Identity announce: enabled (server_id={}, identity_pub={}…, issued_at={})",
                                server_id, id_short, issued_at
                            );
                                Some(id.encoded_bundle)
                            }
                            Err(e) => {
                                eprintln!(
                                "  Identity announce: DISABLED — failed to build bundle: {}. REQ_ANNOUNCE will return RESP_ERROR; attest/handshake/queries still serve normally.",
                                e
                            );
                                None
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                        "  Identity announce: DISABLED — {}. REQ_ANNOUNCE will return RESP_ERROR; attest/handshake/queries still serve normally.",
                        e
                    );
                        None
                    }
                }
            }
            (None, None, None) => {
                println!(
                "  Identity announce: not configured (--identity-key-path / --identity-cert-path / --identity-server-id unset)"
            );
                None
            }
            _ => {
                eprintln!(
                "  Identity announce: DISABLED — all three of --identity-key-path, --identity-cert-path, --identity-server-id must be set together (or none of them)."
            );
                None
            }
        }
    };

    let state = ServerState {
        databases,
        server_static_pub: channel_pubkey,
        server_static_kem_ek,
        ark_pem,
        ask_pem,
        vcek_pem,
        announcement_bundle,
    };
    (state, credit_identity)
}

/// Background task: the hourly gas/CPU meter report (docs/CREDITS.md),
/// aggregates per opcode and database only.
pub fn spawn_meter_reports<E: Engines>(server: Arc<E>) {
    {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                if let Some(lines) = server.front().credit_meter.due_lines(Instant::now()) {
                    for line in lines {
                        println!("{line}");
                    }
                }
                if let Some(lines) = server
                    .front()
                    .access
                    .due_lines(Instant::now(), METER_REPORT_INTERVAL)
                {
                    for line in lines {
                        println!("{line}");
                    }
                }
            }
        });
    }
}

/// The requests every binary answers the same way. Returns the frame when
/// its variant belongs to an engine.
pub async fn handle_shared<'a, E, S>(server: &Arc<E>, frame: Frame<'a, S>) -> Option<Frame<'a, S>>
where
    E: Engines,
    S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin + Send,
{
    let front = server.front();
    let variant = frame.payload[0];
    if !matches!(
        variant,
        REQ_PING
            | REQ_GET_INFO
            | 0x03
            | REQ_GET_DB_CATALOG_V2
            | REQ_GET_DB_PROOF_V2
            | REQ_CREDIT_PRESENT
            | REQ_API_KEY
            | REQ_ATTEST
            | REQ_ATTEST_V3
            | REQ_ANNOUNCE
            | REQ_HANDSHAKE
            | REQ_HANDSHAKE_V2
    ) {
        return Some(frame);
    }
    let Frame {
        payload,
        sink,
        channel_session,
        request_was_encrypted,
        peer,
        gas_balance,
        ..
    } = frame;
    let body = &payload[1..];
    match variant {
        // ── Shared: info / ping ──────────────────────────────
        REQ_PING => {
            let _ = send_resp(sink, channel_session.as_mut(), Response::Pong.encode()).await;
        }
        REQ_GET_INFO => {
            let _ = send_resp(sink, channel_session.as_mut(), Response::Info(front.server_info()).encode()).await;
        }
        0x03 /* REQ_GET_INFO_JSON */ => {
            let _ = send_resp(sink, channel_session.as_mut(), encode_info_json_response(&server.info_json(), 0x03)).await;
        }
        REQ_GET_DB_CATALOG_V2 => {
            let _ = send_resp(sink, channel_session.as_mut(), Response::DbCatalogV2(front.build_catalog()).encode()).await;
        }
        REQ_GET_DB_PROOF_V2 => {
            if body.len() != 1 {
                let resp = Response::Error(
                    "malformed REQ_GET_DB_PROOF_V2: expected one db_id byte".into(),
                );
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
                return None;
            }
            let db_id = body[0];
            let resp = match front
                .state
                .get_db(db_id)
                .and_then(|db| db.db_proof_v2.as_ref())
            {
                Some(bundle) => Response::DbProofV2(bundle.clone()),
                None => Response::Error(format!(
                    "db proof v2 not configured for db_id {}",
                    db_id
                )),
            };
            let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        }
        REQ_CREDIT_PRESENT => {
            // Wire format: [1B variant=0x12][kind][len u32][payload]
            // (docs/CREDITS.md). Bearer material: encrypted channel only.
            let resp = if !request_was_encrypted {
                Response::Error(
                    "REQ_CREDIT_PRESENT must be sent inside the encrypted channel".into(),
                )
            } else {
                match Request::decode(payload) {
                    Ok(Request::CreditPresent { kind, payload: presented }) => {
                        match front.credits.as_ref() {
                            None => Response::Error(
                                "credits not enabled on this server (no issuer configured)".into(),
                            ),
                            Some(credits) => {
                                match crate::credit_issuer::validate_presentation(kind, &presented) {
                                    Err(message) => {
                                        gas_balance.note_presentation_failure();
                                        Response::Error(message)
                                    }
                                    Ok(()) => match credits.issuer.redeem(&[(kind, presented)]).await {
                                        Ok(answer) => {
                                            let balance = gas_balance.top_up(answer.gas_added);
                                            Response::CreditOk {
                                                gas_added: answer.gas_added,
                                                gas_balance: balance,
                                            }
                                        }
                                        Err(message) => {
                                            gas_balance.note_presentation_failure();
                                            Response::Error(message)
                                        }
                                    },
                                }
                            }
                        }
                    }
                    Ok(_) => Response::Error("malformed REQ_CREDIT_PRESENT".into()),
                    Err(error) => {
                        Response::Error(format!("malformed REQ_CREDIT_PRESENT: {error}"))
                    }
                }
            };
            let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        }
        REQ_API_KEY => {
            // Bearer material: encrypted channel only
            // (docs/CREDITS.md "API keys"). A rejected key counts
            // as a rejected presentation.
            let resp = if !request_was_encrypted {
                Response::Error(
                    "REQ_API_KEY must be sent inside the encrypted channel".into(),
                )
            } else {
                match (front.api_keys.as_ref(), Request::decode(payload)) {
                    (None, _) => Response::Error(
                        "API keys are not enabled on this server (no --api-key-file)".into(),
                    ),
                    (Some(keys), Ok(Request::ApiKey { key })) => match keys.label(&key) {
                        Some(label) => {
                            gas_balance.accept_api_key(label);
                            Response::ApiKeyOk
                        }
                        None => {
                            gas_balance.note_presentation_failure();
                            Response::Error("unknown API key".into())
                        }
                    },
                    (Some(_), Ok(_)) => Response::Error("malformed REQ_API_KEY".into()),
                    (Some(_), Err(error)) => {
                        Response::Error(format!("malformed REQ_API_KEY: {error}"))
                    }
                }
            };
            let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        }
        REQ_ATTEST => {
            if let Ok(Request::Attest { nonce }) = Request::decode(payload) {
                let s = Arc::clone(server);
                let resp = tokio::task::spawn_blocking(move || {
                    use pir_runtime_core::attest;
                    let manifest_roots =
                        attested_manifest_roots(&s.front().state.databases, s.front().oram_only);
                    let binary_sha256 = attest::self_exe_sha256();
                    let server_static_pub = s.front().state.server_static_pub;
                    let git_rev = attest::GIT_REV;
                    let report_data = attest::build_report_data(
                        nonce,
                        &manifest_roots,
                        binary_sha256,
                        server_static_pub,
                        git_rev,
                    );
                    let sev_snp_report = attest::fetch_report(report_data)
                        .ok().flatten().unwrap_or_default();
                    Response::Attest(pir_runtime_core::protocol::AttestResult {
                        sev_snp_report,
                        manifest_roots,
                        binary_sha256,
                        server_static_pub,
                        git_rev: git_rev.to_string(),
                        ark_pem: s.front().state.ark_pem.clone(),
                        ask_pem: s.front().state.ask_pem.clone(),
                        vcek_pem: s.front().state.vcek_pem.clone(),
                    })
                }).await.unwrap();
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            }
        }
        REQ_ATTEST_V3 => {
            if let Ok(Request::AttestV3 { nonce }) = Request::decode(payload) {
                let resp = if front.state.server_static_kem_ek.len()
                    != pir_runtime_core::channel::MLKEM768_EK_LEN
                {
                    Response::Error("hybrid attestation is not configured on this server".into())
                } else {
                    let s = Arc::clone(server);
                    tokio::task::spawn_blocking(move || {
                        use pir_runtime_core::attest;
                        let state = &s.front().state;
                        let manifest_roots =
                            attested_manifest_roots(&state.databases, s.front().oram_only);
                        let binary_sha256 = attest::self_exe_sha256();
                        let server_static_pub = state.server_static_pub;
                        let kem_ek: [u8; pir_runtime_core::channel::MLKEM768_EK_LEN] = state
                            .server_static_kem_ek
                            .as_slice()
                            .try_into()
                            .expect("checked length above");
                        let git_rev = attest::GIT_REV;
                        let report_data = attest::build_report_data_v3(
                            nonce,
                            &manifest_roots,
                            binary_sha256,
                            server_static_pub,
                            &kem_ek,
                            git_rev,
                        );
                        let sev_snp_report = attest::fetch_report(report_data)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        Response::AttestV3(pir_runtime_core::protocol::AttestV3Result {
                            sev_snp_report,
                            manifest_roots,
                            binary_sha256,
                            server_static_pub,
                            server_static_kem_ek: Box::new(kem_ek),
                            git_rev: git_rev.to_string(),
                            ark_pem: state.ark_pem.clone(),
                            ask_pem: state.ask_pem.clone(),
                            vcek_pem: state.vcek_pem.clone(),
                        })
                    })
                    .await
                    .unwrap()
                };
                let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
            } else {
                let err = Response::Error(
                    "malformed REQ_ATTEST_V3 (expected nonce:32)".into(),
                );
                let _ = send_resp(sink, channel_session.as_mut(), err.encode()).await;
            }
        }
        REQ_ANNOUNCE => {
            // Operator-signed identity bundle, built at startup
            // into `ServerState.announcement_bundle` when the
            // --identity-* flags are set. `None` means the server
            // lacks an identity key / operator cert.
            let resp = build_announce_response(&front.state.announcement_bundle);
            let _ = send_resp(sink, channel_session.as_mut(), resp.encode()).await;
        }
        REQ_HANDSHAKE | REQ_HANDSHAKE_V2 => {
            // Encrypted-channel handshake. The reply MUST go out
            // in cleartext — the client doesn't have the session
            // key until it processes RESP_HANDSHAKE / RESP_HANDSHAKE_V2.
            if channel_session.is_some() {
                let err = Response::Error(
                    "secure channel is already established on this connection".into(),
                );
                let _ = send_resp(
                    sink,
                    channel_session.as_mut(),
                    err.encode(),
                )
                .await;
                return None;
            }
            match Request::decode(payload) {
                Ok(Request::Handshake { client_eph_pub, nonce }) => {
                    let server_hs = front.channel_keypair.new_handshake();
                    let server_eph_pub = server_hs.server_eph_pub();
                    let new_session = server_hs.complete_handshake(&client_eph_pub, &nonce);
                    let resp = Response::Handshake(
                        pir_runtime_core::protocol::HandshakeResult { server_eph_pub },
                    );
                    if let Err(error) = send_resp(sink, None, resp.encode()).await {
                        unsafe_debug_log!("[{}] handshake response send failed: {}", peer, error);
                        return None;
                    }
                    *channel_session = Some(new_session);
                }
                Ok(Request::HandshakeV2 {
                    client_eph_pub,
                    client_eph_kem_ek,
                    ct_static,
                    nonce,
                }) => {
                    let server_hs = front.channel_keypair.new_handshake_v2();
                    match server_hs.complete_handshake(
                        &client_eph_pub,
                        &client_eph_kem_ek,
                        &ct_static,
                        &nonce,
                    ) {
                        Ok((server_eph_pub, ct_eph, new_session)) => {
                            let resp = Response::HandshakeV2(
                                pir_runtime_core::protocol::HandshakeV2Result {
                                    server_eph_pub,
                                    ct_eph: Box::new(ct_eph),
                                },
                            );
                            if let Err(error) = send_resp(sink, None, resp.encode()).await {
                                unsafe_debug_log!(
                                    "[{}] handshake v2 response send failed: {}",
                                    peer,
                                    error
                                );
                                return None;
                            }
                            *channel_session = Some(new_session);
                        }
                        Err(err) => {
                            let resp = Response::Error(format!("handshake v2 failed: {err}"));
                            let _ = send_resp(sink, None, resp.encode()).await;
                        }
                    }
                }
                _ => {
                    let err = Response::Error(
                        "malformed handshake request".into(),
                    );
                    let _ = send_resp(sink, channel_session.as_mut(), err.encode()).await;
                }
            }
        }
        _ => unreachable!("checked above"),
    }
    None
}
