//! Local smoke client for the TEE ORAM backend.
//!
//! Usage:
//!   cargo run -p pir-sdk-client --example oram_local_smoke -- \
//!     --server ws://127.0.0.1:18091 \
//!     4242424242424242424242424242424242424242
//!
//! A script key is 40 hex characters (HASH160, a DB V2 database) or 64 (SHA-256,
//! a DB V3 one). Without a key the lookup is for an absent key of the
//! database's own schema.

use pir_sdk_client::{DbSchema, OramClient, PirError, ScriptKey};

struct Args {
    server: String,
    db_id: u8,
    script_keys: Vec<ScriptKey>,
    expect_cleartext_reject: bool,
    padded_slots: Option<usize>,
}

fn parse_args() -> Result<Args, String> {
    let mut server = "ws://127.0.0.1:18091".to_string();
    let mut db_id = 0u8;
    let mut script_keys = Vec::new();
    let mut expect_cleartext_reject = false;
    let mut padded_slots = None;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--server" | "-s" => {
                server = args
                    .next()
                    .ok_or_else(|| "--server requires a URL".to_string())?;
            }
            "--db-id" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--db-id requires a number".to_string())?;
                db_id = raw
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --db-id `{raw}`: {e}"))?;
            }
            "--expect-cleartext-reject" => {
                expect_cleartext_reject = true;
            }
            "--padded-slots" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--padded-slots requires a number".to_string())?;
                padded_slots = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --padded-slots `{raw}`: {e}"))?,
                );
            }
            "--help" | "-h" => {
                println!(
                    "Usage: oram_local_smoke [--server <url>] [--db-id <n>] [--expect-cleartext-reject] [--padded-slots <n>] <script_key_hex>..."
                );
                std::process::exit(0);
            }
            value if !value.starts_with('-') => {
                script_keys.push(parse_script_key(value)?);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(Args {
        server,
        db_id,
        script_keys,
        expect_cleartext_reject,
        padded_slots,
    })
}

fn parse_script_key(value: &str) -> Result<ScriptKey, String> {
    let bytes = hex::decode(value).map_err(|e| format!("invalid script key hex `{value}`: {e}"))?;
    if let Ok(hash) = <[u8; 20]>::try_from(bytes.as_slice()) {
        return Ok(ScriptKey::Hash160(hash));
    }
    <[u8; 32]>::try_from(bytes.as_slice())
        .map(ScriptKey::Sha256)
        .map_err(|_| {
            format!(
                "script key `{value}` decoded to {} bytes, expected 20 or 32",
                bytes.len()
            )
        })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let Args {
        server,
        db_id,
        mut script_keys,
        expect_cleartext_reject,
        padded_slots,
    } = parse_args()?;

    println!("server={server}");
    println!("db_id={db_id}");
    println!("query_count={}", script_keys.len().max(1));
    if let Some(padded_slots) = padded_slots {
        println!("padded_slots={padded_slots}");
    }

    let mut client = OramClient::new(&server);
    client.connect().await?;
    let catalog = client.fetch_catalog().await?;
    println!("catalog_databases={}", catalog.databases.len());
    for db in &catalog.databases {
        println!(
            "catalog db_id={} name={} height={} index_bins={} chunk_bins={} index_k={} chunk_k={}",
            db.db_id, db.name, db.height, db.index_bins, db.chunk_bins, db.index_k, db.chunk_k
        );
    }
    if script_keys.is_empty() {
        let schema = catalog
            .get(db_id)
            .ok_or_else(|| format!("db_id {db_id} is not in the catalog"))?
            .schema;
        script_keys.push(match schema {
            DbSchema::V2 => ScriptKey::Hash160([0x42; 20]),
            DbSchema::V3 => ScriptKey::Sha256([0x42; 32]),
        });
    }

    if expect_cleartext_reject {
        match client.lookup_raw_keys(&script_keys, db_id).await {
            Err(PirError::ServerError(msg)) if msg.contains("encrypted channel") => {
                println!("cleartext_reject=ok");
                client.disconnect().await?;
                return Ok(());
            }
            other => {
                return Err(format!(
                    "expected encrypted-channel ServerError for cleartext ORAM lookup, got {other:?}"
                )
                .into());
            }
        }
    }

    let mut eph_seed = [0u8; 32];
    let mut random_32 = [0u8; 32];
    let mut hs_nonce = [0u8; 32];
    getrandom::getrandom(&mut eph_seed)?;
    getrandom::getrandom(&mut random_32)?;
    getrandom::getrandom(&mut hs_nonce)?;

    let attestation = client.attest_with_eph_binding(eph_seed, random_32).await?;
    println!("sev_status={:?}", attestation.sev_status);
    println!(
        "server_static_pub={}",
        hex::encode(attestation.response.server_static_pub)
    );
    client
        .upgrade_to_secure_channel_with_seeds(
            attestation.response.server_static_pub,
            eph_seed,
            hs_nonce,
        )
        .await?;
    println!("secure_channel=established");

    let results = if let Some(padded_slots) = padded_slots {
        client
            .query_keys_padded(&script_keys, padded_slots, db_id)
            .await?
    } else {
        client.query_keys(&script_keys, db_id).await?
    };
    for (i, (script_key, result)) in script_keys.iter().zip(results.iter()).enumerate() {
        println!(
            "result[{i}].script_hash={}",
            hex::encode(script_key.as_bytes())
        );
        match result {
            None => println!("result[{i}].found=false"),
            Some(qr) => {
                println!("result[{i}].found=true");
                println!("result[{i}].is_whale={}", qr.is_whale);
                println!("result[{i}].utxo_count={}", qr.entries.len());
                println!("result[{i}].total_balance={}", qr.total_balance());
                println!(
                    "result[{i}].raw_chunk_data_len={}",
                    qr.raw_chunk_data.as_ref().map_or(0, Vec::len)
                );
                for (j, entry) in qr.entries.iter().enumerate() {
                    println!(
                        "result[{i}].utxo[{j}] txid={} vout={} amount_sats={}",
                        hex::encode(entry.txid),
                        entry.vout,
                        entry.amount_sats
                    );
                }
            }
        }
    }

    client.disconnect().await?;
    Ok(())
}
