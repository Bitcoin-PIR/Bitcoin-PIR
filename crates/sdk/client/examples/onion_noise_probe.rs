//! Run OnionPIR queries against one server, to read the decryption noise of
//! the linked parameter set on that server's tables.
//!
//! The OnionPIR library prints one line per decryption on stdout:
//!
//! ```text
//! Noise budget after decryption: 10 (max noise: 3026)
//! ```
//!
//! `budget` is `floor(log2(q / (2t * max_noise)))`: the bits left before a
//! decryption fails. Each query batch decrypts its INDEX and CHUNK answers
//! first and its Merkle sibling answers after them.
//!
//! Usage:
//!
//! ```bash
//! cargo run --release -p pir-sdk-client --features onion --example onion_noise_probe -- \
//!     ws://127.0.0.1:8091 script_hashes.txt 60 | tee probe.log
//! grep -o 'Noise budget after decryption: [0-9-]*' probe.log | sort | uniq -c
//! ```
//!
//! `script_hashes.txt` holds one 40-hex-character HASH160 script hash per
//! line; they are queried in batches of the given size (at most the INDEX
//! group count). No database proof is installed, so this is a measurement
//! tool for a server you run yourself: a result's `merkle_verified` only says
//! the answers are consistent with the Merkle root that same server served.

use pir_sdk_client::{OnionClient, PirClient, ScriptHash};
use std::time::Instant;

fn usage() -> ! {
    eprintln!("usage: onion_noise_probe <ws-url> <script-hash-file> <batch-size>");
    std::process::exit(2);
}

fn read_script_hashes(path: &str) -> Vec<ScriptHash> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read {path}: {e}");
        std::process::exit(2);
    });
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let bytes = hex::decode(line).ok().filter(|bytes| bytes.len() == 20);
            let Some(bytes) = bytes else {
                eprintln!("not a 20-byte hex script hash: {line}");
                std::process::exit(2);
            };
            let mut script_hash = [0u8; 20];
            script_hash.copy_from_slice(&bytes);
            script_hash
        })
        .collect()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        usage();
    }
    let url = &args[1];
    let script_hashes = read_script_hashes(&args[2]);
    let batch_size = args[3]
        .parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or_else(|| usage());

    let mut client = OnionClient::new(url);
    client.connect().await.expect("connect");
    let catalog = client.fetch_catalog().await.expect("fetch the catalog");
    let db = catalog.databases[0].clone();
    println!(
        "PROBE catalog db_id={} height={} index_bins={} chunk_bins={} index_k={} chunk_k={}",
        db.db_id, db.height, db.index_bins, db.chunk_bins, db.index_k, db.chunk_k
    );

    for (i, batch) in script_hashes.chunks(batch_size).enumerate() {
        println!("PROBE batch {i} start n={}", batch.len());
        let started = Instant::now();
        let results = client
            .query_batch(batch, db.db_id)
            .await
            .expect("query_batch");
        let count = |keep: fn(&pir_sdk_client::QueryResult) -> bool| {
            results.iter().flatten().filter(|r| keep(r)).count()
        };
        println!(
            "PROBE batch {i} done n={} found={} merkle_verified={} merkle_failed={} absent={} secs={:.1}",
            batch.len(),
            count(|r| !r.entries.is_empty()),
            count(|r| r.merkle_verified),
            count(|r| !r.merkle_verified),
            results.iter().filter(|r| r.is_none()).count(),
            started.elapsed().as_secs_f64()
        );
    }
    client.disconnect().await.ok();
}
