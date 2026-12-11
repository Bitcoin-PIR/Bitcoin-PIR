//! Run OnionPIR query batches against one server and report what they cost:
//! wall time, bytes sent and received per kind of round, and the decryption
//! noise of the linked parameter set on that server's tables.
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
//!
//! Each batch line ends with the number of UTXOs, their total value and an
//! FNV-1a digest of the results, to compare two clients on the same batch:
//! per result one byte (0 absent, 1 present), then for a present result its
//! whale flag and every entry as txid, `vout` (LE u32), amount (LE u64).

use pir_sdk::BufferingLeakageRecorder;
use pir_sdk_client::{OnionClient, PirClient, ScriptHash};
use std::collections::BTreeMap;
use std::sync::Arc;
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

/// FNV-1a over the results of a batch, in the layout of the module docs.
fn results_digest(results: &[Option<pir_sdk_client::QueryResult>]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for result in results {
        let Some(result) = result else {
            feed(&[0]);
            continue;
        };
        feed(&[1, u8::from(result.is_whale)]);
        for entry in &result.entries {
            feed(&entry.txid);
            feed(&entry.vout.to_le_bytes());
            feed(&entry.amount_sats.to_le_bytes());
        }
    }
    hash
}

/// Print and clear what the recorder saw: one line per kind of round with
/// the number of rounds and the payload bytes sent and received.
fn report_rounds(label: &str, recorder: &BufferingLeakageRecorder) {
    // kind → (rounds, request bytes, response bytes)
    let mut by_kind: BTreeMap<String, (usize, u64, u64)> = BTreeMap::new();
    let (mut sent, mut received) = (0u64, 0u64);
    for round in recorder.snapshot() {
        let entry = by_kind.entry(format!("{:?}", round.kind)).or_default();
        entry.0 += 1;
        entry.1 += round.request_bytes;
        entry.2 += round.response_bytes;
        sent += round.request_bytes;
        received += round.response_bytes;
    }
    recorder.clear();
    for (kind, (rounds, request_bytes, response_bytes)) in &by_kind {
        println!("PROBE {label} rounds kind={kind} n={rounds} sent={request_bytes} received={response_bytes}");
    }
    println!("PROBE {label} bytes sent={sent} received={received}");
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

    let recorder = Arc::new(BufferingLeakageRecorder::new());
    let mut client = OnionClient::new(url);
    client.set_leakage_recorder(Some(recorder.clone()));
    client.connect().await.expect("connect");
    let catalog = client.fetch_catalog().await.expect("fetch the catalog");
    let db = catalog.databases[0].clone();
    println!(
        "PROBE catalog db_id={} height={} index_bins={} chunk_bins={} index_k={} chunk_k={}",
        db.db_id, db.height, db.index_bins, db.chunk_bins, db.index_k, db.chunk_k
    );
    report_rounds("setup", &recorder);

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
        let entries = || results.iter().flatten().flat_map(|r| r.entries.iter());
        println!(
            "PROBE batch {i} done n={} found={} merkle_verified={} merkle_failed={} absent={} secs={:.1} utxos={} sats={} fnv={:016x}",
            batch.len(),
            count(|r| !r.entries.is_empty()),
            count(|r| r.merkle_verified),
            count(|r| !r.merkle_verified),
            results.iter().filter(|r| r.is_none()).count(),
            started.elapsed().as_secs_f64(),
            entries().count(),
            entries().map(|e| e.amount_sats).sum::<u64>(),
            results_digest(&results),
        );
        // The first batch includes key generation and registration.
        report_rounds(&format!("batch {i}"), &recorder);
    }
    client.disconnect().await.ok();
}
