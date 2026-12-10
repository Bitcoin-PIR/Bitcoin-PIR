//! Derive the NTT-form OnionPIR tables of a database on the serving host.
//!
//! Usage: onion_prepare <db-dir> [<derived-dir>] [--no-verify] [--threads N]
//!
//! `<db-dir>` holds the raw OnionPIR tables (an attested `server-db/`, or the
//! output of the development gens). `<derived-dir>` defaults to
//! `<db-dir>.onion-derived` next to it and must not exist or must be empty.
//! The server refuses a derived directory whose `DERIVED.toml` names other
//! raw files or other FHE parameters, so rerun this after a database or an
//! OnionPIR parameter change.

use build::onion_prepare;
use pir_runtime_core::onion_derived::default_derived_dir;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

fn usage() -> ExitCode {
    eprintln!("usage: onion_prepare <db-dir> [<derived-dir>] [--no-verify] [--threads N]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut verify = true;
    let mut threads: Option<usize> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-verify" => verify = false,
            "--threads" => match args.next().and_then(|v| v.parse().ok()) {
                Some(n) if n > 0 => threads = Some(n),
                _ => return usage(),
            },
            flag if flag.starts_with('-') => return usage(),
            path => paths.push(PathBuf::from(path)),
        }
    }
    let (db_dir, derived_dir) = match paths.as_slice() {
        [db] => (db.clone(), default_derived_dir(db)),
        [db, derived] => (db.clone(), derived.clone()),
        _ => return usage(),
    };
    if let Some(n) = threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global()
            .expect("the global thread pool is configured once");
    }

    println!("database:   {}", db_dir.display());
    println!("derived:    {}", derived_dir.display());
    println!("parameters: {}", onionpir::params_id());
    let started = Instant::now();
    match onion_prepare::prepare(&db_dir, &derived_dir, verify) {
        Ok(report) => {
            println!(
                "done in {:.1} s: {} packed entries, {} x {} INDEX bins, {} / {} sibling rows, {} bytes per bin",
                started.elapsed().as_secs_f64(),
                report.packed_entries,
                report.index_groups,
                report.index_bins_per_group,
                report.sibling_rows_index,
                report.sibling_rows_data,
                report.entry_size,
            );
            println!(
                "derived tables: {} bytes",
                report.shared_ntt_bytes
                    + report.index_all_bytes
                    + report.sib_index_bytes
                    + report.sib_data_bytes
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
