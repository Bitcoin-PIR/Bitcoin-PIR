//! Downloading a published bundle into a directory.
//!
//! Files arrive under `<name>.part` and take their name once their SHA-256 is
//! the published one. A download that stopped continues where it stopped: the
//! bytes already there are hashed, the rest is asked for with a `Range`
//! request.

use crate::bundle::{
    digest_file, file_path, hex_digest, partial_path, Bundle, BundleFile, Job, Phase, Stop,
    CATALOG_FILENAME, SUMS_FILENAME,
};
use reqwest::header::{ACCEPT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use reqwest::{Client, StatusCode};
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Size requests in flight at once.
const SIZE_REQUESTS: usize = 8;

/// Attempts in a row that may fail without receiving a byte before the
/// download of a file gives up.
const ATTEMPTS: u32 = 5;

/// Why an attempt at a file ended early.
enum Fault {
    Stop(Stop),
    /// The connection or the host; another attempt may get further.
    Network(String),
}

impl From<Stop> for Fault {
    fn from(stop: Stop) -> Self {
        Self::Stop(stop)
    }
}

/// What failed, with its causes (DNS, TLS, reset): reqwest's own text is
/// only "error sending request".
fn describe(error: reqwest::Error) -> String {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message = format!("{message}: {cause}");
        source = cause.source();
    }
    message
}

fn network(error: reqwest::Error) -> Fault {
    Fault::Network(describe(error))
}

/// An HTTP client for `url`, with the root certificates this crate ships
/// rather than a process-wide TLS provider.
fn client(url: &str) -> Result<Client, String> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS configuration: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(url.starts_with("https://"))
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .user_agent(concat!("bpir-node/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| format!("HTTP client: {error}"))
}

async fn size(client: &Client, url: &str) -> Result<u64, String> {
    let response = client
        .head(url)
        .header(ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|error| format!("{url}: {}", describe(error)))?;
    if response.status() != StatusCode::OK {
        return Err(format!("{url}: HTTP {}", response.status()));
    }
    response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse().ok())
        .ok_or_else(|| format!("{url}: no Content-Length"))
}

/// The size in bytes of each of `files`, as the bundle's host reports it.
async fn sizes_of(
    client: &Client,
    bundle: &Bundle,
    files: &[&BundleFile],
) -> Result<Vec<u64>, String> {
    let limit = Arc::new(Semaphore::new(SIZE_REQUESTS));
    let mut requests = JoinSet::new();
    for (index, file) in files.iter().enumerate() {
        let client = client.clone();
        let url = format!("{}/{}", bundle.url, file.path);
        let limit = Arc::clone(&limit);
        requests.spawn(async move {
            let _permit = limit.acquire().await;
            size(&client, &url).await.map(|size| (index, size))
        });
    }
    let mut sizes = vec![0; files.len()];
    while let Some(result) = requests.join_next().await {
        let (index, size) = result.map_err(|error| format!("size request: {error}"))??;
        sizes[index] = size;
    }
    Ok(sizes)
}

/// The size in bytes of every file of `bundle`, in the order of its files,
/// as its host reports it.
pub async fn sizes(bundle: &Bundle) -> Result<Vec<u64>, String> {
    let files: Vec<&BundleFile> = bundle.files.iter().collect();
    sizes_of(&client(&bundle.url)?, bundle, &files).await
}

/// Write the bundle's two text files where `dir` lacks them. When either is
/// there with another bundle's content, the download is refused and nothing
/// is written.
fn write_listings(dir: &Path, bundle: &Bundle) -> Result<(), String> {
    let mut missing = Vec::new();
    for (name, published) in [
        (SUMS_FILENAME, &bundle.sums),
        (CATALOG_FILENAME, &bundle.catalog),
    ] {
        let path = dir.join(name);
        match std::fs::read(&path) {
            Ok(found) if found == published.as_bytes() => {}
            Ok(_) => {
                return Err(format!(
                    "{} is not this bundle's: choose another folder",
                    path.display()
                ))
            }
            Err(_) => missing.push((path, published)),
        }
    }
    for (path, published) in missing {
        crate::config::write_atomic(&path, published)?;
    }
    Ok(())
}

fn file_len(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()
        .filter(|metadata| metadata.is_file())
        .map(|metadata| metadata.len())
}

fn remove(path: &Path) -> Result<(), String> {
    std::fs::remove_file(path).map_err(|error| format!("remove {}: {error}", path.display()))
}

/// Download the files of `bundle` the node reads, and those of the optional
/// `parts`, into `dir`, together with `SHA256SUMS` and `databases.toml`.
/// Files already there with the published hash are kept.
pub async fn download(
    bundle: &Bundle,
    dir: &Path,
    parts: &[String],
    job: &Arc<Job>,
) -> Result<(), Stop> {
    bundle.check_parts(parts)?;
    let files = bundle.selected(parts);
    write_listings(dir, bundle)?;

    let client = client(&bundle.url)?;
    let sizes = sizes_of(&client, bundle, &files).await?;
    job.check_cancelled()?;
    let bytes_total: u64 = sizes.iter().sum();
    let on_disk: u64 = files
        .iter()
        .zip(&sizes)
        .map(|(file, size)| {
            let path = file_path(dir, &file.path);
            file_len(&path)
                .or_else(|| file_len(&partial_path(&path)))
                .unwrap_or(0)
                .min(*size)
        })
        .sum();
    let needed = bytes_total - on_disk;
    let free = fs4::available_space(dir)
        .map_err(|error| format!("free space of {}: {error}", dir.display()))?;
    if needed > free {
        return Err(Stop::Failed(format!(
            "{} has {free} bytes free; the download needs {needed}",
            dir.display()
        )));
    }
    job.update(|progress| {
        progress.files_total = files.len();
        progress.bytes_total = bytes_total;
    });

    for (file, size) in files.into_iter().zip(sizes) {
        job.check_cancelled()?;
        let url = format!("{}/{}", bundle.url, file.path);
        fetch_file(&client, &url, dir, file, size, job).await?;
        job.update(|progress| progress.files_done += 1);
    }
    Ok(())
}

/// Bring one file to its published content.
async fn fetch_file(
    client: &Client,
    url: &str,
    dir: &Path,
    file: &BundleFile,
    size: u64,
    job: &Arc<Job>,
) -> Result<(), Stop> {
    let path = file_path(dir, &file.path);
    let partial = partial_path(&path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("create {}: {error}", parent.display()))?;
    }
    let show = |phase: Phase| {
        job.update(|progress| {
            progress.phase = phase;
            progress.file = Some(file.path.clone());
        })
    };

    // A file under its final name: complete, or left unfinished by another
    // tool (`data-bundle.sh fetch` downloads in place).
    if let Some(found) = file_len(&path) {
        if found == size {
            show(Phase::Checking);
            if hex_digest(digest_file(job, &path).await?.0) == file.sha256 {
                return Ok(());
            }
            job.uncount(size);
            remove(&path)?;
        } else if found < size && file_len(&partial).is_none() {
            std::fs::rename(&path, &partial)
                .map_err(|error| format!("rename {}: {error}", path.display()))?;
        } else {
            remove(&path)?;
        }
    }

    // What an earlier download left: hash it and continue after it.
    let (mut hasher, mut offset) = match file_len(&partial) {
        Some(found) if found > 0 && found <= size => {
            show(Phase::Checking);
            digest_file(job, &partial).await?
        }
        _ => (Sha256::new(), 0),
    };
    if size == 0 {
        std::fs::write(&partial, [])
            .map_err(|error| format!("write {}: {error}", partial.display()))?;
    }
    let mut continued = offset > 0;
    let mut failures = 0;
    loop {
        if offset < size {
            show(Phase::Downloading);
            let before = offset;
            match receive(client, url, &partial, &mut hasher, &mut offset, size, job).await {
                Ok(()) => {}
                Err(Fault::Stop(stop)) => return Err(stop),
                Err(Fault::Network(error)) => {
                    failures = if offset > before { 1 } else { failures + 1 };
                    if failures >= ATTEMPTS {
                        return Err(Stop::Failed(format!("{}: {error}", file.path)));
                    }
                    pause(job, failures).await?;
                    continue;
                }
            }
        }
        let got = hex_digest(hasher);
        if got == file.sha256 {
            return std::fs::rename(&partial, &path)
                .map_err(|error| Stop::Failed(format!("rename {}: {error}", partial.display())));
        }
        remove(&partial)?;
        job.uncount(size);
        if !continued {
            return Err(Stop::Failed(format!(
                "{}: the host sent a file with SHA-256 {got}; the published one is {}",
                file.path, file.sha256
            )));
        }
        // The bytes an earlier download left were not this file's: once more
        // from the start.
        continued = false;
        hasher = Sha256::new();
        offset = 0;
    }
}

/// Wait before the next attempt, longer after each failure, unless cancelled.
async fn pause(job: &Job, failures: u32) -> Result<(), Stop> {
    for _ in 0..failures * 10 {
        job.check_cancelled()?;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

/// One request for the bytes of a file from `offset` on, appended to
/// `partial` and to `hasher`. `offset` advances with every byte kept, so a
/// later attempt continues after them.
async fn receive(
    client: &Client,
    url: &str,
    partial: &Path,
    hasher: &mut Sha256,
    offset: &mut u64,
    size: u64,
    job: &Job,
) -> Result<(), Fault> {
    let mut request = client.get(url).header(ACCEPT_ENCODING, "identity");
    if *offset > 0 {
        request = request.header(RANGE, format!("bytes={offset}-"));
    }
    let mut response = request.send().await.map_err(network)?;
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    match response.status() {
        StatusCode::PARTIAL_CONTENT if *offset > 0 => {
            let expected = format!("bytes {}-{}/{size}", *offset, size - 1);
            if header(CONTENT_RANGE).as_deref() != Some(expected.as_str()) {
                return Err(Fault::Network(format!(
                    "expected Content-Range `{expected}`, got {:?}",
                    header(CONTENT_RANGE)
                )));
            }
        }
        StatusCode::OK => {
            if header(CONTENT_LENGTH).is_some_and(|length| length != size.to_string()) {
                return Err(Fault::Network(format!(
                    "the file is no longer {size} bytes long"
                )));
            }
            if *offset > 0 {
                // The host ignored the range and sends the whole file.
                job.uncount(*offset);
                *offset = 0;
                *hasher = Sha256::new();
            }
        }
        status => return Err(Fault::Network(format!("HTTP {status}"))),
    }

    let local = |error: std::io::Error| {
        Fault::Stop(Stop::Failed(format!(
            "write {}: {error}",
            partial.display()
        )))
    };
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(partial)
        .await
        .map_err(local)?;
    file.set_len(*offset).await.map_err(local)?;
    file.seek(SeekFrom::Start(*offset)).await.map_err(local)?;
    let received = async {
        while let Some(chunk) = response.chunk().await.map_err(network)? {
            job.check_cancelled()?;
            let length = chunk.len() as u64;
            if *offset + length > size {
                return Err(Fault::Network(format!(
                    "the host sent more than {size} bytes"
                )));
            }
            file.write_all(&chunk).await.map_err(local)?;
            hasher.update(&chunk);
            *offset += length;
            job.count(length);
        }
        if *offset < size {
            return Err(Fault::Network(format!(
                "the connection closed after {} of {size} bytes",
                *offset
            )));
        }
        Ok(())
    }
    .await;
    // Writes complete in the background: without this the file can be
    // shorter than `offset` says.
    file.flush().await.map_err(local)?;
    received
}
