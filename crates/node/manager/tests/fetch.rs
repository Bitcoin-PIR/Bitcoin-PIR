//! Bundle downloads against an HTTP host on 127.0.0.1 that can be made to
//! cut connections, ignore `Range`, or send other bytes.

use pir_node_manager::bundle::{
    self, partial_path, Bundle, BundleEvents, Job, Phase, Progress, Task, CATALOG_FILENAME,
    SUMS_FILENAME,
};
use pir_node_manager::config::{ConfigStore, DEFAULT_SERVICE};
use pir_node_manager::fetch;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CATALOG: &str = r#"
[[database]]
name = "main"
type = "full"
path = "gen/db0/server-db"
proof_v2_dir = "gen/db0"
base_height = 0
height = 123
"#;

const TABLE: &str = "gen/db0/server-db/table.bin";
const MANIFEST: &str = "gen/db0/server-db/MANIFEST.toml";
const PROOF: &str = "gen/db0/proof.bin";
const EXTRA: &str = "gen/db0/extra/input.bin";

/// 300 000 bytes that differ from position to position.
fn table() -> Vec<u8> {
    (0..300_000u32)
        .map(|index| (index.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

fn contents() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (PROOF, b"proof".to_vec()),
        (EXTRA, b"only another server reads this".to_vec()),
        (MANIFEST, b"manifest".to_vec()),
        (TABLE, table()),
    ]
}

/// What the host does differently for one path.
#[derive(Clone, Default)]
struct Behaviour {
    /// Close the connection after this many body bytes, on the first GET only.
    cut_first_get_after: Option<usize>,
    /// Answer a `Range` request with the whole file.
    ignore_range: bool,
    /// Send these bytes instead of the file's.
    body: Option<Vec<u8>>,
    /// Report this size to HEAD.
    head_length: Option<u64>,
    missing: bool,
}

#[derive(Default)]
struct Host {
    files: HashMap<String, Vec<u8>>,
    behaviour: Mutex<HashMap<String, Behaviour>>,
    /// `METHOD path [range]` of every request, in order of arrival.
    requests: Mutex<Vec<String>>,
}

impl Host {
    fn set(&self, path: &str, behaviour: Behaviour) {
        self.behaviour
            .lock()
            .unwrap()
            .insert(path.to_owned(), behaviour);
    }

    /// The GET requests for `path`, as `GET` or `GET bytes=N-`.
    fn gets(&self, path: &str) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter_map(|request| request.strip_prefix("GET ")?.strip_prefix(path))
            .map(|range| format!("GET{range}"))
            .collect()
    }

    async fn answer(&self, stream: &mut tokio::net::TcpStream) -> std::io::Result<()> {
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await? == 0 {
                return Ok(());
            }
            request.push(byte[0]);
        }
        let request = String::from_utf8_lossy(&request).into_owned();
        let mut lines = request.lines();
        let mut first = lines.next().unwrap_or_default().split(' ');
        let method = first.next().unwrap_or_default();
        let path = first
            .next()
            .unwrap_or_default()
            .trim_start_matches("/123/")
            .to_owned();
        let range = lines.find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("range: ")
                .map(str::to_owned)
        });
        let behaviour = self
            .behaviour
            .lock()
            .unwrap()
            .get(&path)
            .cloned()
            .unwrap_or_default();
        let seen_get = {
            let mut requests = self.requests.lock().unwrap();
            let seen_get = requests
                .iter()
                .any(|earlier| earlier.starts_with(&format!("GET {path}")));
            requests.push(match &range {
                Some(range) => format!("{method} {path} {range}"),
                None => format!("{method} {path}"),
            });
            seen_get
        };

        let Some(file) = self.files.get(&path).filter(|_| !behaviour.missing) else {
            return stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        };
        let file = behaviour.body.as_ref().unwrap_or(file);
        if method == "HEAD" {
            let length = behaviour.head_length.unwrap_or(file.len() as u64);
            let head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
            return stream.write_all(head.as_bytes()).await;
        }
        let start = range.filter(|_| !behaviour.ignore_range).and_then(|range| {
            range
                .strip_prefix("bytes=")?
                .strip_suffix('-')?
                .parse()
                .ok()
        });
        let (status, body, extra) = match start {
            Some(start) => (
                "206 Partial Content",
                &file[start..],
                format!(
                    "Content-Range: bytes {start}-{}/{}\r\n",
                    file.len() - 1,
                    file.len()
                ),
            ),
            None => ("200 OK", &file[..], String::new()),
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await?;
        let sent = match behaviour.cut_first_get_after {
            Some(limit) if !seen_get => &body[..limit.min(body.len())],
            _ => body,
        };
        stream.write_all(sent).await
    }
}

/// A host serving [`contents`] under `/123/`, and the bundle that names it.
async fn serve() -> (Arc<Host>, Bundle) {
    let host = Arc::new(Host {
        files: contents()
            .into_iter()
            .map(|(path, content)| (path.to_owned(), content))
            .collect(),
        ..Host::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/123", listener.local_addr().unwrap());
    let serving = Arc::clone(&host);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let host = Arc::clone(&serving);
            tokio::spawn(async move {
                let _ = host.answer(&mut stream).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let sums: String = contents()
        .iter()
        .map(|(path, content)| format!("{}  {path}\n", hex::encode(Sha256::digest(content))))
        .collect();
    let bundle = Bundle::parse("123", &url, &sums, CATALOG).unwrap();
    (host, bundle)
}

/// Records every report, and cancels the job at the first one that `cancel_at` accepts.
#[derive(Default)]
struct Recorder {
    reports: Mutex<Vec<Progress>>,
    job: OnceLock<Arc<Job>>,
    cancel_at: Option<fn(&Progress) -> bool>,
}

impl BundleEvents for Recorder {
    fn progress(&self, progress: &Progress) {
        self.reports.lock().unwrap().push(progress.clone());
        if let (Some(accepts), Some(job)) = (self.cancel_at, self.job.get()) {
            if accepts(progress) {
                job.cancel();
            }
        }
    }
}

async fn download_with(
    bundle: &Bundle,
    dir: &Path,
    parts: &[&str],
    recorder: Arc<Recorder>,
) -> Progress {
    let parts: Vec<String> = parts.iter().map(|part| part.to_string()).collect();
    let job = Job::new(recorder.clone(), Task::Download, bundle, dir);
    let _ = recorder.job.set(Arc::clone(&job));
    let result = fetch::download(bundle, dir, &parts, &job).await;
    job.finish(result)
}

async fn download(bundle: &Bundle, dir: &Path, parts: &[&str]) -> Progress {
    download_with(bundle, dir, parts, Arc::new(Recorder::default())).await
}

/// Every file below `dir`, relative and `/`-separated, sorted.
fn tree(dir: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let relative = path.strip_prefix(root).unwrap().to_string_lossy();
                out.push(relative.replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn assert_complete(dir: &Path, with_extra: bool) {
    let mut expected = vec![SUMS_FILENAME, CATALOG_FILENAME, PROOF, MANIFEST, TABLE];
    if with_extra {
        expected.push(EXTRA);
    }
    expected.sort();
    assert_eq!(tree(dir), expected);
    for (path, content) in contents() {
        if with_extra || path != EXTRA {
            assert!(std::fs::read(dir.join(path)).unwrap() == content, "{path}");
        }
    }
}

fn target() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path().join("a new folder").join("123");
    (directory, dir)
}

#[tokio::test]
async fn a_download_leaves_the_files_the_node_reads_and_can_be_imported() {
    let (host, bundle) = serve().await;
    let (directory, dir) = target();
    let recorder = Arc::new(Recorder::default());
    let progress = download_with(&bundle, &dir, &[], recorder.clone()).await;

    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_eq!((progress.files_done, progress.files_total), (3, 3));
    assert_eq!(progress.bytes_total, 300_000 + 8 + 5);
    assert_eq!(progress.bytes_done, progress.bytes_total);
    assert_complete(&dir, false);
    assert_eq!(
        std::fs::read_to_string(dir.join(SUMS_FILENAME)).unwrap(),
        bundle.sums
    );
    assert_eq!(host.gets(EXTRA), [""; 0]);
    assert_eq!(host.gets(TABLE), ["GET"]);
    {
        let reports = recorder.reports.lock().unwrap();
        assert!(reports
            .windows(2)
            .all(|pair| pair[0].bytes_done <= pair[1].bytes_done));
        assert!(reports
            .iter()
            .any(|report| report.phase == Phase::Downloading
                && report.file.as_deref() == Some(TABLE)));
    }

    // What the desktop app does next.
    let store = ConfigStore::load(
        directory.path().join("config"),
        directory.path().join("data"),
    )
    .unwrap();
    store.import_bundle(DEFAULT_SERVICE, dir.clone()).unwrap();
    let catalog = store.snapshot(DEFAULT_SERVICE).unwrap().catalog.unwrap();
    assert_eq!(
        PathBuf::from(&catalog.databases[0].path),
        dir.join("gen/db0/server-db")
    );

    // The optional part is added by a second download; nothing else is fetched again.
    let progress = download(&bundle, &dir, &["extra"]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_complete(&dir, true);
    assert_eq!(host.gets(TABLE), ["GET"]);
    assert_eq!(host.gets(EXTRA), ["GET"]);
}

#[tokio::test]
async fn a_download_continues_the_part_file_of_an_earlier_one() {
    let (host, bundle) = serve().await;
    let (_directory, dir) = target();
    let partial = partial_path(&dir.join(TABLE));
    std::fs::create_dir_all(partial.parent().unwrap()).unwrap();
    std::fs::write(&partial, &table()[..123_456]).unwrap();

    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_eq!(progress.bytes_done, progress.bytes_total);
    assert_complete(&dir, false);
    assert_eq!(host.gets(TABLE), ["GET bytes=123456-"]);
}

#[tokio::test]
async fn a_file_another_tool_left_unfinished_under_its_name_is_continued() {
    let (host, bundle) = serve().await;
    let (_directory, dir) = target();
    std::fs::create_dir_all(dir.join(TABLE).parent().unwrap()).unwrap();
    std::fs::write(dir.join(TABLE), &table()[..1_000]).unwrap();
    std::fs::write(dir.join(MANIFEST), b"manifest").unwrap();

    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_complete(&dir, false);
    assert_eq!(host.gets(TABLE), ["GET bytes=1000-"]);
    // A complete file is hashed, not fetched.
    assert_eq!(host.gets(MANIFEST), [""; 0]);
}

#[tokio::test]
async fn a_part_file_with_other_bytes_is_fetched_again_from_the_start() {
    let (host, bundle) = serve().await;
    let (_directory, dir) = target();
    let partial = partial_path(&dir.join(TABLE));
    std::fs::create_dir_all(partial.parent().unwrap()).unwrap();
    std::fs::write(&partial, vec![7u8; 50_000]).unwrap();

    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_eq!(progress.bytes_done, progress.bytes_total);
    assert_complete(&dir, false);
    assert_eq!(host.gets(TABLE), ["GET bytes=50000-", "GET"]);
}

#[tokio::test]
async fn a_complete_file_with_other_bytes_is_replaced() {
    let (host, bundle) = serve().await;
    let (_directory, dir) = target();
    std::fs::create_dir_all(dir.join(TABLE).parent().unwrap()).unwrap();
    std::fs::write(dir.join(TABLE), vec![7u8; 300_000]).unwrap();

    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_eq!(progress.bytes_done, progress.bytes_total);
    assert_complete(&dir, false);
    assert_eq!(host.gets(TABLE), ["GET"]);
}

#[tokio::test]
async fn a_cut_connection_is_continued_with_a_range_request() {
    let (host, bundle) = serve().await;
    host.set(
        TABLE,
        Behaviour {
            cut_first_get_after: Some(100_000),
            ..Behaviour::default()
        },
    );
    let (_directory, dir) = target();
    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_eq!(progress.bytes_done, progress.bytes_total);
    assert_complete(&dir, false);
    let gets = host.gets(TABLE);
    assert_eq!(gets.len(), 2, "{gets:?}");
    let resumed_at: usize = gets[1]
        .strip_prefix("GET bytes=")
        .and_then(|range| range.strip_suffix('-'))
        .and_then(|start| start.parse().ok())
        .unwrap_or_else(|| panic!("{gets:?}"));
    assert!(resumed_at > 0 && resumed_at <= 100_000, "{resumed_at}");
}

#[tokio::test]
async fn a_host_that_ignores_range_restarts_the_file() {
    let (host, bundle) = serve().await;
    host.set(
        TABLE,
        Behaviour {
            ignore_range: true,
            ..Behaviour::default()
        },
    );
    let (_directory, dir) = target();
    let partial = partial_path(&dir.join(TABLE));
    std::fs::create_dir_all(partial.parent().unwrap()).unwrap();
    std::fs::write(&partial, &table()[..123_456]).unwrap();

    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_eq!(progress.bytes_done, progress.bytes_total);
    assert_complete(&dir, false);
    assert_eq!(host.gets(TABLE), ["GET bytes=123456-"]);
}

#[tokio::test]
async fn a_file_the_host_changed_is_refused_and_not_kept() {
    let (host, bundle) = serve().await;
    let mut other = table();
    other[299_999] ^= 1;
    host.set(
        TABLE,
        Behaviour {
            body: Some(other),
            ..Behaviour::default()
        },
    );
    let (_directory, dir) = target();
    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Failed);
    let error = progress.error.unwrap();
    let published = &bundle
        .files
        .iter()
        .find(|file| file.path == TABLE)
        .unwrap()
        .sha256;
    assert!(
        error.starts_with(&format!("{TABLE}: the host sent a file with SHA-256 "))
            && error.ends_with(&format!("the published one is {published}")),
        "{error}"
    );
    assert!(!dir.join(TABLE).exists());
    assert!(!partial_path(&dir.join(TABLE)).exists());
    assert_eq!(host.gets(TABLE), ["GET"]);
}

#[tokio::test]
async fn a_missing_file_fails_before_anything_is_fetched() {
    let (host, bundle) = serve().await;
    host.set(
        MANIFEST,
        Behaviour {
            missing: true,
            ..Behaviour::default()
        },
    );
    let (_directory, dir) = target();
    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Failed);
    assert_eq!(
        progress.error.unwrap(),
        format!("{}/{MANIFEST}: HTTP 404 Not Found", bundle.url)
    );
    assert!(host
        .requests
        .lock()
        .unwrap()
        .iter()
        .all(|request| request.starts_with("HEAD ")));
    assert_eq!(
        fetch::sizes(&bundle).await.unwrap_err(),
        format!("{}/{MANIFEST}: HTTP 404 Not Found", bundle.url)
    );
}

#[tokio::test]
async fn sizes_are_reported_in_the_order_of_the_files() {
    let (_host, bundle) = serve().await;
    assert_eq!(fetch::sizes(&bundle).await.unwrap(), [5, 30, 8, 300_000]);
}

#[tokio::test]
async fn a_download_larger_than_the_free_space_does_not_start() {
    let (host, bundle) = serve().await;
    host.set(
        TABLE,
        Behaviour {
            head_length: Some(1 << 62),
            ..Behaviour::default()
        },
    );
    let (_directory, dir) = target();
    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Failed);
    let error = progress.error.unwrap();
    assert!(
        error.contains(" bytes free; the download needs 4611686018427387917"),
        "{error}"
    );
    assert_eq!(host.gets(TABLE), [""; 0]);
}

#[tokio::test]
async fn a_folder_with_another_bundle_is_refused_and_nothing_is_written() {
    let (host, bundle) = serve().await;
    // Whichever of the two text files is someone else's, the other one is
    // not written beside it.
    for name in [CATALOG_FILENAME, SUMS_FILENAME] {
        let (_directory, dir) = target();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), "# someone else's\n").unwrap();
        let progress = download(&bundle, &dir, &[]).await;
        assert_eq!(progress.phase, Phase::Failed);
        assert_eq!(
            progress.error.unwrap(),
            format!(
                "{} is not this bundle's: choose another folder",
                dir.join(name).display()
            )
        );
        assert_eq!(tree(&dir), [name]);
        assert_eq!(
            std::fs::read_to_string(dir.join(name)).unwrap(),
            "# someone else's\n"
        );
    }
    assert!(host.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_cancelled_download_keeps_its_part_file_and_the_next_one_finishes() {
    let (host, bundle) = serve().await;
    let (_directory, dir) = target();
    let recorder = Arc::new(Recorder {
        cancel_at: Some(|progress| {
            progress.phase == Phase::Downloading && progress.file.as_deref() == Some(TABLE)
        }),
        ..Recorder::default()
    });
    let progress = download_with(&bundle, &dir, &[], recorder).await;
    assert_eq!(progress.phase, Phase::Cancelled);
    assert_eq!(progress.error, None);
    assert!(!dir.join(TABLE).exists());
    assert!(bundle::inspect(&bundle, &dir).contains(&bundle::FileState::Partial));

    let progress = download(&bundle, &dir, &[]).await;
    assert_eq!(progress.phase, Phase::Done, "{:?}", progress.error);
    assert_complete(&dir, false);
    assert_eq!(host.gets(TABLE).len(), 2);
}
