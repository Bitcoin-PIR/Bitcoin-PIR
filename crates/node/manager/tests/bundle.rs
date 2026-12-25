use pir_node_manager::bundle::{
    self, partial_path, Bundle, BundleEvents, FileState, Job, Phase, Problem, ProblemKind,
    Progress, Stop, Task, CATALOG_FILENAME, SUMS_FILENAME,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const CATALOG: &str = r#"
[[database]]
name = "main"
type = "full"
path = "gen/db0/server-db"
proof_v2_dir = "gen/db0"
base_height = 0
height = 123
"#;

const FILES: [(&str, &[u8]); 4] = [
    ("gen/db0/proof.bin", b"proof"),
    ("gen/db0/extra/input.bin", b"only another server reads this"),
    ("gen/db0/server-db/MANIFEST.toml", b"manifest"),
    ("gen/db0/server-db/table.bin", b"table"),
];

fn sums(files: &[(&str, &[u8])]) -> String {
    files
        .iter()
        .map(|(path, content)| format!("{}  {path}\n", hex::encode(Sha256::digest(content))))
        .collect()
}

fn test_bundle() -> Bundle {
    Bundle::parse("123", "http://127.0.0.1:1/123", &sums(&FILES), CATALOG).unwrap()
}

/// `dir` as a complete download of [`test_bundle`] leaves it.
fn write_bundle(dir: &Path) {
    for (path, content) in FILES {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    std::fs::write(dir.join(SUMS_FILENAME), sums(&FILES)).unwrap();
    std::fs::write(dir.join(CATALOG_FILENAME), CATALOG).unwrap();
}

#[derive(Default)]
struct Recorder(Mutex<Vec<Progress>>);

impl BundleEvents for Recorder {
    fn progress(&self, progress: &Progress) {
        self.0.lock().unwrap().push(progress.clone());
    }
}

async fn verify(bundle: &Bundle, dir: &Path, parts: &[&str]) -> Progress {
    let parts: Vec<String> = parts.iter().map(|part| part.to_string()).collect();
    let job = Job::new(Arc::new(Recorder::default()), Task::Verify, bundle, dir);
    let result = bundle::verify(bundle, dir, &parts, &job).await;
    job.finish(result)
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

#[test]
fn every_generation_under_deploy_data_bundles_is_compiled_in() {
    let published = bundle::published().unwrap();
    let mut listed: Vec<String> = published
        .iter()
        .map(|bundle| bundle.generation.clone())
        .collect();
    listed.sort();
    let mut on_disk: Vec<String> = std::fs::read_dir(workspace_root().join("deploy/data-bundles"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    assert_eq!(listed, on_disk);
    for bundle in &published {
        assert_eq!(
            bundle.url,
            format!("https://data.bitcoinpir.org/{}", bundle.generation)
        );
        assert!(!bundle.sums.contains('\r') && !bundle.catalog.contains('\r'));
    }
}

#[test]
fn generation_976083_has_the_files_the_node_reads_and_one_optional_part() {
    let bundle = bundle::find("976083").unwrap();
    assert_eq!(bundle.files.len(), 32);
    assert_eq!(bundle.databases.len(), 1);
    assert_eq!(bundle.databases[0].height, 976083);
    let optional: Vec<&str> = bundle
        .files
        .iter()
        .filter_map(|file| file.part.as_deref())
        .collect();
    assert_eq!(optional, ["oram-direct-inputs"; 4]);
    assert_eq!(bundle.selected(&[]).len(), 28);
    assert_eq!(
        bundle.selected(&["oram-direct-inputs".to_owned()]).len(),
        32
    );
    let manifest = bundle
        .files
        .iter()
        .find(|file| file.path == "generations/976083/db0/server-db/MANIFEST.toml")
        .unwrap();
    assert_eq!(
        manifest.sha256,
        "2aadf73fe60032881ccd286426638e9caf8ba1061f63401a6b63589326f9f26c"
    );
    assert_eq!(manifest.part, None);
    assert!(bundle::find("948454").is_err());
    assert!(bundle.check_parts(&["server-db".to_owned()]).is_err());
}

#[test]
fn a_listing_with_a_path_that_leaves_the_directory_is_refused() {
    let hash = "0".repeat(64);
    for path in [
        "../outside",
        "/absolute",
        "a/../../outside",
        "a\\b",
        "C:/windows",
        "a//b",
        "a/./b",
        "",
    ] {
        let listing = format!("{hash}  {path}\n");
        assert!(
            Bundle::parse("x", "http://h/x", &listing, CATALOG).is_err(),
            "{path:?} was accepted"
        );
    }
    for line in [
        format!("{hash} one-space"),
        format!("{}  upper", "A".repeat(64)),
        format!("{}  short", "0".repeat(63)),
    ] {
        assert!(Bundle::parse("x", "http://h/x", &line, CATALOG).is_err());
    }
    assert!(Bundle::parse("x", "http://h/x", "", CATALOG).is_err());
}

#[test]
fn text_compiled_in_with_crlf_is_the_published_text() {
    let crlf = |text: &str| text.replace('\n', "\r\n");
    let bundle =
        Bundle::parse("123", "http://h/123/", &crlf(&sums(&FILES)), &crlf(CATALOG)).unwrap();
    assert_eq!(bundle.sums, sums(&FILES));
    assert_eq!(bundle.catalog, CATALOG);
    assert_eq!(bundle.url, "http://h/123");
    assert_eq!(bundle.files, test_bundle().files);
}

#[test]
fn inspect_tells_absent_partial_and_present_files_apart() {
    let bundle = test_bundle();
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    std::fs::create_dir_all(dir.join("gen/db0/server-db")).unwrap();
    std::fs::write(dir.join("gen/db0/proof.bin"), b"proof").unwrap();
    std::fs::write(
        partial_path(&dir.join("gen/db0/server-db/table.bin")),
        b"ta",
    )
    .unwrap();
    assert_eq!(
        bundle::inspect(&bundle, dir),
        [
            FileState::Present,
            FileState::Absent,
            FileState::Absent,
            FileState::Partial
        ]
    );
}

#[tokio::test]
async fn a_complete_directory_verifies_with_and_without_its_optional_part() {
    let bundle = test_bundle();
    let directory = tempfile::tempdir().unwrap();
    write_bundle(directory.path());
    for parts in [&[][..], &["extra"][..]] {
        let progress = verify(&bundle, directory.path(), parts).await;
        assert_eq!(progress.phase, Phase::Done);
        assert_eq!(progress.problems, []);
        assert_eq!(progress.files_done, progress.files_total);
        assert_eq!(progress.files_total, 3 + parts.len() + 2);
        assert_eq!(progress.bytes_done, progress.bytes_total);
    }
    // The optional part is not looked at unless asked for.
    std::fs::remove_file(directory.path().join("gen/db0/extra/input.bin")).unwrap();
    assert_eq!(verify(&bundle, directory.path(), &[]).await.problems, []);
}

#[tokio::test]
async fn verification_names_every_file_that_is_missing_or_different() {
    let bundle = test_bundle();
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    write_bundle(dir);
    std::fs::write(dir.join("gen/db0/server-db/table.bin"), b"tablE").unwrap();
    std::fs::remove_file(dir.join("gen/db0/proof.bin")).unwrap();
    std::fs::remove_file(dir.join("gen/db0/extra/input.bin")).unwrap();
    std::fs::write(dir.join(CATALOG_FILENAME), "edited").unwrap();
    std::fs::remove_file(dir.join(SUMS_FILENAME)).unwrap();

    let progress = verify(&bundle, dir, &["extra"]).await;
    let problem = |path: &str, kind| Problem {
        path: path.to_owned(),
        kind,
    };
    assert_eq!(progress.phase, Phase::Done);
    assert_eq!(
        progress.problems,
        [
            problem("gen/db0/proof.bin", ProblemKind::Missing),
            problem("gen/db0/extra/input.bin", ProblemKind::Missing),
            problem("gen/db0/server-db/table.bin", ProblemKind::Different),
            problem(SUMS_FILENAME, ProblemKind::Missing),
            problem(CATALOG_FILENAME, ProblemKind::Different),
        ]
    );
    // Verification changes nothing.
    assert_eq!(
        std::fs::read(dir.join("gen/db0/server-db/table.bin")).unwrap(),
        b"tablE"
    );
}

#[tokio::test]
async fn a_cancelled_verification_ends_as_cancelled_and_an_unknown_part_fails() {
    let bundle = test_bundle();
    let directory = tempfile::tempdir().unwrap();
    write_bundle(directory.path());
    let job = Job::new(
        Arc::new(Recorder::default()),
        Task::Verify,
        &bundle,
        directory.path(),
    );
    job.cancel();
    let result = bundle::verify(&bundle, directory.path(), &[], &job).await;
    assert_eq!(result, Err(Stop::Cancelled));
    let progress = job.finish(result);
    assert_eq!(progress.phase, Phase::Cancelled);
    assert!(progress.finished());

    let progress = verify(&bundle, directory.path(), &["server-db"]).await;
    assert_eq!(progress.phase, Phase::Failed);
    assert_eq!(
        progress.error.as_deref(),
        Some("Bundle 123 has no part `server-db`")
    );
}
