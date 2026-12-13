#![cfg(unix)]

//! Byte-for-byte pins of `build-direct` on fixed DB V3 inputs: every output
//! file of a reproducible build, and of a strict build what does not depend
//! on its secret seed. A change to any of these digests changes what a
//! Direct ORAM server stores and opens.

use bitcoinpir_oram::{DirectOramDatasetBindingV2, DirectTableMetadata};
use pir_db_attest::{
    BuildEvidence, BuildKind, ChainAnchor, EvidenceMode, OnionQueryLayoutV2, EVIDENCE_VERSION_V3,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;

const INDEX_RECORDS: u32 = 200;
const INDEX_RECORD_SIZE: usize = 37;
const CHUNK_RECORDS: usize = 600;
const CHUNK_RECORD_SIZE: usize = 40;
const INDEX_SEED: u64 = 8_030_603_977_422_561_841;
const MUHASH: [u8; 32] = [0x30; 32];

const INPUT_SHA256: &[(&str, &str)] = &[
    (
        "input/MANIFEST.toml",
        "0c5eab0f925f3ab59734d7d15d3108098dc55be4fe770ee91527a4a5e9ebbb34",
    ),
    (
        "input/build-evidence.bin",
        "3c4e345e98327a28d07fd829401de55f221c521facaecc2047f15f37fd6f0923",
    ),
    (
        "input/root-bundle-payload.bin",
        "d7fae2fd63cdad8da1e4d29044350cb6ad21badca2fe0cea4e8e7b991ec9647b",
    ),
    (
        "input/utxo_chunks_index_nodust.bin",
        "50a73f04b9a80d07a9b6e3608389bc4a80a6729f90fe410fb1cc2e142a4468e2",
    ),
    (
        "input/utxo_chunks_nodust.bin",
        "f8d7865f272c2277ca075f856a1f601773b62446ffe12c217fe6243c43526ceb",
    ),
];

/// Every file a build without `--encrypted` and with `--seed-hex` writes.
const REPRODUCIBLE_OUTPUT_SHA256: &[(&str, &str)] = &[
    (
        "repro/bulk/direct-chunk.meta.hash.oram",
        "19a7cb45a80438a265635b41623531b1d5ddcd0e8a509a880d9b5a261d2f402a",
    ),
    (
        "repro/bulk/direct-chunk.meta.oram",
        "446734e192d8e8a01c57d5fd7f9618df9881e2018b2dfe52c77ff75ff5bbe7e2",
    ),
    (
        "repro/bulk/direct-chunk.payload.hash.oram",
        "1c309f8008956117d8607bbd8c3972dac22033653d906b2e8d0dcd9f38acd033",
    ),
    (
        "repro/bulk/direct-chunk.payload.oram",
        "0af0fad1a6b0efbf5d0cf4e2456380deb6012441e6c055385102918f32be47d8",
    ),
    (
        "repro/bulk/direct-index.meta.hash.oram",
        "b4aeef608a970acd57d970575fe850623be60079a57e8d784430f54965c65fb4",
    ),
    (
        "repro/bulk/direct-index.meta.oram",
        "2fc1ecf3e024fccafd0d8a02cf24c83e4113ff3195942e9b0e395a63cbd97c67",
    ),
    (
        "repro/bulk/direct-index.payload.hash.oram",
        "e5dcd54ec3a097ddd690c48c7923fafc854ae6d6ade300fcbddb906a04c9a20d",
    ),
    (
        "repro/bulk/direct-index.payload.oram",
        "41d6423f57c2cf9f6025df9eb1204aab97adcb8316f556284c46a1d0035e2275",
    ),
    (
        "repro/bulk/oram-build-evidence.bin",
        "86161dbc958c5d22e91f9f26a7152cca8cfd58760fb865bd2493b57fe6ac0037",
    ),
    (
        "repro/bulk/oram-build-evidence.json",
        "667f0fa197e21aacde98a02b13eb62453917c126310016cd303d1fbbf911c645",
    ),
    (
        "repro/trusted/direct-chunk.auth.state",
        "c35f6277d22d415668c2f055bf12c68c728ea5571183c121c28a9139e7da1b03",
    ),
    (
        "repro/trusted/direct-chunk.metadata",
        "7b315f3b183f75b326e20a1bd2eff31ba92414f3eaad0371e8caf5c33a4a27f3",
    ),
    (
        "repro/trusted/direct-chunk.state",
        "9de04e782725e52d3771f0e88bb713555380d657d9dd608fbf4d265fcf97c7ce",
    ),
    (
        "repro/trusted/direct-index.auth.state",
        "4151e0f1279ba640c6423d19e04ad3bb262a35622f2694059fb69bea358fcbfd",
    ),
    (
        "repro/trusted/direct-index.metadata",
        "d041fe76739ca2779b1196d626345e766d492fb3a854eb8664f0a63003002d3d",
    ),
    (
        "repro/trusted/direct-index.state",
        "e6a3779ba4bc5c2478f0d35ac36595e1b3b45871a3e14e234b7b971a3e0e1abf",
    ),
];

/// The metadata of a strict build. Its images, controller states and the
/// digests of them in the build evidence follow the secret seed and the
/// random page nonces, and differ between two runs.
const STRICT_METADATA_SHA256: &[(&str, &str)] = &[
    (
        "strict/trusted/direct-chunk.metadata",
        "7b315f3b183f75b326e20a1bd2eff31ba92414f3eaad0371e8caf5c33a4a27f3",
    ),
    (
        "strict/trusted/direct-index.metadata",
        "d041fe76739ca2779b1196d626345e766d492fb3a854eb8664f0a63003002d3d",
    ),
];

/// SHA-256 of the canonical encoding of the inputs' dataset binding.
const DATASET_BINDING_DIGEST: &str =
    "592a2edb12f776c47a3360dfbe41e6bbc057a53ed98edd4a9ca564b8d327e824";

#[test]
fn reproducible_build_writes_the_pinned_bytes() {
    let root = tempfile::tempdir().unwrap();
    let inputs = write_inputs(root.path());
    let seed_hex = "c3".repeat(32);
    run_build(root.path(), "repro", &inputs, &["--seed-hex", &seed_hex]);
    assert_eq!(
        file_digests(root.path(), "repro"),
        pinned(REPRODUCIBLE_OUTPUT_SHA256)
    );

    // Both metadata files carry the one dataset binding of the inputs.
    let binding = inputs.binding;
    assert_eq!(
        hex::encode(sha256(&binding.encode_canonical())),
        DATASET_BINDING_DIGEST
    );
    assert_eq!(hex::encode(binding.digest()), DATASET_BINDING_DIGEST);
    for level in ["direct-index", "direct-chunk"] {
        let metadata = DirectTableMetadata::load(
            root.path()
                .join("repro/trusted")
                .join(format!("{level}.metadata")),
        )
        .unwrap();
        assert_eq!(metadata.version, 3);
        assert_eq!(metadata.script_hash_len, 32);
        assert_eq!(*metadata.require_dataset_binding_v2().unwrap(), binding);
    }
}

#[test]
fn strict_build_writes_the_pinned_metadata_and_evidence_of_its_inputs() {
    let root = tempfile::tempdir().unwrap();
    let inputs = write_inputs(root.path());
    let page_key_hex = "b7".repeat(32);
    run_build(
        root.path(),
        "strict",
        &inputs,
        &[
            "--encrypted",
            "--key-hex",
            &page_key_hex,
            "--strict-source-binding",
        ],
    );
    let digests = file_digests(root.path(), "strict");
    for (path, sha256) in STRICT_METADATA_SHA256 {
        assert!(
            digests.contains(&((*path).to_owned(), (*sha256).to_owned())),
            "{path}: {digests:#?}"
        );
    }
    assert_eq!(
        digests
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        REPRODUCIBLE_OUTPUT_SHA256
            .iter()
            .map(|(path, _)| path.replacen("repro/", "strict/", 1))
            .collect::<Vec<_>>()
    );

    let evidence: serde_json::Value = serde_json::from_slice(
        &fs::read(root.path().join("strict/bulk/oram-build-evidence.json")).unwrap(),
    )
    .unwrap();
    let artifact = |name: &str| {
        let sha256 = INPUT_SHA256
            .iter()
            .find(|(path, _)| path.ends_with(name))
            .unwrap()
            .1;
        serde_json::json!({
            "path": format!("input/{name}"),
            "file_name": name,
            "sha256": sha256,
            "bytes": fs::metadata(root.path().join("input").join(name)).unwrap().len(),
        })
    };
    let source = |level: &str, name: &str, records: usize, record_size: usize| {
        let mut source = artifact(name);
        let fields = source.as_object_mut().unwrap();
        fields.remove("file_name");
        fields.insert("level".into(), level.into());
        fields.insert("records".into(), records.into());
        fields.insert("record_size".into(), record_size.into());
        source
    };
    assert_eq!(evidence["version"], 2);
    assert_eq!(evidence["build"], "bitcoinpir-oram/direct-build");
    assert_eq!(evidence["strict_source_binding"], true);
    assert_eq!(
        evidence["db_certification"],
        serde_json::json!({
            "build_kind": "snapshot",
            "network_magic_hex": "f9beb4d9",
            "from_anchor": { "height": 0, "block_hash_hex": "00".repeat(32) },
            "anchor": { "height": 976_083, "block_hash_hex": "10".repeat(32) },
            "from_muhash_hex": null,
            "to_muhash_hex": "30".repeat(32),
        })
    );
    assert_eq!(
        evidence["db_build_evidence"],
        artifact("build-evidence.bin")
    );
    assert_eq!(evidence["server_db_manifest"], artifact("MANIFEST.toml"));
    assert_eq!(
        evidence["root_bundle_payload"],
        artifact("root-bundle-payload.bin")
    );
    assert_eq!(evidence["from_bhtm_leaf_proof"], serde_json::Value::Null);
    assert_eq!(
        evidence["source_files"],
        serde_json::json!({
            "index": source(
                "index",
                "utxo_chunks_index_nodust.bin",
                INDEX_RECORDS as usize,
                INDEX_RECORD_SIZE,
            ),
            "chunks": source(
                "chunk",
                "utxo_chunks_nodust.bin",
                CHUNK_RECORDS,
                CHUNK_RECORD_SIZE,
            ),
        })
    );
    assert_eq!(
        evidence["oram_params"],
        serde_json::json!({
            "pack": 16,
            "leaf_divisor": 2,
            "bucket_size": 2,
            "stash_capacity": 128,
            "cache_levels": 0,
            "auth_store": true,
            "auth_layout": "sidecar",
            "auth_trusted_levels": 1,
            "auth_hash_page_size": 4096,
            "index_slots_per_bin": 4,
            "index_hash_fns": 2,
            "index_load_factor": 0.95,
            "index_seed": INDEX_SEED,
            "oram_rng_seed_source": "os_rng",
        })
    );
}

/// `build-direct` has one input schema and no option to choose one.
#[test]
fn build_direct_has_no_schema_option() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_oramctl"))
        .current_dir(root.path())
        .args([
            "build-direct",
            "--index-file",
            "input/utxo_chunks_index_nodust.bin",
            "--chunks-file",
            "input/utxo_chunks_nodust.bin",
            "--schema-v3",
            "--out-dir",
            "bulk",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("unexpected argument '--schema-v3'"),
        "{stderr}"
    );
    assert!(!root.path().join("bulk").exists());
}

struct Inputs {
    index_sha256: [u8; 32],
    chunk_sha256: [u8; 32],
    binding: DirectOramDatasetBindingV2,
}

/// Write the DB V3 inputs under `root/input` and check they are the pinned
/// ones.
fn write_inputs(root: &Path) -> Inputs {
    let dir = root.join("input");
    fs::create_dir_all(&dir).unwrap();

    let mut index = Vec::with_capacity(INDEX_RECORDS as usize * INDEX_RECORD_SIZE);
    for record in 0..INDEX_RECORDS {
        let mut preimage = b"bitcoinpir-oram/db-v3-pin/index".to_vec();
        preimage.extend_from_slice(&record.to_le_bytes());
        index.extend_from_slice(&sha256(&preimage));
        index.extend_from_slice(&(record * 3).to_le_bytes());
        index.push((record % 3 + 1) as u8);
    }
    let mut chunks = Vec::with_capacity(CHUNK_RECORDS * CHUNK_RECORD_SIZE);
    for chunk in 0..CHUNK_RECORDS {
        chunks.extend((0..CHUNK_RECORD_SIZE).map(|offset| (chunk * 131 + offset * 7 + 3) as u8));
    }
    let index_sha256 = sha256(&index);
    let chunk_sha256 = sha256(&chunks);

    let payload = root_payload();
    let manifest = format!(
        "[manifest]\nversion = 1\n\n[direct_oram]\nversion = 2\nscript_hash_len = 32\n\
         index_sha256 = \"{}\"\nindex_bytes = {}\nindex_records = {INDEX_RECORDS}\n\
         chunk_sha256 = \"{}\"\nchunk_bytes = {}\nchunk_records = {CHUNK_RECORDS}\n\
         index_slots_per_bin = 4\nindex_hash_fns = 2\nindex_load_factor_ppb = 950000000\n\
         index_seed = {INDEX_SEED}\n\n[files]\n",
        hex::encode(index_sha256),
        index.len(),
        hex::encode(chunk_sha256),
        chunks.len(),
    );
    let evidence = BuildEvidence {
        version: EVIDENCE_VERSION_V3,
        builder_git_commit: "db-v3-pin".into(),
        builder_binary_sha256: [0x80; 32],
        tee_platform: "test".into(),
        tee_image_measurement: Vec::new(),
        core_version: "test".into(),
        snapshot_sha256: [0x81; 32],
        snapshot_bytes: (index.len() + chunks.len()) as u64,
        network_magic: [0xf9, 0xbe, 0xb4, 0xd9],
        build_kind: BuildKind::Snapshot,
        from_anchor: ChainAnchor {
            block_hash: [0; 32],
            height: 0,
        },
        anchor: ChainAnchor {
            block_hash: [0x10; 32],
            height: 976_083,
        },
        utxo_muhash: MUHASH,
        dust_threshold_sats: 576,
        max_utxos_per_spk: 100,
        params_hash: [0x20; 32],
        index_bins_per_table: 1,
        chunk_bins_per_table: 1,
        onion_entry_size: 3_840,
        bucket_super_root: [0x30; 32],
        onion_super_root: [0x40; 32],
        root_bundle_payload_sha256: sha256(&payload),
        signed_root_bundle_sha256: None,
        database_manifest_sha256: [0x50; 32],
        all_artifacts_manifest_sha256: [0x60; 32],
        server_db_manifest_sha256: sha256(manifest.as_bytes()),
        evidence_mode: EvidenceMode::FullBuild,
        predecessor_evidence_sha256: None,
        predecessor_report_sha256: None,
        onion_layout_v2: Some(OnionQueryLayoutV2::v3(1, 1, 1, 3_840)),
    };

    fs::write(dir.join("utxo_chunks_index_nodust.bin"), &index).unwrap();
    fs::write(dir.join("utxo_chunks_nodust.bin"), &chunks).unwrap();
    fs::write(dir.join("root-bundle-payload.bin"), &payload).unwrap();
    fs::write(dir.join("MANIFEST.toml"), manifest.as_bytes()).unwrap();
    fs::write(dir.join("build-evidence.bin"), evidence.encode().unwrap()).unwrap();
    assert_eq!(file_digests(root, "input"), pinned(INPUT_SHA256));

    Inputs {
        index_sha256,
        chunk_sha256,
        binding: DirectOramDatasetBindingV2 {
            server_db_manifest_sha256: sha256(manifest.as_bytes()),
            index_sha256,
            index_bytes: index.len() as u64,
            index_records: INDEX_RECORDS as u64,
            chunk_sha256,
            chunk_bytes: chunks.len() as u64,
            chunk_records: CHUNK_RECORDS as u64,
            index_slots_per_bin: 4,
            index_hash_fns: 2,
            index_load_factor_ppb: 950_000_000,
            index_seed: INDEX_SEED,
            script_hash_len: 32,
        },
    }
}

/// Run `oramctl build-direct` in `root` with relative paths, so no output
/// depends on where the test runs, into `<mode>/bulk` and `<mode>/trusted`.
/// The Direct ORAM parameters are those of the production run script.
fn run_build(root: &Path, mode: &str, inputs: &Inputs, mode_args: &[&str]) {
    let out_dir = format!("{mode}/bulk");
    let trusted_dir = format!("{mode}/trusted");
    let index_seed = INDEX_SEED.to_string();
    let muhash = display_hash(MUHASH);
    let index_sha256 = hex::encode(inputs.index_sha256);
    let chunk_sha256 = hex::encode(inputs.chunk_sha256);
    let output = Command::new(env!("CARGO_BIN_EXE_oramctl"))
        .current_dir(root)
        .args([
            "build-direct",
            "--index-file",
            "input/utxo_chunks_index_nodust.bin",
            "--chunks-file",
            "input/utxo_chunks_nodust.bin",
            "--out-dir",
            &out_dir,
            "--trusted-state-dir",
            &trusted_dir,
            "--level",
            "all",
            "--pack",
            "16",
            "--leaf-divisor",
            "2",
            "--bucket-size",
            "2",
            "--stash-capacity",
            "128",
            "--cache-levels",
            "0",
            "--index-slots-per-bin",
            "4",
            "--index-hash-fns",
            "2",
            "--index-load-factor",
            "0.95",
            "--index-seed",
            &index_seed,
            "--auth-store",
            "--auth-layout",
            "sidecar",
            "--auth-trusted-levels",
            "1",
            "--auth-hash-page-size",
            "4096",
            "--db-build-evidence",
            "input/build-evidence.bin",
            "--server-db-manifest",
            "input/MANIFEST.toml",
            "--root-bundle-payload",
            "input/root-bundle-payload.bin",
            "--expected-muhash",
            &muhash,
            "--expected-index-sha256",
            &index_sha256,
            "--expected-chunks-sha256",
            &chunk_sha256,
        ])
        .args(mode_args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{mode} build failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn root_payload() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&[0xf9, 0xbe, 0xb4, 0xd9]);
    out.push(0);
    out.extend_from_slice(&[0; 32]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0x10; 32]);
    out.extend_from_slice(&976_083u32.to_le_bytes());
    out.extend_from_slice(&MUHASH);
    out.extend_from_slice(&576u64.to_le_bytes());
    out.extend_from_slice(&100u32.to_le_bytes());
    out.extend_from_slice(&[0x20; 32]);
    out.extend_from_slice(&1_780_000_000i64.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    let label = b"dpf/index/super_root";
    out.push(label.len() as u8);
    out.extend_from_slice(label);
    out.extend_from_slice(&[0x70; 32]);
    out
}

/// `(path relative to root, SHA-256)` of every file under `root/dir`, sorted.
fn file_digests(root: &Path, dir: &str) -> Vec<(String, String)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push((
                    path.strip_prefix(root)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                    hex::encode(sha256(&fs::read(&path).unwrap())),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &root.join(dir), &mut out);
    out.sort();
    out
}

fn pinned(table: &[(&str, &str)]) -> Vec<(String, String)> {
    table
        .iter()
        .map(|(path, sha256)| ((*path).to_owned(), (*sha256).to_owned()))
        .collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn display_hash(mut hash: [u8; 32]) -> String {
    hash.reverse();
    hex::encode(hash)
}
