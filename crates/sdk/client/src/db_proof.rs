//! Client-side fetch and verification for attested-builder DB proof bundles.

use crate::protocol::{encode_request, request_catalog, RESP_ERROR};
use crate::transport::PirTransport;
use pir_db_attest::{
    build_kind_label, display_hash_hex, hex32, BuildKind, BuildParamsV2, BuildParamsV3,
    ChainAnchor as AttestedChainAnchor, OnionQueryLayoutV2, ProofBundle, ProofDirectory,
    EVIDENCE_VERSION_V1, EVIDENCE_VERSION_V2, EVIDENCE_VERSION_V3,
};
use pir_sdk::{DatabaseCatalog, DatabaseInfo, DatabaseKind, DbSchema, PirError, PirResult};
use sha2::{Digest, Sha256};

pub const REQ_GET_DB_PROOF: u8 = 0x0a;
pub const RESP_DB_PROOF: u8 = 0x0a;
pub const REQ_GET_DB_PROOF_V2: u8 = 0x0c;
pub const RESP_DB_PROOF_V2: u8 = 0x0c;
pub const DATABASE_PROOF_BUNDLE_VERSION: u16 = 1;
pub const DATABASE_PROOF_BUNDLE_VERSION_V2: u16 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatabaseProofBundle {
    pub db_id: u8,
    pub build_evidence: Vec<u8>,
    pub root_bundle_payload: Vec<u8>,
    pub sev_snp_report: Vec<u8>,
    pub database_manifest_sha256: Vec<u8>,
    pub all_artifacts_manifest_sha256: Vec<u8>,
    pub server_db_manifest_toml: Vec<u8>,
}

impl DatabaseProofBundle {
    pub fn as_attest_bundle(&self) -> ProofBundle {
        ProofBundle {
            build_evidence: self.build_evidence.clone(),
            root_bundle_payload: self.root_bundle_payload.clone(),
            sev_snp_report: self.sev_snp_report.clone(),
            database_manifest_sha256: self.database_manifest_sha256.clone(),
            all_artifacts_manifest_sha256: self.all_artifacts_manifest_sha256.clone(),
            server_db_manifest_toml: self.server_db_manifest_toml.clone(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DatabaseProofPolicy {
    pub expected_network_magic: Option<[u8; 4]>,
    pub expected_params_hash: Option<[u8; 32]>,
    pub allowed_builder_binary_sha256: Vec<[u8; 32]>,
    pub allowed_builder_git_commits: Vec<String>,
}

impl DatabaseProofPolicy {
    pub fn mainnet() -> Self {
        Self {
            expected_network_magic: Some([0xf9, 0xbe, 0xb4, 0xd9]),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDatabaseRoots {
    pub db_id: u8,
    /// SHA-256 of the exact server database `MANIFEST.toml` whose bytes were
    /// verified by `ProofBundle::verify` against the attested build evidence.
    pub manifest_root: [u8; 32],
    pub build_kind: BuildKind,
    pub from_height: u32,
    pub from_block_hash: [u8; 32],
    pub height: u32,
    pub block_hash: [u8; 32],
    pub muhash: [u8; 32],
    pub bucket_super_root: [u8; 32],
    pub onion_super_root: [u8; 32],
    pub onion_entry_size: u32,
    pub onion_layout_v2: Option<OnionQueryLayoutV2>,
    pub params_hash: [u8; 32],
    pub network_magic: [u8; 4],
    pub builder_binary_sha256: [u8; 32],
    pub builder_git_commit: String,
}

impl VerifiedDatabaseRoots {
    pub fn manifest_root_hex(&self) -> String {
        hex32(&self.manifest_root)
    }

    pub fn block_hash_hex(&self) -> String {
        display_hash_hex(&self.block_hash)
    }

    pub fn from_block_hash_hex(&self) -> String {
        display_hash_hex(&self.from_block_hash)
    }

    pub fn muhash_hex(&self) -> String {
        display_hash_hex(&self.muhash)
    }

    pub fn bucket_super_root_hex(&self) -> String {
        hex32(&self.bucket_super_root)
    }

    pub fn onion_super_root_hex(&self) -> String {
        hex32(&self.onion_super_root)
    }
}

pub async fn fetch_database_proof(
    transport: &mut dyn PirTransport,
    db_id: u8,
) -> PirResult<DatabaseProofBundle> {
    let request = encode_request(REQ_GET_DB_PROOF, &[db_id]);
    let response = transport.roundtrip(&request).await?;
    decode_database_proof_response(&response)
}

pub async fn fetch_database_proof_v2(
    transport: &mut dyn PirTransport,
    db_id: u8,
) -> PirResult<DatabaseProofBundle> {
    let request = encode_request(REQ_GET_DB_PROOF_V2, &[db_id]);
    let response = transport.roundtrip(&request).await?;
    decode_database_proof_v2_response(&response)
}

/// Fetch a database's proof with the v2 request, and with the v1 request where
/// the server answers the v2 one with an error: a database served from a v1
/// proof directory has no v2 proof. For tools that inspect a server of either
/// generation; the query clients ask for the version they require.
pub async fn fetch_database_proof_any(
    transport: &mut dyn PirTransport,
    db_id: u8,
) -> PirResult<DatabaseProofBundle> {
    let v2_error = match fetch_database_proof_v2(transport, db_id).await {
        Err(PirError::ServerError(message)) => message,
        other => return other,
    };
    fetch_database_proof(transport, db_id)
        .await
        .map_err(|error| match error {
            PirError::ServerError(v1_error) => PirError::ServerError(format!(
                "v2 proof request: {v2_error}; v1 proof request: {v1_error}"
            )),
            other => other,
        })
}

pub async fn fetch_database_catalog(
    transport: &mut dyn PirTransport,
) -> PirResult<DatabaseCatalog> {
    request_catalog(transport, &mut Vec::new()).await
}

pub fn verify_database_proof(
    db_info: &DatabaseInfo,
    bundle: &DatabaseProofBundle,
    policy: &DatabaseProofPolicy,
) -> PirResult<VerifiedDatabaseRoots> {
    if bundle.db_id != db_info.db_id {
        return Err(proof_mismatch(
            "db_id",
            db_info.db_id.to_string(),
            bundle.db_id.to_string(),
        ));
    }

    let verified = bundle.as_attest_bundle().verify().map_err(|e| {
        PirError::VerificationFailed(format!("db proof verification failed: {}", e))
    })?;
    let mut roots = verify_against_catalog_and_policy(db_info, &verified, policy)?;
    roots.manifest_root = Sha256::digest(&bundle.server_db_manifest_toml).into();
    Ok(roots)
}

pub fn verify_database_proof_v2(
    db_info: &DatabaseInfo,
    bundle: &DatabaseProofBundle,
    policy: &DatabaseProofPolicy,
) -> PirResult<VerifiedDatabaseRoots> {
    let roots = verify_database_proof(db_info, bundle, policy)?;
    if roots.onion_layout_v2.is_none() {
        return Err(PirError::VerificationFailed(
            "database proof v2 required".into(),
        ));
    }
    Ok(roots)
}

pub fn verify_database_proof_v2_response(
    db_info: &DatabaseInfo,
    response_payload: &[u8],
    policy: &DatabaseProofPolicy,
) -> PirResult<VerifiedDatabaseRoots> {
    let bundle = decode_database_proof_v2_response(response_payload)?;
    verify_database_proof_v2(db_info, &bundle, policy)
}

pub fn decode_database_proof_response(data: &[u8]) -> PirResult<DatabaseProofBundle> {
    decode_database_proof_response_for(
        data,
        RESP_DB_PROOF,
        DATABASE_PROOF_BUNDLE_VERSION,
        "RESP_DB_PROOF (0x0a)",
    )
}

pub fn decode_database_proof_v2_response(data: &[u8]) -> PirResult<DatabaseProofBundle> {
    decode_database_proof_response_for(
        data,
        RESP_DB_PROOF_V2,
        DATABASE_PROOF_BUNDLE_VERSION_V2,
        "RESP_DB_PROOF_V2 (0x0c)",
    )
}

fn decode_database_proof_response_for(
    data: &[u8],
    expected_opcode: u8,
    expected_version: u16,
    expected_label: &'static str,
) -> PirResult<DatabaseProofBundle> {
    if data.is_empty() {
        return Err(PirError::Decode("db proof response empty".into()));
    }
    if data[0] == RESP_ERROR {
        return Err(PirError::ServerError(decode_error_message(data)));
    }
    if data[0] != expected_opcode {
        return Err(PirError::UnexpectedResponse {
            expected: expected_label,
            actual: format!("0x{:02x}", data[0]),
        });
    }
    decode_database_proof_bundle(&data[1..], expected_version)
}

fn verify_against_catalog_and_policy(
    db_info: &DatabaseInfo,
    verified: &ProofDirectory,
    policy: &DatabaseProofPolicy,
) -> PirResult<VerifiedDatabaseRoots> {
    let evidence = &verified.evidence;
    let expected_kind = match db_info.kind {
        DatabaseKind::Full => BuildKind::Snapshot,
        DatabaseKind::Delta { .. } => BuildKind::Delta,
    };
    if evidence.build_kind != expected_kind {
        return Err(proof_mismatch(
            "build_kind",
            build_kind_label(expected_kind).to_owned(),
            build_kind_label(evidence.build_kind).to_owned(),
        ));
    }
    expect_u32("height", db_info.height, evidence.anchor.height)?;
    expect_u32(
        "from_height",
        db_info.base_height(),
        evidence.from_anchor.height,
    )?;
    expect_u32(
        "index_bins_per_table",
        db_info.index_bins,
        evidence.index_bins_per_table,
    )?;
    expect_u32(
        "chunk_bins_per_table",
        db_info.chunk_bins,
        evidence.chunk_bins_per_table,
    )?;
    verify_catalog_anchor(db_info, verified)?;
    verify_catalog_query_parameters(db_info)?;
    if let Some(expected) = policy.expected_network_magic {
        expect_arr("network_magic", &expected, &evidence.network_magic)?;
    }
    if let Some(expected) = policy.expected_params_hash {
        expect_arr("params_hash", &expected, &evidence.params_hash)?;
    }
    let onion_layout_v2 = match evidence.version {
        EVIDENCE_VERSION_V1 => {
            if db_info.schema != DbSchema::V2 {
                return Err(PirError::VerificationFailed(
                    "V1 evidence cannot prove a V3 database".into(),
                ));
            }
            None
        }
        EVIDENCE_VERSION_V2 | EVIDENCE_VERSION_V3 => {
            let layout = evidence.onion_layout_v2.ok_or_else(|| {
                PirError::VerificationFailed("typed evidence missing Onion layout".into())
            })?;
            layout
                .validate()
                .map_err(|e| PirError::VerificationFailed(format!("invalid Onion layout: {e}")))?;
            if evidence.version == EVIDENCE_VERSION_V2 {
                if db_info.schema != DbSchema::V2 {
                    return Err(PirError::VerificationFailed(
                        "V2 evidence cannot prove a V3 database".into(),
                    ));
                }
                let params = BuildParamsV2 {
                    index_bins_per_table: evidence.index_bins_per_table,
                    chunk_bins_per_table: evidence.chunk_bins_per_table,
                    onion: layout,
                };
                expect_arr(
                    "params_hash_v2",
                    &params.params_hash(),
                    &evidence.params_hash,
                )?;
            } else {
                if db_info.schema != DbSchema::V3 {
                    return Err(PirError::VerificationFailed(
                        "V3 evidence cannot prove a V2 database".into(),
                    ));
                }
                let params = BuildParamsV3::current(
                    evidence.index_bins_per_table,
                    evidence.chunk_bins_per_table,
                    layout,
                );
                params.validate().map_err(|e| {
                    PirError::VerificationFailed(format!("invalid V3 build params: {e}"))
                })?;
                expect_arr(
                    "params_hash_v3",
                    &params.params_hash(),
                    &evidence.params_hash,
                )?;
            }
            Some(layout)
        }
        version => {
            return Err(PirError::VerificationFailed(format!(
                "unsupported evidence version {version}"
            )));
        }
    };
    if !policy.allowed_builder_binary_sha256.is_empty()
        && !policy
            .allowed_builder_binary_sha256
            .contains(&evidence.builder_binary_sha256)
    {
        return Err(proof_mismatch(
            "builder_binary_sha256",
            policy
                .allowed_builder_binary_sha256
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .join(","),
            hex::encode(evidence.builder_binary_sha256),
        ));
    }
    if !policy.allowed_builder_git_commits.is_empty()
        && !policy
            .allowed_builder_git_commits
            .iter()
            .any(|allowed| allowed == &evidence.builder_git_commit)
    {
        return Err(proof_mismatch(
            "builder_git_commit",
            policy.allowed_builder_git_commits.join(","),
            evidence.builder_git_commit.clone(),
        ));
    }

    Ok(VerifiedDatabaseRoots {
        db_id: db_info.db_id,
        // Filled from the exact verified bundle by `verify_database_proof`.
        manifest_root: [0; 32],
        build_kind: evidence.build_kind,
        from_height: evidence.from_anchor.height,
        from_block_hash: evidence.from_anchor.block_hash,
        height: evidence.anchor.height,
        block_hash: evidence.anchor.block_hash,
        muhash: evidence.utxo_muhash,
        bucket_super_root: evidence.bucket_super_root,
        onion_super_root: evidence.onion_super_root,
        onion_entry_size: evidence.onion_entry_size,
        onion_layout_v2,
        params_hash: evidence.params_hash,
        network_magic: evidence.network_magic,
        builder_binary_sha256: evidence.builder_binary_sha256,
        builder_git_commit: evidence.builder_git_commit.clone(),
    })
}

fn decode_database_proof_bundle(
    data: &[u8],
    expected_version: u16,
) -> PirResult<DatabaseProofBundle> {
    if data.len() < 3 {
        return Err(PirError::Decode("db proof bundle too short".into()));
    }
    let version = u16::from_le_bytes(data[0..2].try_into().unwrap());
    if version != expected_version {
        return Err(PirError::Decode(format!(
            "unsupported db proof bundle version: {}",
            version
        )));
    }
    let db_id = data[2];
    let mut pos = 3;
    let build_evidence = take_lp_bytes(data, &mut pos, "build_evidence")?;
    let root_bundle_payload = take_lp_bytes(data, &mut pos, "root_bundle_payload")?;
    let sev_snp_report = take_lp_bytes(data, &mut pos, "sev_snp_report")?;
    let database_manifest_sha256 = take_lp_bytes(data, &mut pos, "database_manifest_sha256")?;
    let all_artifacts_manifest_sha256 =
        take_lp_bytes(data, &mut pos, "all_artifacts_manifest_sha256")?;
    let server_db_manifest_toml = take_lp_bytes(data, &mut pos, "server_db_manifest_toml")?;
    if pos != data.len() {
        return Err(PirError::Decode(
            "db proof bundle has trailing bytes".into(),
        ));
    }
    Ok(DatabaseProofBundle {
        db_id,
        build_evidence,
        root_bundle_payload,
        sev_snp_report,
        database_manifest_sha256,
        all_artifacts_manifest_sha256,
        server_db_manifest_toml,
    })
}

fn take_lp_bytes(data: &[u8], pos: &mut usize, field: &'static str) -> PirResult<Vec<u8>> {
    if *pos + 4 > data.len() {
        return Err(PirError::Decode(format!(
            "{}: missing u32 length prefix",
            field
        )));
    }
    let n = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + n > data.len() {
        return Err(PirError::Decode(format!(
            "{}: body truncated: claimed {} bytes, have {}",
            field,
            n,
            data.len() - *pos
        )));
    }
    let out = data[*pos..*pos + n].to_vec();
    *pos += n;
    Ok(out)
}

fn decode_error_message(data: &[u8]) -> String {
    if data.len() >= 5 {
        let len = u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize;
        if 5 + len <= data.len() {
            return String::from_utf8_lossy(&data[5..5 + len]).into_owned();
        }
    }
    String::from_utf8_lossy(&data[1..]).into_owned()
}

fn verify_catalog_anchor(db_info: &DatabaseInfo, verified: &ProofDirectory) -> PirResult<()> {
    use pir_core::cuckoo::HeaderAnchor;

    let evidence = &verified.evidence;
    match (evidence.build_kind, db_info.chain_anchor()) {
        (BuildKind::Snapshot, Some(HeaderAnchor::Snapshot(anchor))) => {
            expect_chain_anchor(
                "catalog_anchor",
                &evidence.anchor,
                anchor.block_hash,
                anchor.block_height,
            )?;
        }
        (BuildKind::Delta, Some(HeaderAnchor::Delta(anchor))) => {
            expect_chain_anchor(
                "catalog_from_anchor",
                &evidence.from_anchor,
                anchor.from.block_hash,
                anchor.from.block_height,
            )?;
            expect_chain_anchor(
                "catalog_anchor",
                &evidence.anchor,
                anchor.to.block_hash,
                anchor.to.block_height,
            )?;
        }
        (_, None) => {
            return Err(proof_mismatch(
                "catalog_anchor",
                "chain-anchored catalog entry".into(),
                "missing or malformed catalog anchor".into(),
            ));
        }
        (BuildKind::Snapshot, Some(HeaderAnchor::Delta(_))) => {
            return Err(proof_mismatch(
                "catalog_anchor_kind",
                "snapshot".into(),
                "delta".into(),
            ));
        }
        (BuildKind::Delta, Some(HeaderAnchor::Snapshot(_))) => {
            return Err(proof_mismatch(
                "catalog_anchor_kind",
                "delta".into(),
                "snapshot".into(),
            ));
        }
    }
    Ok(())
}

/// Bind every catalog field that controls client-side query placement to the
/// chain anchor already authenticated by the database proof.
fn verify_catalog_query_parameters(db_info: &DatabaseInfo) -> PirResult<()> {
    use pir_core::cuckoo::HeaderAnchor;
    use pir_core::params::{compute_dpf_n, K, K_CHUNK};
    use pir_core::seeds::{DeltaSeeds, SnapshotSeeds};

    crate::protocol::validate_db_geometry(db_info).map_err(|err| {
        PirError::VerificationFailed(format!("db proof catalog geometry invalid: {err}"))
    })?;
    expect_usize("index_k", K, db_info.index_k as usize)?;
    expect_usize("chunk_k", K_CHUNK, db_info.chunk_k as usize)?;
    expect_usize(
        "dpf_n_index",
        compute_dpf_n(db_info.index_bins as usize) as usize,
        db_info.dpf_n_index as usize,
    )?;
    expect_usize(
        "dpf_n_chunk",
        compute_dpf_n(db_info.chunk_bins as usize) as usize,
        db_info.dpf_n_chunk as usize,
    )?;

    // DB V3 seeds live in their own domain (`seed/v2`); the two are never
    // interchangeable, so the catalog schema selects the derivation.
    let v3 = db_info.schema == DbSchema::V3;
    let (expected_tag_seed, expected_index_seed, expected_chunk_seed) = match db_info.chain_anchor()
    {
        Some(HeaderAnchor::Snapshot(anchor)) => {
            let seeds = if v3 {
                SnapshotSeeds::derive_v3(&anchor)
            } else {
                SnapshotSeeds::derive(&anchor)
            };
            (seeds.index_tag, seeds.index_master, seeds.chunk_master)
        }
        Some(HeaderAnchor::Delta(anchor)) => {
            let seeds = if v3 {
                DeltaSeeds::derive_v3(&anchor)
            } else {
                DeltaSeeds::derive(&anchor)
            };
            (seeds.index_tag, seeds.index_master, seeds.chunk_master)
        }
        None => {
            return Err(proof_mismatch(
                "catalog_anchor",
                "chain-anchored catalog entry".into(),
                "missing or malformed catalog anchor".into(),
            ));
        }
    };

    expect_u64("tag_seed", expected_tag_seed, db_info.tag_seed)?;
    expect_u64(
        "index_master_seed",
        expected_index_seed,
        db_info.index_master_seed,
    )?;
    expect_u64(
        "chunk_master_seed",
        expected_chunk_seed,
        db_info.chunk_master_seed,
    )
}

fn expect_chain_anchor(
    field: &'static str,
    expected: &AttestedChainAnchor,
    actual_hash: [u8; 32],
    actual_height: u32,
) -> PirResult<()> {
    expect_arr(field, &expected.block_hash, &actual_hash)?;
    expect_u32(field, expected.height, actual_height)
}

fn expect_u32(field: &'static str, expected: u32, actual: u32) -> PirResult<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(proof_mismatch(
            field,
            expected.to_string(),
            actual.to_string(),
        ))
    }
}

fn expect_u64(field: &'static str, expected: u64, actual: u64) -> PirResult<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(proof_mismatch(
            field,
            expected.to_string(),
            actual.to_string(),
        ))
    }
}

fn expect_usize(field: &'static str, expected: usize, actual: usize) -> PirResult<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(proof_mismatch(
            field,
            expected.to_string(),
            actual.to_string(),
        ))
    }
}

fn expect_arr<const N: usize>(
    field: &'static str,
    expected: &[u8; N],
    actual: &[u8; N],
) -> PirResult<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(proof_mismatch(
            field,
            hex::encode(expected),
            hex::encode(actual),
        ))
    }
}

fn proof_mismatch(field: &'static str, expected: String, actual: String) -> PirError {
    PirError::VerificationFailed(format!(
        "db proof {} mismatch: expected {}, got {}",
        field, expected, actual
    ))
}

#[cfg(test)]
mod tests;
