//! Verification primitives for attested-builder database build evidence.
//!
//! This crate intentionally contains only pure parsing and verification logic.
//! It does not build databases, fetch SEV-SNP reports, or talk to servers.
//!
//! # Evidence versions
//!
//! Version 3, the evidence of a DB V3 database, is the only version this
//! crate verifies: [`ProofBundle::verify`], [`evidence_digest`],
//! [`report_data_for_evidence_bytes`], [`BuildEvidence::report_data`] and
//! [`BuildParamsV3`] are for version 3 and refuse or do not exist for any
//! other.
//!
//! Versions 1 and 2 are the evidence of databases with 20-byte script keys.
//! Of them this crate keeps a codec and nothing else, for the Direct ORAM
//! image builder (`bitcoinpir-oram`), which reads the version of the
//! evidence it is given:
//!
//! - [`EVIDENCE_VERSION_V1`] and [`EVIDENCE_VERSION_V2`];
//! - [`BuildEvidence::decode`] and [`BuildEvidence::encode`] for those two
//!   versions (version 1 ends before the evidence mode and has no Onion
//!   layout);
//! - [`OnionQueryLayoutV2::current`], the Onion layout version 2 evidence
//!   decodes to, and the case of [`OnionQueryLayoutV2::validate`] for it.
//!
//! Decoded version 1 or 2 evidence is never verified: it has no digest
//! domain, no REPORT_DATA, no build parameters, and no proof bundle with it
//! verifies.

#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::path::Path;

pub use rootbundle::{BuildKind, ChainAnchor, NamedRoot, RootBundlePayload};

/// The version of build evidence this crate verifies: the evidence of a
/// DB V3 database.
pub const EVIDENCE_VERSION_V3: u16 = 3;
/// Versions of the evidence of databases with 20-byte script keys: decoded
/// and encoded, never verified (see the crate documentation).
pub const EVIDENCE_VERSION_V1: u16 = 1;
pub const EVIDENCE_VERSION_V2: u16 = 2;
pub mod v3;
pub use v3::BuildParamsV3;
pub use v3::{EVIDENCE_V3_DOMAIN, PARAMS_HASH_V3_DOMAIN, REPORT_DATA_V3_DOMAIN};
pub const MAX_STRING_LEN: usize = 4096;
pub const MAX_MEASUREMENT_LEN: usize = 4096;
pub const SEV_SNP_REPORT_DATA_OFFSET: usize = 0x50;
pub const SEV_SNP_REPORT_DATA_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum DbAttestError {
    #[error("malformed build evidence: {0}")]
    Malformed(&'static str),
    #[error("{0}")]
    Message(String),
    #[error("I/O error reading {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("root bundle: {0}")]
    RootBundle(#[from] rootbundle::BundleError),
    #[error("{field} mismatch: expected {expected}, got {actual}")]
    Mismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
}

pub type Result<T> = std::result::Result<T, DbAttestError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceMode {
    FullBuild,
    ReattestExisting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnionQueryLayoutV2 {
    pub total_packed_entries: u32,
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub entry_size: u32,
    pub index_slots_per_bin: u16,
    pub index_slot_size: u16,
    pub index_k: u16,
    pub chunk_k: u16,
    pub merkle_arity: u16,
    pub merkle_hash_bytes: u16,
    /// Levels of Merkle siblings stored at the end of every bin: 8 in DB V3,
    /// where they take the last 256 bytes; 0 in version 2 evidence, whose
    /// bins are all slots.
    pub in_bin_merkle_levels: u16,
}

/// Bytes of an Onion bin left for slots or packed UTXO data in DB V3.
pub const fn onion_v3_payload_bytes(entry_size: u32) -> u32 {
    entry_size.saturating_sub(ONION_V3_IN_BIN_MERKLE_LEVELS as u32 * 32)
}

pub const ONION_V3_IN_BIN_MERKLE_LEVELS: u16 = 8;

impl OnionQueryLayoutV2 {
    /// The layout version 2 evidence decodes to (see
    /// [`EVIDENCE_VERSION_V2`]): bins of 15-byte slots, no Merkle path. Not
    /// the layout of any evidence that verifies.
    pub fn current(
        total_packed_entries: u32,
        index_bins_per_table: u32,
        chunk_bins_per_table: u32,
        entry_size: u32,
    ) -> Self {
        Self {
            total_packed_entries,
            index_bins_per_table,
            chunk_bins_per_table,
            entry_size,
            index_slots_per_bin: (entry_size / 15) as u16,
            index_slot_size: 15,
            index_k: 75,
            chunk_k: 80,
            merkle_arity: (entry_size / 32) as u16,
            merkle_hash_bytes: 32,
            in_bin_merkle_levels: 0,
        }
    }

    /// DB V3: the same 15-byte slots, in the bin's payload, and binary
    /// Merkle trees whose bottom 8 levels of siblings are stored in the bin.
    pub fn v3(
        total_packed_entries: u32,
        index_bins_per_table: u32,
        chunk_bins_per_table: u32,
        entry_size: u32,
    ) -> Self {
        Self {
            total_packed_entries,
            index_bins_per_table,
            chunk_bins_per_table,
            entry_size,
            index_slots_per_bin: (onion_v3_payload_bytes(entry_size) / 15) as u16,
            index_slot_size: 15,
            index_k: 75,
            chunk_k: 80,
            merkle_arity: 2,
            merkle_hash_bytes: 32,
            in_bin_merkle_levels: ONION_V3_IN_BIN_MERKLE_LEVELS,
        }
    }

    /// Bytes of a bin that hold slots (INDEX) or packed UTXO data (CHUNK).
    pub fn payload_bytes(&self) -> u32 {
        self.entry_size
            .saturating_sub(self.in_bin_merkle_levels as u32 * self.merkle_hash_bytes as u32)
    }

    pub fn validate(&self) -> Result<()> {
        if self.total_packed_entries == 0
            || self.index_bins_per_table == 0
            || self.chunk_bins_per_table == 0
            || self.entry_size == 0
        {
            return Err(DbAttestError::Malformed("zero Onion query dimension"));
        }
        if self.index_k != 75 || self.chunk_k != 80 {
            return Err(DbAttestError::Malformed("unexpected Onion K"));
        }
        if self.index_slot_size != 15 {
            return Err(DbAttestError::Malformed(
                "invalid Onion index slot geometry",
            ));
        }
        // DB V3 bins end in their Merkle path; the bins of version 2
        // evidence are all slots and their trees have one sibling row per
        // bin.
        let merkle_ok = match self.in_bin_merkle_levels {
            0 => self.merkle_arity as u32 * self.merkle_hash_bytes as u32 == self.entry_size,
            ONION_V3_IN_BIN_MERKLE_LEVELS => self.merkle_arity == 2,
            _ => false,
        };
        if self.merkle_hash_bytes != 32 || !merkle_ok {
            return Err(DbAttestError::Malformed("invalid Onion Merkle geometry"));
        }
        let payload = self.payload_bytes();
        if payload == 0
            || self.index_slots_per_bin == 0
            || self.index_slots_per_bin as u32 != payload / self.index_slot_size as u32
        {
            return Err(DbAttestError::Malformed(
                "invalid Onion index slot geometry",
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_table_params(
    out: &mut Vec<u8>,
    k: u16,
    pbc_num_hashes: u16,
    bins: u32,
    slots: u16,
    cuckoo_hashes: u16,
    slot_size: u16,
    has_tag_seed: bool,
) {
    put_u16(out, k);
    put_u16(out, pbc_num_hashes);
    put_u32(out, bins);
    put_u16(out, slots);
    put_u16(out, cuckoo_hashes);
    put_u16(out, slot_size);
    out.push(compute_dpf_n(bins));
    let magic = if k == 75 {
        0xBA7C_C000_C000_0004u64
    } else {
        0xBA7C_C000_C000_0002u64
    };
    put_u64(out, magic);
    put_u16(out, if k == 75 { 40 } else { 32 });
    out.push(u8::from(has_tag_seed));
}

fn compute_dpf_n(bins: u32) -> u8 {
    if bins <= 2 {
        1
    } else {
        (32 - (bins - 1).leading_zeros()) as u8
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildEvidence {
    pub version: u16,
    pub builder_git_commit: String,
    pub builder_binary_sha256: [u8; 32],
    pub tee_platform: String,
    pub tee_image_measurement: Vec<u8>,
    pub core_version: String,
    pub snapshot_sha256: [u8; 32],
    pub snapshot_bytes: u64,
    pub network_magic: [u8; 4],
    pub build_kind: BuildKind,
    pub from_anchor: ChainAnchor,
    pub anchor: ChainAnchor,
    pub utxo_muhash: [u8; 32],
    pub dust_threshold_sats: u64,
    pub max_utxos_per_spk: u32,
    pub params_hash: [u8; 32],
    pub index_bins_per_table: u32,
    pub chunk_bins_per_table: u32,
    pub onion_entry_size: u32,
    pub bucket_super_root: [u8; 32],
    pub onion_super_root: [u8; 32],
    pub root_bundle_payload_sha256: [u8; 32],
    pub signed_root_bundle_sha256: Option<[u8; 32]>,
    pub database_manifest_sha256: [u8; 32],
    pub all_artifacts_manifest_sha256: [u8; 32],
    pub server_db_manifest_sha256: [u8; 32],
    pub evidence_mode: EvidenceMode,
    pub predecessor_evidence_sha256: Option<[u8; 32]>,
    pub predecessor_report_sha256: Option<[u8; 32]>,
    /// The Onion query layout: `Some` but in version 1 evidence.
    pub onion_layout_v2: Option<OnionQueryLayoutV2>,
}

/// The error for evidence of a version other than [`EVIDENCE_VERSION_V3`]
/// where evidence is verified.
fn unsupported_version(version: u16) -> DbAttestError {
    DbAttestError::Message(format!(
        "unsupported evidence version: {version} (only version {EVIDENCE_VERSION_V3}, the evidence of a DB V3 database, is verified)"
    ))
}

impl BuildEvidence {
    /// The bytes of the evidence, of version 1, 2 or 3. Writing them
    /// verifies nothing; only version 3 has a digest and REPORT_DATA.
    pub fn encode(&self) -> Result<Vec<u8>> {
        validate_metadata_string("builder_git_commit", &self.builder_git_commit)?;
        validate_metadata_string("tee_platform", &self.tee_platform)?;
        validate_metadata_string("core_version", &self.core_version)?;
        if self.tee_image_measurement.len() > MAX_MEASUREMENT_LEN {
            return Err(DbAttestError::Message(format!(
                "tee_image_measurement too large: {} bytes",
                self.tee_image_measurement.len()
            )));
        }

        let mut out = Vec::with_capacity(512 + self.tee_image_measurement.len());
        if !matches!(
            self.version,
            EVIDENCE_VERSION_V1 | EVIDENCE_VERSION_V2 | EVIDENCE_VERSION_V3
        ) {
            return Err(DbAttestError::Message(format!(
                "unsupported evidence version: {}",
                self.version
            )));
        }
        put_u16(&mut out, self.version);
        put_string(&mut out, &self.builder_git_commit)?;
        put_arr(&mut out, &self.builder_binary_sha256);
        put_string(&mut out, &self.tee_platform)?;
        put_bytes_with_u16_len(&mut out, &self.tee_image_measurement)?;
        put_string(&mut out, &self.core_version)?;
        put_arr(&mut out, &self.snapshot_sha256);
        put_u64(&mut out, self.snapshot_bytes);
        put_arr(&mut out, &self.network_magic);
        out.push(build_kind_to_byte(self.build_kind));
        put_anchor(&mut out, self.from_anchor);
        put_anchor(&mut out, self.anchor);
        put_arr(&mut out, &self.utxo_muhash);
        put_u64(&mut out, self.dust_threshold_sats);
        put_u32(&mut out, self.max_utxos_per_spk);
        put_arr(&mut out, &self.params_hash);
        put_u32(&mut out, self.index_bins_per_table);
        put_u32(&mut out, self.chunk_bins_per_table);
        put_u32(&mut out, self.onion_entry_size);
        put_arr(&mut out, &self.bucket_super_root);
        put_arr(&mut out, &self.onion_super_root);
        put_arr(&mut out, &self.root_bundle_payload_sha256);
        match self.signed_root_bundle_sha256 {
            Some(h) => {
                out.push(1);
                put_arr(&mut out, &h);
            }
            None => out.push(0),
        }
        put_arr(&mut out, &self.database_manifest_sha256);
        put_arr(&mut out, &self.all_artifacts_manifest_sha256);
        put_arr(&mut out, &self.server_db_manifest_sha256);
        if self.version >= EVIDENCE_VERSION_V2 {
            let layout = self
                .onion_layout_v2
                .ok_or(DbAttestError::Malformed("v2 evidence missing Onion layout"))?;
            layout.validate()?;
            let expected_levels = if self.version == EVIDENCE_VERSION_V3 {
                ONION_V3_IN_BIN_MERKLE_LEVELS
            } else {
                0
            };
            if layout.in_bin_merkle_levels != expected_levels {
                return Err(DbAttestError::Malformed(
                    "evidence version does not match the Onion Merkle layout",
                ));
            }
            if self.evidence_mode == EvidenceMode::ReattestExisting
                && (self.predecessor_evidence_sha256.is_none()
                    || self.predecessor_report_sha256.is_none())
            {
                return Err(DbAttestError::Malformed(
                    "reattest_existing evidence requires predecessor evidence and report digests",
                ));
            }
            out.push(match self.evidence_mode {
                EvidenceMode::FullBuild => 0,
                EvidenceMode::ReattestExisting => 1,
            });
            match self.predecessor_evidence_sha256 {
                Some(hash) => {
                    out.push(1);
                    put_arr(&mut out, &hash);
                }
                None => out.push(0),
            }
            match self.predecessor_report_sha256 {
                Some(hash) => {
                    out.push(1);
                    put_arr(&mut out, &hash);
                }
                None => out.push(0),
            }
            put_u32(&mut out, layout.total_packed_entries);
            put_u32(&mut out, layout.index_bins_per_table);
            put_u32(&mut out, layout.chunk_bins_per_table);
        }
        Ok(out)
    }

    /// Read evidence of version 1, 2 or 3; any other version is an error.
    /// Decoding verifies nothing: check [`BuildEvidence::version`] before
    /// relying on the result, or use [`ProofBundle::verify`], which
    /// accepts version 3 only.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let cur = &mut &bytes[..];
        let version = take_u16(cur, "version")?;
        if !matches!(
            version,
            EVIDENCE_VERSION_V1 | EVIDENCE_VERSION_V2 | EVIDENCE_VERSION_V3
        ) {
            return Err(DbAttestError::Message(format!(
                "unsupported evidence version: {version}"
            )));
        }
        let builder_git_commit = take_string(cur, "builder_git_commit")?;
        let builder_binary_sha256 = take_arr::<32>(cur, "builder_binary_sha256")?;
        let tee_platform = take_string(cur, "tee_platform")?;
        let tee_image_measurement = take_bytes_with_u16_len(cur, "tee_image_measurement")?;
        let core_version = take_string(cur, "core_version")?;
        let snapshot_sha256 = take_arr::<32>(cur, "snapshot_sha256")?;
        let snapshot_bytes = take_u64(cur, "snapshot_bytes")?;
        let network_magic = take_arr::<4>(cur, "network_magic")?;
        let build_kind = byte_to_build_kind(take_u8(cur, "build_kind")?)?;
        let from_anchor = take_anchor(cur, "from_anchor")?;
        let anchor = take_anchor(cur, "anchor")?;
        let utxo_muhash = take_arr::<32>(cur, "utxo_muhash")?;
        let dust_threshold_sats = take_u64(cur, "dust_threshold_sats")?;
        let max_utxos_per_spk = take_u32(cur, "max_utxos_per_spk")?;
        let params_hash = take_arr::<32>(cur, "params_hash")?;
        let index_bins_per_table = take_u32(cur, "index_bins_per_table")?;
        let chunk_bins_per_table = take_u32(cur, "chunk_bins_per_table")?;
        let onion_entry_size = take_u32(cur, "onion_entry_size")?;
        let bucket_super_root = take_arr::<32>(cur, "bucket_super_root")?;
        let onion_super_root = take_arr::<32>(cur, "onion_super_root")?;
        let root_bundle_payload_sha256 = take_arr::<32>(cur, "root_bundle_payload_sha256")?;
        let signed_root_bundle_sha256 = match take_u8(cur, "has_signed_root_bundle")? {
            0 => None,
            1 => Some(take_arr::<32>(cur, "signed_root_bundle_sha256")?),
            _ => {
                return Err(DbAttestError::Malformed(
                    "bad signed root bundle option tag",
                ))
            }
        };
        let database_manifest_sha256 = take_arr::<32>(cur, "database_manifest_sha256")?;
        let all_artifacts_manifest_sha256 = take_arr::<32>(cur, "all_artifacts_manifest_sha256")?;
        let server_db_manifest_sha256 = take_arr::<32>(cur, "server_db_manifest_sha256")?;
        let (
            evidence_mode,
            predecessor_evidence_sha256,
            predecessor_report_sha256,
            onion_layout_v2,
        ) = if version >= EVIDENCE_VERSION_V2 {
            let evidence_mode = match take_u8(cur, "evidence_mode")? {
                0 => EvidenceMode::FullBuild,
                1 => EvidenceMode::ReattestExisting,
                _ => return Err(DbAttestError::Malformed("unknown evidence mode")),
            };
            let predecessor = match take_u8(cur, "has_predecessor_evidence")? {
                0 => None,
                1 => Some(take_arr::<32>(cur, "predecessor_evidence_sha256")?),
                _ => {
                    return Err(DbAttestError::Malformed(
                        "bad predecessor evidence option tag",
                    ))
                }
            };
            let predecessor_report = match take_u8(cur, "has_predecessor_report")? {
                0 => None,
                1 => Some(take_arr::<32>(cur, "predecessor_report_sha256")?),
                _ => {
                    return Err(DbAttestError::Malformed(
                        "bad predecessor report option tag",
                    ))
                }
            };
            if evidence_mode == EvidenceMode::ReattestExisting
                && (predecessor.is_none() || predecessor_report.is_none())
            {
                return Err(DbAttestError::Malformed(
                    "reattest_existing evidence requires predecessor evidence and report digests",
                ));
            }
            let total_packed = take_u32(cur, "onion_total_packed_entries")?;
            let index_bins = take_u32(cur, "onion_index_bins_per_table")?;
            let chunk_bins = take_u32(cur, "onion_chunk_bins_per_table")?;
            let layout = if version == EVIDENCE_VERSION_V3 {
                OnionQueryLayoutV2::v3(total_packed, index_bins, chunk_bins, onion_entry_size)
            } else {
                OnionQueryLayoutV2::current(total_packed, index_bins, chunk_bins, onion_entry_size)
            };
            layout.validate()?;
            (evidence_mode, predecessor, predecessor_report, Some(layout))
        } else {
            (EvidenceMode::FullBuild, None, None, None)
        };
        if !cur.is_empty() {
            return Err(DbAttestError::Malformed("trailing bytes"));
        }
        let evidence = Self {
            version,
            builder_git_commit,
            builder_binary_sha256,
            tee_platform,
            tee_image_measurement,
            core_version,
            snapshot_sha256,
            snapshot_bytes,
            network_magic,
            build_kind,
            from_anchor,
            anchor,
            utxo_muhash,
            dust_threshold_sats,
            max_utxos_per_spk,
            params_hash,
            index_bins_per_table,
            chunk_bins_per_table,
            onion_entry_size,
            bucket_super_root,
            onion_super_root,
            root_bundle_payload_sha256,
            signed_root_bundle_sha256,
            database_manifest_sha256,
            all_artifacts_manifest_sha256,
            server_db_manifest_sha256,
            evidence_mode,
            predecessor_evidence_sha256,
            predecessor_report_sha256,
            onion_layout_v2,
        };
        validate_metadata_string("builder_git_commit", &evidence.builder_git_commit)?;
        validate_metadata_string("tee_platform", &evidence.tee_platform)?;
        validate_metadata_string("core_version", &evidence.core_version)?;
        if evidence.tee_image_measurement.len() > MAX_MEASUREMENT_LEN {
            return Err(DbAttestError::Message(
                "tee_image_measurement too large".into(),
            ));
        }
        Ok(evidence)
    }

    pub fn evidence_file_sha256(&self) -> Result<[u8; 32]> {
        Ok(sha256_bytes(&self.encode()?))
    }

    pub fn report_data(&self) -> Result<[u8; 64]> {
        report_data_for_evidence_bytes(self.version, &self.encode()?)
    }

    pub fn verify_root_payload(&self, payload_bytes: &[u8]) -> Result<RootBundlePayload> {
        expect_hash(
            "root_bundle_payload_sha256",
            self.root_bundle_payload_sha256,
            sha256_bytes(payload_bytes),
        )?;
        let payload = RootBundlePayload::decode(payload_bytes)?;
        expect_arr("network_magic", self.network_magic, payload.network_magic)?;
        if self.build_kind != payload.build_kind {
            return Err(DbAttestError::Mismatch {
                field: "build_kind",
                expected: build_kind_label(self.build_kind).to_owned(),
                actual: build_kind_label(payload.build_kind).to_owned(),
            });
        }
        expect_anchor("from_anchor", self.from_anchor, payload.from_anchor)?;
        expect_anchor("anchor", self.anchor, payload.anchor)?;
        expect_hash("utxo_muhash", self.utxo_muhash, payload.utxo_muhash)?;
        expect_u64(
            "dust_threshold_sats",
            self.dust_threshold_sats,
            payload.dust_threshold_sats,
        )?;
        expect_u32(
            "max_utxos_per_spk",
            self.max_utxos_per_spk,
            payload.max_utxos_per_spk,
        )?;
        expect_hash("params_hash", self.params_hash, payload.params_hash)?;
        let bucket = payload
            .root("merkle/bucket/super_root")
            .ok_or(DbAttestError::Malformed(
                "payload missing bucket super root",
            ))?;
        let onion = payload
            .root("merkle/onion/super_root")
            .ok_or(DbAttestError::Malformed("payload missing onion super root"))?;
        expect_hash("bucket_super_root", self.bucket_super_root, *bucket)?;
        expect_hash("onion_super_root", self.onion_super_root, *onion)?;
        Ok(payload)
    }

    pub fn verify_sev_snp_report_data(&self, report: &[u8]) -> Result<()> {
        let actual = extract_sev_snp_report_data(report)?;
        let expected = self.report_data()?;
        expect_arr("sev_snp_report_data", expected, actual)
    }
}

#[derive(Clone, Debug)]
pub struct ProofDirectory {
    pub evidence: BuildEvidence,
    pub root_bundle_payload: RootBundlePayload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofBundle {
    pub build_evidence: Vec<u8>,
    pub root_bundle_payload: Vec<u8>,
    pub sev_snp_report: Vec<u8>,
    pub database_manifest_sha256: Vec<u8>,
    pub all_artifacts_manifest_sha256: Vec<u8>,
    pub server_db_manifest_toml: Vec<u8>,
}

impl ProofBundle {
    /// Verify the bundle of a DB V3 database: version 3 evidence, bound by
    /// the SEV-SNP report, and the files the evidence binds. Evidence of
    /// any other version is refused.
    pub fn verify(&self) -> Result<ProofDirectory> {
        let evidence = BuildEvidence::decode(&self.build_evidence)?;
        if evidence.version != EVIDENCE_VERSION_V3 {
            return Err(unsupported_version(evidence.version));
        }
        expect_hash(
            "build_evidence_file_sha256",
            evidence.evidence_file_sha256()?,
            sha256_bytes(&self.build_evidence),
        )?;

        let root_bundle_payload = evidence.verify_root_payload(&self.root_bundle_payload)?;
        expect_hash(
            "database_manifest_sha256",
            evidence.database_manifest_sha256,
            sha256_bytes(&self.database_manifest_sha256),
        )?;
        expect_hash(
            "all_artifacts_manifest_sha256",
            evidence.all_artifacts_manifest_sha256,
            sha256_bytes(&self.all_artifacts_manifest_sha256),
        )?;
        expect_hash(
            "server_db_manifest_sha256",
            evidence.server_db_manifest_sha256,
            sha256_bytes(&self.server_db_manifest_toml),
        )?;
        evidence.verify_sev_snp_report_data(&self.sev_snp_report)?;

        Ok(ProofDirectory {
            evidence,
            root_bundle_payload,
        })
    }
}

impl ProofDirectory {
    pub fn load_and_verify(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        ProofBundle {
            build_evidence: read_file(path.join("build-evidence.bin"))?,
            root_bundle_payload: read_file(path.join("root-bundle-payload.bin"))?,
            sev_snp_report: read_file(path.join("build-evidence.sev-snp-report.bin"))?,
            database_manifest_sha256: read_file(path.join("database.manifest.sha256"))?,
            all_artifacts_manifest_sha256: read_file(path.join("all-artifacts.manifest.sha256"))?,
            server_db_manifest_toml: read_file(path.join("server-db").join("MANIFEST.toml"))?,
        }
        .verify()
    }
}

/// The digest of version 3 evidence. Evidence of another version has none.
pub fn evidence_digest(version: u16, evidence_bytes: &[u8]) -> Result<[u8; 32]> {
    if version != EVIDENCE_VERSION_V3 {
        return Err(unsupported_version(version));
    }
    let mut h = Sha256::new();
    h.update(EVIDENCE_V3_DOMAIN);
    h.update(evidence_bytes);
    Ok(h.finalize().into())
}

/// The SEV-SNP REPORT_DATA of version 3 evidence. Evidence of another
/// version has none.
pub fn report_data_for_evidence_bytes(version: u16, evidence_bytes: &[u8]) -> Result<[u8; 64]> {
    let evidence_hash = evidence_digest(version, evidence_bytes)?;
    let mut high = Sha256::new();
    high.update(REPORT_DATA_V3_DOMAIN);
    high.update(evidence_hash);
    let high: [u8; 32] = high.finalize().into();

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&evidence_hash);
    out[32..].copy_from_slice(&high);
    Ok(out)
}

pub fn extract_sev_snp_report_data(report: &[u8]) -> Result<[u8; 64]> {
    if report.len() < SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN {
        return Err(DbAttestError::Message(format!(
            "SEV-SNP report too short for REPORT_DATA: {} bytes",
            report.len()
        )));
    }
    Ok(
        report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN]
            .try_into()
            .unwrap(),
    )
}

pub fn display_hash_hex(internal: &[u8; 32]) -> String {
    let mut h = *internal;
    h.reverse();
    hex::encode(h)
}

pub fn hex32(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

pub fn build_kind_label(kind: BuildKind) -> &'static str {
    match kind {
        BuildKind::Snapshot => "snapshot",
        BuildKind::Delta => "delta",
    }
}

fn validate_metadata_string(name: &str, value: &str) -> Result<()> {
    if value.len() > MAX_STRING_LEN {
        return Err(DbAttestError::Message(format!(
            "{name} too long: {} bytes",
            value.len()
        )));
    }
    if value.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
        return Err(DbAttestError::Message(format!(
            "{name} must not contain newline or NUL"
        )));
    }
    Ok(())
}

fn put_u16(out: &mut Vec<u8>, n: u16) {
    out.extend_from_slice(&n.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_le_bytes());
}

fn put_arr<const N: usize>(out: &mut Vec<u8>, bytes: &[u8; N]) {
    out.extend_from_slice(bytes);
}

fn put_string(out: &mut Vec<u8>, value: &str) -> Result<()> {
    validate_metadata_string("string", value)?;
    put_bytes_with_u16_len(out, value.as_bytes())
}

fn put_bytes_with_u16_len(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len: u16 = bytes.len().try_into().map_err(|_| {
        DbAttestError::Message(format!("byte field too large: {} bytes", bytes.len()))
    })?;
    put_u16(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_anchor(out: &mut Vec<u8>, anchor: ChainAnchor) {
    out.extend_from_slice(&anchor.block_hash);
    put_u32(out, anchor.height);
}

fn take<'a>(cur: &mut &'a [u8], n: usize, what: &'static str) -> Result<&'a [u8]> {
    if cur.len() < n {
        return Err(DbAttestError::Malformed(what));
    }
    let (head, rest) = cur.split_at(n);
    *cur = rest;
    Ok(head)
}

fn take_arr<const N: usize>(cur: &mut &[u8], what: &'static str) -> Result<[u8; N]> {
    Ok(take(cur, N, what)?.try_into().unwrap())
}

fn take_u8(cur: &mut &[u8], what: &'static str) -> Result<u8> {
    Ok(take_arr::<1>(cur, what)?[0])
}

fn take_u16(cur: &mut &[u8], what: &'static str) -> Result<u16> {
    Ok(u16::from_le_bytes(take_arr::<2>(cur, what)?))
}

fn take_u32(cur: &mut &[u8], what: &'static str) -> Result<u32> {
    Ok(u32::from_le_bytes(take_arr::<4>(cur, what)?))
}

fn take_u64(cur: &mut &[u8], what: &'static str) -> Result<u64> {
    Ok(u64::from_le_bytes(take_arr::<8>(cur, what)?))
}

fn take_string(cur: &mut &[u8], what: &'static str) -> Result<String> {
    let bytes = take_bytes_with_u16_len(cur, what)?;
    let value = String::from_utf8(bytes)
        .map_err(|_| DbAttestError::Message(format!("{what} is not UTF-8")))?;
    validate_metadata_string(what, &value)?;
    Ok(value)
}

fn take_bytes_with_u16_len(cur: &mut &[u8], what: &'static str) -> Result<Vec<u8>> {
    let len = take_u16(cur, what)? as usize;
    Ok(take(cur, len, what)?.to_vec())
}

fn take_anchor(cur: &mut &[u8], what: &'static str) -> Result<ChainAnchor> {
    Ok(ChainAnchor {
        block_hash: take_arr::<32>(cur, what)?,
        height: take_u32(cur, what)?,
    })
}

fn build_kind_to_byte(kind: BuildKind) -> u8 {
    match kind {
        BuildKind::Snapshot => 0,
        BuildKind::Delta => 1,
    }
}

fn byte_to_build_kind(b: u8) -> Result<BuildKind> {
    match b {
        0 => Ok(BuildKind::Snapshot),
        1 => Ok(BuildKind::Delta),
        _ => Err(DbAttestError::Message(format!("unknown build kind: {b}"))),
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn read_file(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    let path = path.as_ref();
    std::fs::read(path).map_err(|source| DbAttestError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn expect_hash(field: &'static str, expected: [u8; 32], actual: [u8; 32]) -> Result<()> {
    expect_arr(field, expected, actual)
}

fn expect_arr<const N: usize>(
    field: &'static str,
    expected: [u8; N],
    actual: [u8; N],
) -> Result<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(DbAttestError::Mismatch {
            field,
            expected: hex::encode(expected),
            actual: hex::encode(actual),
        })
    }
}

fn expect_anchor(field: &'static str, expected: ChainAnchor, actual: ChainAnchor) -> Result<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(DbAttestError::Mismatch {
            field,
            expected: format!(
                "{}:{}",
                display_hash_hex(&expected.block_hash),
                expected.height
            ),
            actual: format!("{}:{}", display_hash_hex(&actual.block_hash), actual.height),
        })
    }
}

fn expect_u32(field: &'static str, expected: u32, actual: u32) -> Result<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(DbAttestError::Mismatch {
            field,
            expected: expected.to_string(),
            actual: actual.to_string(),
        })
    }
}

fn expect_u64(field: &'static str, expected: u64, actual: u64) -> Result<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(DbAttestError::Mismatch {
            field,
            expected: expected.to_string(),
            actual: actual.to_string(),
        })
    }
}

#[cfg(test)]
mod tests;
