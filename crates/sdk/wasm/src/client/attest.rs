use super::*;

// ─── WasmAttestVerification ────────────────────────────────────────────────

/// JS-visible result of a `WasmDpfClient.attest()` (or
/// `WasmHarmonyClient.attest()`) call.
///
/// Carries the server's self-reported binary hash + git rev + per-DB
/// manifest roots + V2 channel pubkey, plus the SEV-SNP report binding
/// status. The raw `sevSnpReport` bytes are also exposed so a future
/// browser-side AMD VCEK chain verifier (Slice D) can authenticate the
/// signature without re-fetching the report.
///
/// Caller workflow:
/// 1. `await client.attest(serverIndex)` → this object.
/// 2. Read `sevStatus` — if `"reportDataMatch"`, the server's
///    self-reported state is internally consistent with the chip-
///    signed REPORT_DATA. Anything else means "do not trust the
///    self-reported fields".
/// 3. (Slice D) Verify `sevSnpReport` against AMD's VCEK chain to
///    prove the report itself is signed by real silicon.
/// 4. `await client.upgradeToSecureChannel(attest0.serverStaticPub,
///    attest1.serverStaticPub)` — wraps both connections with the
///    AEAD frame layer.
#[wasm_bindgen]
pub struct WasmAttestVerification {
    pub(super) inner: AttestVerification,
    /// The server's ML-KEM-768 encapsulation key when this is a hybrid
    /// attestation (`REQ_ATTEST_V3`), whose REPORT_DATA binds it too.
    server_static_kem_ek: Option<Box<[u8; MLKEM768_EK_LEN]>>,
}

impl WasmAttestVerification {
    pub(crate) fn from_inner(inner: AttestVerification) -> Self {
        Self {
            inner,
            server_static_kem_ek: None,
        }
    }

    /// A hybrid attestation as the same handle. `sev_status` and
    /// `expected_report_data_hash` were computed over the V3 REPORT_DATA
    /// layout, so every check on the report (binding status, VCEK chain,
    /// policy, MEASUREMENT) applies unchanged, and the ML-KEM-768 key that
    /// layout also binds rides along.
    pub(crate) fn from_v3(verified: AttestV3Verification) -> Self {
        let response = verified.response;
        Self {
            inner: AttestVerification {
                nonce: verified.nonce,
                response: AttestResponse {
                    sev_snp_report: response.sev_snp_report,
                    manifest_roots: response.manifest_roots,
                    binary_sha256: response.binary_sha256,
                    server_static_pub: response.server_static_pub,
                    git_rev: response.git_rev,
                    ark_pem: response.ark_pem,
                    ask_pem: response.ask_pem,
                    vcek_pem: response.vcek_pem,
                },
                expected_report_data_hash: verified.expected_report_data_hash,
                sev_status: verified.sev_status,
            },
            server_static_kem_ek: Some(response.server_static_kem_ek),
        }
    }

    /// The ML-KEM-768 key of a hybrid attestation.
    pub(crate) fn kem_ek(&self) -> Option<&[u8; MLKEM768_EK_LEN]> {
        self.server_static_kem_ek.as_deref()
    }
}

#[wasm_bindgen]
impl WasmAttestVerification {
    /// 32-byte client nonce sent in REQ_ATTEST. Hex-encoded.
    #[wasm_bindgen(getter, js_name = nonceHex)]
    pub fn nonce_hex(&self) -> String {
        hex_encode(&self.inner.nonce)
    }

    /// SEV-SNP REPORT_DATA binding status as a string. One of:
    /// `"noSevHost"`, `"reportDataMatch"`, `"reportDataMismatch"`,
    /// `"malformedReport"`. Use this to decide whether the
    /// self-reported fields below are trustworthy.
    #[wasm_bindgen(getter, js_name = sevStatus)]
    pub fn sev_status(&self) -> String {
        match self.inner.sev_status {
            SevStatus::NoSevHost => "noSevHost",
            SevStatus::ReportDataMatch => "reportDataMatch",
            SevStatus::ReportDataMismatch => "reportDataMismatch",
            SevStatus::MalformedReport => "malformedReport",
        }
        .to_string()
    }

    /// SHA-256 of the running `unified_server` binary (server-side
    /// self-report). Hex-encoded. Trusted only if `sevStatus` is
    /// `"reportDataMatch"`.
    #[wasm_bindgen(getter, js_name = binarySha256Hex)]
    pub fn binary_sha256_hex(&self) -> String {
        hex_encode(&self.inner.response.binary_sha256)
    }

    /// X25519 public key the server uses for the encrypted channel.
    /// Returns the raw 32 bytes — pass directly to
    /// [`WasmDpfClient::upgrade_to_secure_channel`]. All-zero if the
    /// server doesn't yet have a channel key.
    #[wasm_bindgen(getter, js_name = serverStaticPub)]
    pub fn server_static_pub(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.response.server_static_pub[..])
    }

    /// ML-KEM-768 encapsulation key of the server's hybrid channel: 1184
    /// bytes on the result of `attestV3`, `undefined` on a classical
    /// attestation. Pass it to `upgradeToSecureChannelV2` next to
    /// [`Self::server_static_pub`].
    #[wasm_bindgen(getter, js_name = serverStaticKemEk)]
    pub fn server_static_kem_ek(&self) -> Option<Uint8Array> {
        self.kem_ek().map(|ek| Uint8Array::from(&ek[..]))
    }

    /// Same data as [`Self::server_static_pub`] but hex-encoded (for
    /// display / logging / cross-check against operator-published
    /// values).
    #[wasm_bindgen(getter, js_name = serverStaticPubHex)]
    pub fn server_static_pub_hex(&self) -> String {
        hex_encode(&self.inner.response.server_static_pub)
    }

    /// Git commit baked into the running server binary. May be
    /// suffixed with `-dirty` or be the literal `"unknown"`.
    #[wasm_bindgen(getter, js_name = gitRev)]
    pub fn git_rev(&self) -> String {
        self.inner.response.git_rev.clone()
    }

    /// Per-DB manifest roots in db_id order. Each entry is a 64-char
    /// hex string. The all-zero hash means that DB has no
    /// `MANIFEST.toml` (legacy / un-verified state).
    #[wasm_bindgen(getter, js_name = manifestRootsHex)]
    pub fn manifest_roots_hex(&self) -> Array {
        let arr = Array::new();
        for r in &self.inner.response.manifest_roots {
            arr.push(&JsValue::from_str(&hex_encode(r)));
        }
        arr
    }

    /// Raw signed SEV-SNP attestation report bytes (~1184 for v5).
    /// Empty if the server isn't on a SEV-SNP host. Slice D's AMD VCEK
    /// chain verifier consumes this directly.
    #[wasm_bindgen(getter, js_name = sevSnpReport)]
    pub fn sev_snp_report(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.response.sev_snp_report[..])
    }

    /// Hex-encoded REPORT_DATA preimage hash the client recomputed
    /// locally. For comparison against the SEV report's REPORT_DATA[..32]
    /// when manually inspecting an attestation.
    #[wasm_bindgen(getter, js_name = expectedReportDataHashHex)]
    pub fn expected_report_data_hash_hex(&self) -> String {
        hex_encode(&self.inner.expected_report_data_hash)
    }

    /// Hex-encoded launch MEASUREMENT — the 48-byte hash that AMD's
    /// PSP signs into every SEV-SNP report, covering OVMF + the loaded
    /// UKI bytes (kernel + initramfs + cmdline). For Tier 3 deployments
    /// this is the operator-published value that pins the running
    /// software stack: any change to the binary inside the initramfs
    /// flips the MEASUREMENT, so a verifier comparing against a pinned
    /// value can detect substitution.
    ///
    /// Returns the empty string when the server is not on a SEV-SNP
    /// host (i.e. `sev_snp_report` is empty) — there's no MEASUREMENT
    /// to extract from a non-existent report.
    ///
    /// Offset 0x90, length 48 within the SEV-SNP attestation report
    /// (matches `bpir-admin attest`'s `MEASUREMENT_OFFSET` constant).
    #[wasm_bindgen(getter, js_name = launchMeasurementHex)]
    pub fn launch_measurement_hex(&self) -> String {
        const MEASUREMENT_OFFSET: usize = 0x90;
        const MEASUREMENT_LEN: usize = 48;
        let report = &self.inner.response.sev_snp_report;
        if report.len() < MEASUREMENT_OFFSET + MEASUREMENT_LEN {
            return String::new();
        }
        hex_encode(&report[MEASUREMENT_OFFSET..MEASUREMENT_OFFSET + MEASUREMENT_LEN])
    }

    // ── Slice D.2 cert chain accessors ──────────────────────────────
    //
    // PEM-encoded ARK / ASK / VCEK certs the server bundled in its
    // AttestResult. Empty Uint8Arrays if the server didn't have a
    // VCEK chain loaded (--vcek-dir unset, or reading failed). Use
    // `verifyVcekChain` below for the one-shot validation rather
    // than fetching these and feeding them to a separate verifier.

    /// Raw PEM bytes of the AMD ARK (Root Key) cert. Empty when not
    /// bundled by the server.
    #[wasm_bindgen(getter, js_name = arkPem)]
    pub fn ark_pem(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.response.ark_pem[..])
    }

    /// Raw PEM bytes of the AMD ASK (SEV Signing Key) cert. Empty
    /// when not bundled.
    #[wasm_bindgen(getter, js_name = askPem)]
    pub fn ask_pem(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.response.ask_pem[..])
    }

    /// Raw PEM bytes of the per-chip VCEK cert. Empty when not
    /// bundled.
    #[wasm_bindgen(getter, js_name = vcekPem)]
    pub fn vcek_pem(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.response.vcek_pem[..])
    }

    /// True when all three cert PEMs are non-empty. Cheap pre-check
    /// before calling `verifyVcekChain` — saves a WASM round-trip
    /// when the server hasn't loaded a chain.
    #[wasm_bindgen(getter, js_name = hasVcekChain)]
    pub fn has_vcek_chain(&self) -> bool {
        !self.inner.response.ark_pem.is_empty()
            && !self.inner.response.ask_pem.is_empty()
            && !self.inner.response.vcek_pem.is_empty()
    }

    // ── Slice D.3 verifier ──────────────────────────────────────────

    /// One-shot AMD VCEK chain validation. Verifies:
    ///   1. The ARK PEM's SHA-256 fingerprint matches
    ///      `expectedArkFingerprint` (a 32-byte operator-pinned value
    ///      — typically baked into the web bundle at build time so a
    ///      malicious server can't substitute a forged root).
    ///   2. ARK is self-signed; ARK signs ASK (RSA-PSS-SHA384).
    ///   3. ASK signs the VCEK (RSA-PSS-SHA384).
    ///   4. The SEV-SNP report's ECDSA-P384-SHA384 signature
    ///      verifies against the VCEK's pubkey.
    ///
    /// On success returns nothing (resolves the Promise). On failure
    /// throws a `JsError` whose message is a single-line diagnostic
    /// from `pir_attest_verify::VerifyError`.
    ///
    /// `expectedArkFingerprint` MUST be exactly 32 bytes (SHA-256 of
    /// the ARK's DER-encoded certificate). Pass `null` to skip the
    /// pinning check (NOT recommended for production — without a
    /// pinned root, a malicious server could supply a self-signed
    /// "ARK" that doesn't actually belong to AMD).
    #[wasm_bindgen(js_name = verifyVcekChain)]
    pub fn verify_vcek_chain(
        &self,
        expected_ark_fingerprint: Option<Box<[u8]>>,
    ) -> Result<(), JsError> {
        if !self.has_vcek_chain() {
            return Err(JsError::new(
                "verifyVcekChain: server didn't bundle a VCEK chain (arkPem/askPem/vcekPem empty)",
            ));
        }
        let pin = match expected_ark_fingerprint {
            None => None,
            Some(bytes) => {
                if bytes.len() != 32 {
                    return Err(JsError::new(&format!(
                        "expectedArkFingerprint must be exactly 32 bytes, got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(arr)
            }
        };
        // Step 1+2+3: chain + pinned ARK
        pir_attest_verify::verify_chain(
            &self.inner.response.ark_pem,
            &self.inner.response.ask_pem,
            &self.inner.response.vcek_pem,
            pin,
        )
        .map_err(|e| JsError::new(&format!("{}", e)))?;
        // Step 4: report sig against VCEK
        pir_attest_verify::verify_report_against_vcek(
            &self.inner.response.sev_snp_report,
            &self.inner.response.vcek_pem,
        )
        .map_err(|e| JsError::new(&format!("{}", e)))?;
        Ok(())
    }

    /// Highest-level SEV-SNP check: runs `verifyVcekChain`'s four
    /// steps AND the policy assertions described below — in a single
    /// call. On success, the report is fully trustworthy
    /// (signature-anchored AND content-acceptable).
    ///
    /// `expectedArkFingerprint`: same as `verifyVcekChain`. Pass the
    /// ARK pin from `attest-pin.ts` for the server's CPU generation
    /// (Turin or Milan).
    ///
    /// `policy` is a `WasmPolicyRequirements` (constructed via its
    /// JS-visible constructor + setters). Defaults to the strictest
    /// production policy: VMPL 0, no debug, no migration, TCB
    /// monotonic. Override individual fields for tests / non-strict
    /// deployments.
    ///
    /// Throws a single-line JsError on the FIRST failing step (chain
    /// → report sig → policy). Use `verifyVcekChain` directly if you
    /// want to surface the chain / sig failure separately from a
    /// policy failure.
    #[wasm_bindgen(js_name = verifyFull)]
    pub fn verify_full(
        &self,
        expected_ark_fingerprint: Option<Box<[u8]>>,
        policy: &WasmPolicyRequirements,
    ) -> Result<(), JsError> {
        if !self.has_vcek_chain() {
            return Err(JsError::new(
                "verifyFull: server didn't bundle a VCEK chain (arkPem/askPem/vcekPem empty)",
            ));
        }
        let pin = match expected_ark_fingerprint {
            None => None,
            Some(bytes) => {
                if bytes.len() != 32 {
                    return Err(JsError::new(&format!(
                        "expectedArkFingerprint must be exactly 32 bytes, got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(arr)
            }
        };
        pir_attest_verify::verify_full(
            &self.inner.response.sev_snp_report,
            &self.inner.response.ark_pem,
            &self.inner.response.ask_pem,
            &self.inner.response.vcek_pem,
            pin,
            &policy.inner,
        )
        .map_err(|e| JsError::new(&format!("{}", e)))?;
        Ok(())
    }
}

/// JS-visible policy requirements for [`WasmAttestVerification::verify_full`].
/// Constructed with sensible production defaults (strict). Mutate
/// individual fields via the setters to relax.
#[wasm_bindgen]
pub struct WasmPolicyRequirements {
    pub(super) inner: pir_attest_verify::policy::PolicyRequirements,
}

#[wasm_bindgen]
impl WasmPolicyRequirements {
    /// Construct the strictest production policy: VMPL 0, no debug,
    /// no MA migration, TCB-monotonic. No measurement / family /
    /// image pin (set via the corresponding setters if you want them).
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: pir_attest_verify::policy::PolicyRequirements::default(),
        }
    }

    /// Raise the VMPL ceiling. Production: leave at 0.
    #[wasm_bindgen(js_name = setMaxVmpl)]
    pub fn set_max_vmpl(&mut self, v: u32) {
        self.inner.max_vmpl = v;
    }

    /// Permit guests with `policy.debug_allowed` set. Production: leave false.
    #[wasm_bindgen(js_name = setAllowDebug)]
    pub fn set_allow_debug(&mut self, v: bool) {
        self.inner.allow_debug = v;
    }

    /// Permit guests with `policy.migrate_ma_allowed` set. Production: leave false.
    #[wasm_bindgen(js_name = setAllowMigrateMa)]
    pub fn set_allow_migrate_ma(&mut self, v: bool) {
        self.inner.allow_migrate_ma = v;
    }

    /// Require guests to have `policy.single_socket_required`. Off by default.
    #[wasm_bindgen(js_name = setRequireSingleSocket)]
    pub fn set_require_single_socket(&mut self, v: bool) {
        self.inner.require_single_socket = v;
    }

    /// Require every SVN of the report's `reported_tcb` to reach these
    /// values. `fmc` is only for generations that report one (Turin);
    /// pass `undefined` for Milan / Genoa.
    #[wasm_bindgen(js_name = setMinTcb)]
    pub fn set_min_tcb(
        &mut self,
        bootloader: u8,
        tee: u8,
        snp: u8,
        microcode: u8,
        fmc: Option<u8>,
    ) {
        self.inner.min_tcb = Some(pir_attest_verify::TcbVersion::new(
            fmc, bootloader, tee, snp, microcode,
        ));
    }

    /// Require `platform_info.alias_check_complete` (bit 5). Off by default.
    #[wasm_bindgen(js_name = setRequireAliasCheckComplete)]
    pub fn set_require_alias_check_complete(&mut self, v: bool) {
        self.inner.require_alias_check_complete = v;
    }

    /// Bits that must be set in both the launch and the current
    /// mitigation vector (report version 5+). `0` (default) disables it.
    #[wasm_bindgen(js_name = setRequiredMitVectorBits)]
    pub fn set_required_mit_vector_bits(&mut self, bits: u32) {
        self.inner.required_mit_vector_bits = u64::from(bits);
    }

    /// Pin the expected MEASUREMENT (48 bytes). Must be exactly 48
    /// bytes or a JsError is thrown. Set to the operator-published
    /// value for your Tier 3 UKI.
    #[wasm_bindgen(js_name = setExpectedMeasurement)]
    pub fn set_expected_measurement(&mut self, bytes: &[u8]) -> Result<(), JsError> {
        if bytes.len() != 48 {
            return Err(JsError::new(&format!(
                "expectedMeasurement must be exactly 48 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 48];
        arr.copy_from_slice(bytes);
        self.inner.expected_measurement = Some(arr);
        Ok(())
    }

    /// Pin the expected family_id (16 bytes).
    #[wasm_bindgen(js_name = setExpectedFamilyId)]
    pub fn set_expected_family_id(&mut self, bytes: &[u8]) -> Result<(), JsError> {
        if bytes.len() != 16 {
            return Err(JsError::new(&format!(
                "expectedFamilyId must be exactly 16 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        self.inner.expected_family_id = Some(arr);
        Ok(())
    }

    /// Pin the expected image_id (16 bytes).
    #[wasm_bindgen(js_name = setExpectedImageId)]
    pub fn set_expected_image_id(&mut self, bytes: &[u8]) -> Result<(), JsError> {
        if bytes.len() != 16 {
            return Err(JsError::new(&format!(
                "expectedImageId must be exactly 16 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        self.inner.expected_image_id = Some(arr);
        Ok(())
    }
}

impl Default for WasmPolicyRequirements {
    fn default() -> Self {
        Self::new()
    }
}

/// Verify a standalone SEV-SNP report and PEM certificate chain.
///
/// This is the static-artifact companion to
/// [`WasmAttestVerification::verify_full`]. Live runtime attestation gets
/// its report and VCEK chain from the server response; database-authenticity
/// proof pages load the same shape from `/proofs/...` static files instead.
#[wasm_bindgen(js_name = verifyRawSnpReport)]
pub fn verify_raw_snp_report(
    report_bytes: &[u8],
    ark_pem: &str,
    ask_pem: &str,
    vcek_pem: &str,
    expected_ark_fingerprint: Option<Box<[u8]>>,
    policy: &WasmPolicyRequirements,
) -> Result<(), JsError> {
    let pin = match expected_ark_fingerprint {
        None => None,
        Some(bytes) => {
            if bytes.len() != 32 {
                return Err(JsError::new(&format!(
                    "expectedArkFingerprint must be exactly 32 bytes, got {}",
                    bytes.len()
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Some(arr)
        }
    };
    pir_attest_verify::verify_full(
        report_bytes,
        ark_pem.as_bytes(),
        ask_pem.as_bytes(),
        vcek_pem.as_bytes(),
        pin,
        &policy.inner,
    )
    .map_err(|e| JsError::new(&format!("{}", e)))?;
    Ok(())
}

// ─── WasmDatabaseProof ─────────────────────────────────────────────────────

/// JS-visible summary of a verified attested-builder database proof.
///
/// The Rust side has already checked the proof bundle against the database
/// catalog and policy before constructing this object. Hex values are display
/// oriented: block hashes and MuHash use Bitcoin Core display order; Merkle
/// roots and SHA-256 values are raw hex.
#[wasm_bindgen]
pub struct WasmDatabaseProof {
    pub(super) inner: VerifiedDatabaseRoots,
}

#[wasm_bindgen]
impl WasmDatabaseProof {
    #[wasm_bindgen(getter, js_name = dbId)]
    pub fn db_id(&self) -> u8 {
        self.inner.db_id
    }

    #[wasm_bindgen(getter, js_name = manifestRootHex)]
    pub fn manifest_root_hex(&self) -> String {
        self.inner.manifest_root_hex()
    }

    #[wasm_bindgen(getter, js_name = buildKind)]
    pub fn build_kind(&self) -> String {
        pir_db_attest::build_kind_label(self.inner.build_kind).to_owned()
    }

    #[wasm_bindgen(getter, js_name = fromHeight)]
    pub fn from_height(&self) -> u32 {
        self.inner.from_height
    }

    #[wasm_bindgen(getter, js_name = fromBlockHashHex)]
    pub fn from_block_hash_hex(&self) -> String {
        self.inner.from_block_hash_hex()
    }

    #[wasm_bindgen(getter)]
    pub fn height(&self) -> u32 {
        self.inner.height
    }

    #[wasm_bindgen(getter, js_name = blockHashHex)]
    pub fn block_hash_hex(&self) -> String {
        self.inner.block_hash_hex()
    }

    #[wasm_bindgen(getter, js_name = muhashHex)]
    pub fn muhash_hex(&self) -> String {
        self.inner.muhash_hex()
    }

    #[wasm_bindgen(getter, js_name = bucketSuperRootHex)]
    pub fn bucket_super_root_hex(&self) -> String {
        self.inner.bucket_super_root_hex()
    }

    #[wasm_bindgen(getter, js_name = onionSuperRootHex)]
    pub fn onion_super_root_hex(&self) -> String {
        self.inner.onion_super_root_hex()
    }

    #[wasm_bindgen(getter, js_name = onionEntrySize)]
    pub fn onion_entry_size(&self) -> u32 {
        self.inner.onion_entry_size
    }

    #[wasm_bindgen(getter, js_name = proofVersion)]
    pub fn proof_version(&self) -> u8 {
        match self.inner.onion_layout_v2 {
            Some(layout) if layout.in_bin_merkle_levels != 0 => 3,
            Some(_) => 2,
            None => 1,
        }
    }

    #[wasm_bindgen(getter, js_name = onionTotalPackedEntries)]
    pub fn onion_total_packed_entries(&self) -> Option<u32> {
        self.inner
            .onion_layout_v2
            .map(|layout| layout.total_packed_entries)
    }

    #[wasm_bindgen(getter, js_name = onionIndexBinsPerTable)]
    pub fn onion_index_bins_per_table(&self) -> Option<u32> {
        self.inner
            .onion_layout_v2
            .map(|layout| layout.index_bins_per_table)
    }

    #[wasm_bindgen(getter, js_name = onionChunkBinsPerTable)]
    pub fn onion_chunk_bins_per_table(&self) -> Option<u32> {
        self.inner
            .onion_layout_v2
            .map(|layout| layout.chunk_bins_per_table)
    }

    #[wasm_bindgen(getter, js_name = onionIndexSlotsPerBin)]
    pub fn onion_index_slots_per_bin(&self) -> Option<u16> {
        self.inner
            .onion_layout_v2
            .map(|layout| layout.index_slots_per_bin)
    }

    #[wasm_bindgen(getter, js_name = onionIndexSlotSize)]
    pub fn onion_index_slot_size(&self) -> Option<u16> {
        self.inner
            .onion_layout_v2
            .map(|layout| layout.index_slot_size)
    }

    #[wasm_bindgen(getter, js_name = paramsHashHex)]
    pub fn params_hash_hex(&self) -> String {
        hex_encode(&self.inner.params_hash)
    }

    #[wasm_bindgen(getter, js_name = networkMagicHex)]
    pub fn network_magic_hex(&self) -> String {
        hex_encode(&self.inner.network_magic)
    }

    #[wasm_bindgen(getter, js_name = builderBinarySha256Hex)]
    pub fn builder_binary_sha256_hex(&self) -> String {
        hex_encode(&self.inner.builder_binary_sha256)
    }

    #[wasm_bindgen(getter, js_name = builderGitCommit)]
    pub fn builder_git_commit(&self) -> String {
        self.inner.builder_git_commit.clone()
    }

    /// Convert to a plain JS object for UI state and callbacks.
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self) -> JsValue {
        to_js_object(&database_proof_json(&self.inner))
    }
}

/// Strict OnionPIR verifier. It accepts only the v2 opcode/bundle/evidence
/// stack and therefore cannot silently fall back to a v1 proof.
#[wasm_bindgen(js_name = verifyDatabaseProofV2Response)]
pub fn verify_database_proof_v2_response(
    response_frame: &[u8],
    catalog: &WasmDatabaseCatalog,
    expected_db_id: u8,
    expected_params_hash_hex: Option<String>,
    allowed_builder_binary_sha256_hex: Option<String>,
    allowed_builder_git_commit: Option<String>,
) -> Result<WasmDatabaseProof, JsError> {
    let response_payload =
        database_proof_payload_from_frame(response_frame).map_err(|e| JsError::new(&e))?;
    let db_info = catalog.inner().get(expected_db_id).ok_or_else(|| {
        JsError::new(&format!("database {} not found in catalog", expected_db_id))
    })?;
    let policy = database_proof_policy(
        expected_params_hash_hex,
        allowed_builder_binary_sha256_hex,
        allowed_builder_git_commit,
    )?;
    let roots = verify_database_proof_v2_response_payload(db_info, response_payload, &policy)
        .map_err(err_to_js)?;
    Ok(WasmDatabaseProof { inner: roots })
}

// ─── WasmAnnounceVerification ──────────────────────────────────────────────

/// JS-visible result of a `WasmDpfClient.announce()` (or
/// `WasmHarmonyClient.announce()`) call.
///
/// Carries the parsed operator-signed bundle:
/// - `IdentityCert` (Tier 1): operator's offline Ed25519 key endorses
///   the server's identity_pubkey for a given server_id + validity
///   window.
/// - `ChannelManifest` (Tier 2): server's per-boot Ed25519 key signs
///   the current channel_pub + build metadata.
///
/// `chainVerified` tells you whether the two layers cross-check
/// (manifest signature + identity_pubkey + server_id agreement).
/// Pinning the operator pubkey is a separate, caller-driven step:
/// compare `operatorPubkeyHex` against your pinned value, then call
/// the IdentityCert's verify yourself if you want defense-in-depth on
/// top of `chainVerified` — but `chainVerified` already runs the
/// manifest signature check internally.
#[wasm_bindgen]
pub struct WasmAnnounceVerification {
    pub(super) inner: pir_sdk_client::announce::AnnounceVerification,
}

#[wasm_bindgen]
impl WasmAnnounceVerification {
    /// Server identifier the cert was endorsed for (e.g. "pir1").
    #[wasm_bindgen(getter, js_name = serverId)]
    pub fn server_id(&self) -> String {
        self.inner.bundle.cert.server_id.clone()
    }

    /// Hex-encoded operator pubkey (the Tier-1 signer). Compare this
    /// against the value the operator published out-of-band (e.g. via
    /// Nostr) before trusting any of the bundle's fields.
    #[wasm_bindgen(getter, js_name = operatorPubkeyHex)]
    pub fn operator_pubkey_hex(&self) -> String {
        hex_encode(&self.inner.bundle.cert.operator_pubkey)
    }

    /// Hex-encoded identity pubkey the operator endorsed for this
    /// server. The Tier-2 manifest signature chains back to this key.
    #[wasm_bindgen(getter, js_name = identityPubkeyHex)]
    pub fn identity_pubkey_hex(&self) -> String {
        hex_encode(&self.inner.bundle.cert.identity_pubkey)
    }

    /// X25519 channel pubkey the manifest endorses. Cross-check
    /// against the value you'll handshake with (e.g.
    /// `attestVerification.serverStaticPub`). Returns the raw 32 bytes.
    #[wasm_bindgen(getter, js_name = channelPub)]
    pub fn channel_pub(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.bundle.manifest.channel_pub[..])
    }

    /// Same data as [`Self::channel_pub`] but hex-encoded for display.
    #[wasm_bindgen(getter, js_name = channelPubHex)]
    pub fn channel_pub_hex(&self) -> String {
        hex_encode(&self.inner.bundle.manifest.channel_pub)
    }

    /// Verify the bundle against a pinned operator pubkey: operator
    /// pubkey match + the cert's operator **signature** (`cert.verify()`)
    /// + validity window (skipped when `nowUnixSeconds == 0`) + the
    /// in-bundle chain check. Throws on any failure or a non-32-byte
    /// argument. A bare `operatorPubkeyHex` string-compare would miss
    /// the signature check, so use this. Mirrors the Rust
    /// `AnnounceVerification::check_pinned_operator`.
    #[wasm_bindgen(js_name = checkPinnedOperator)]
    pub fn check_pinned_operator(
        &self,
        pinned_operator_pubkey: &[u8],
        now_unix_seconds: i64,
    ) -> Result<(), JsError> {
        let arr: [u8; 32] = pinned_operator_pubkey.try_into().map_err(|_| {
            JsError::new(&format!(
                "checkPinnedOperator: expected a 32-byte operator pubkey, got {} bytes",
                pinned_operator_pubkey.len()
            ))
        })?;
        self.inner
            .check_pinned_operator(&arr, now_unix_seconds)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Bind the bundle to the encrypted session: verify that the
    /// manifest's `channelPub` equals the X25519 key the channel
    /// actually handshook against. Pass the *attested* key — i.e.
    /// `attestVerification.serverStaticPub`, which the SEV-SNP report /
    /// VCEK chain already vouches for. Throws on mismatch (the bundle
    /// describes a different channel than the live session) or on a
    /// non-32-byte argument. Mirrors the Rust
    /// `AnnounceVerification::check_channel_binding` so web and native
    /// share one implementation and error message.
    #[wasm_bindgen(js_name = checkChannelBinding)]
    pub fn check_channel_binding(&self, expected_channel_pub: &[u8]) -> Result<(), JsError> {
        let arr: [u8; 32] = expected_channel_pub.try_into().map_err(|_| {
            JsError::new(&format!(
                "checkChannelBinding: expected a 32-byte channel pubkey, got {} bytes",
                expected_channel_pub.len()
            ))
        })?;
        self.inner
            .check_channel_binding(&arr)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Replay / staleness guard on `manifest.issued_at`. Throws if the
    /// bundle is older than `maxAgeSeconds` before `nowUnixSeconds`
    /// (stale) or more than 300s after it (future-dated). NOTE:
    /// `issued_at` is the server's boot time, so pick `maxAgeSeconds`
    /// generously (≥ expected uptime); pass `0n` to skip the staleness
    /// arm, or `nowUnixSeconds === 0n` to skip entirely. Mirrors the Rust
    /// `AnnounceVerification::check_freshness`.
    #[wasm_bindgen(js_name = checkFreshness)]
    pub fn check_freshness(
        &self,
        now_unix_seconds: i64,
        max_age_seconds: i64,
    ) -> Result<(), JsError> {
        self.inner
            .check_freshness(now_unix_seconds, max_age_seconds)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Hex-encoded binary SHA-256 the manifest claims (self-reported,
    /// trustworthy iff the chain check passed).
    #[wasm_bindgen(getter, js_name = binarySha256Hex)]
    pub fn binary_sha256_hex(&self) -> String {
        hex_encode(&self.inner.bundle.manifest.binary_sha256)
    }

    /// Server-self-reported git rev (string).
    #[wasm_bindgen(getter, js_name = gitRev)]
    pub fn git_rev(&self) -> String {
        self.inner.bundle.manifest.git_rev.clone()
    }

    /// Cert validity lower bound (unix-seconds). 0 = no lower bound.
    #[wasm_bindgen(getter, js_name = validFrom)]
    pub fn valid_from(&self) -> i64 {
        self.inner.bundle.cert.valid_from
    }

    /// Cert validity upper bound (unix-seconds). 0 = indefinite.
    #[wasm_bindgen(getter, js_name = validUntil)]
    pub fn valid_until(&self) -> i64 {
        self.inner.bundle.cert.valid_until
    }

    /// Manifest's `issued_at` timestamp (unix-seconds). Use this to
    /// apply a freshness policy if you want one.
    #[wasm_bindgen(getter, js_name = issuedAt)]
    pub fn issued_at(&self) -> i64 {
        self.inner.bundle.manifest.issued_at
    }

    /// Whether the in-bundle chain check passed: manifest signature
    /// valid against `identityPubkey`, and `cert.server_id` ==
    /// `manifest.server_id`, and `cert.identity_pubkey` ==
    /// `manifest.identity_pubkey`. Does NOT include cert-vs-pinned-
    /// operator verification (caller-driven).
    #[wasm_bindgen(getter, js_name = chainVerified)]
    pub fn chain_verified(&self) -> bool {
        self.inner.chain_verified
    }

    /// Diagnostic string describing why `chainVerified` is false.
    /// Empty when verified.
    #[wasm_bindgen(getter, js_name = chainError)]
    pub fn chain_error(&self) -> String {
        self.inner
            .chain_error
            .as_ref()
            .map(|e| e.to_string())
            .unwrap_or_default()
    }
}

/// Parse + verify a raw RESP_ANNOUNCE wire payload (the response frame
/// starting at the variant byte) into a [`WasmAnnounceVerification`],
/// running the in-bundle chain check. Throws on a wire-format violation
/// or a server `RESP_ERROR` envelope (e.g. "announce not configured").
///
/// This is for transports that don't go through `WasmDpfClient` — the
/// standalone TS `OnionPirWebClient` does its own REQ_ANNOUNCE
/// round-trip over its WebSocket and hands the response bytes here, so
/// it reuses the exact same Rust parsing + chain verification (and the
/// `checkPinnedOperator` / `checkChannelBinding` methods on the result)
/// instead of reimplementing Ed25519 verification in TS. Mirrors the
/// Rust `pir_sdk_client::announce::parse_announce_response`.
#[wasm_bindgen(js_name = verifyAnnounceResponse)]
pub fn verify_announce_response(resp_payload: &[u8]) -> Result<WasmAnnounceVerification, JsError> {
    let inner = pir_sdk_client::announce::parse_announce_response(resp_payload)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(WasmAnnounceVerification { inner })
}
