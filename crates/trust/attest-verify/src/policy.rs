// Variants in `PolicyError` and pinned-field structs in
// `PolicyRequirements` are self-documenting from context (their
// Display impls + the surrounding docstrings), and adding /// to
// every `actual`/`expected` field pair clutters the source without
// adding information. Allow missing-docs on this module's struct
// fields and enum payloads — the module-level docstring covers it.
#![allow(missing_docs)]

//! Policy checks on a parsed [`SnpReport`].
//!
//! Cryptographic verification ([`crate::verify_chain`] +
//! [`crate::verify_report_against_vcek`]) only proves the report was
//! signed by an AMD SEV-SNP chip whose VCEK chains back to AMD's ARK.
//! It does NOT prove the report's *contents* are acceptable — a fully
//! valid signature is no use if the guest was launched with debug
//! mode enabled, or VMPL ≠ 0, or running an old TCB the operator
//! considers vulnerable.
//!
//! This module bundles the runtime-configurable policy that production
//! verifiers should apply ON TOP of the signature check. The default
//! [`PolicyRequirements`] is VMPL 0, no debug, no MA migration,
//! TCB-monotonic (no claimed-newer-than-committed downgrade attack).
//!
//! ## What this module does NOT check
//!
//! - **`chip_id` vs the VCEK's HWID extension.** Modern VCEKs have a
//!   1.3.6.1.4.1.3704.1.4 OID extension binding the cert to a
//!   specific chip's hardware ID; the report's `chip_id` field
//!   should match. The `sev` crate doesn't currently expose the
//!   parsed VCEK extension fields, and writing an X.509-extension
//!   walker for the wasm32 target is out of scope here. If the
//!   server-supplied VCEK is the wrong one for this chip, the
//!   report-signature check still catches it (the VCEK pubkey
//!   wouldn't verify the chip-emitted signature). The HWID check is
//!   strictly defense-in-depth.
//! - **Replay across boots.** A report's `report_data` covers a
//!   one-shot client nonce in BitcoinPIR's V2 layout, so a captured
//!   report can't be re-used against a different client. This
//!   module doesn't enforce that — it's a `pir-sdk-client::attest`
//!   concern.

use crate::SnpReport;
use sev::firmware::host::TcbVersion;

/// Caller-supplied policy: which contents are acceptable when the
/// chain + signature already passed.
///
/// Default = strictest production stance: VMPL 0, debug forbidden, MA
/// migration forbidden, TCB-monotonic. Override individual fields if
/// you need a looser stance (e.g. tests that mint debug guests).
#[derive(Clone, Debug, Default)]
pub struct PolicyRequirements {
    /// Maximum allowed VMPL. Production wants `0` (highest
    /// privilege; only the guest itself can sign reports at that
    /// level). Tests may relax.
    pub max_vmpl: u32,
    /// Whether the guest's `policy.debug_allowed` bit may be set.
    /// Production: `false` (a debug-mode guest can dump memory to
    /// the host).
    pub allow_debug: bool,
    /// Whether the guest's `policy.migrate_ma_allowed` bit may be set.
    /// Production: `false` (a migration agent can exfiltrate guest
    /// state at migration time).
    pub allow_migrate_ma: bool,
    /// If `true`, require the guest's `policy.single_socket_required`
    /// bit to be set. Defaults to `false` — VPSBG's deployments are
    /// single-host without needing the assertion. Tighten if you
    /// want explicit anti-cross-socket-side-channel coverage.
    pub require_single_socket: bool,
    /// Minimum TCB version the operator considers safe. `None`
    /// disables the lower-bound check (only TCB monotonicity is
    /// enforced — `reported_tcb` ≤ `committed_tcb`). Set to the
    /// last-known-good TCB after a microcode/firmware update.
    /// Checked per component: every SVN in `reported_tcb` must reach
    /// the one here.
    pub min_tcb: Option<TcbVersion>,
    /// If `true`, require `platform_info.alias_check_complete`
    /// (bit 5): the firmware verified that no memory aliasing is
    /// configured (the AMD-SB-3015 / AMD-SB-3033 mitigation).
    pub require_alias_check_complete: bool,
    /// Bits that must be set in both the launch and the current
    /// mitigation vector (report version 5+), e.g. bit 1 for
    /// AMD-SB-3020. `0` disables the check.
    pub required_mit_vector_bits: u64,
    /// Pinned MEASUREMENT bytes. `None` skips. Set to the operator-
    /// published value (e.g. from the production attest-pin file)
    /// to lock the verifier to a specific UKI build.
    pub expected_measurement: Option<[u8; 48]>,
    /// Pinned family/image ID pair. `None` skips. Useful for
    /// catching the case where the chain + sig validate but the
    /// guest was launched with a different launch-data set than the
    /// operator runs in production.
    pub expected_family_id: Option<[u8; 16]>,
    pub expected_image_id: Option<[u8; 16]>,
}

/// Things the policy can reject. Distinct from
/// [`crate::VerifyError`] because policy failures are *configurable*
/// — a different verifier could legitimately accept what this one
/// rejects (e.g. a CI rig that allows debug guests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Report's VMPL exceeds the policy maximum.
    VmplTooHigh { actual: u32, max: u32 },
    /// `policy.debug_allowed` was set but the verifier disallows it.
    DebugNotAllowed,
    /// `policy.migrate_ma_allowed` was set but the verifier
    /// disallows it.
    MigrateMaNotAllowed,
    /// Verifier required `policy.single_socket_required` but it was
    /// clear in the report.
    NotSingleSocket,
    /// Reported TCB exceeds the chip's committed TCB — i.e. the
    /// firmware is claiming a higher security version than the chip
    /// has actually shipped. Should be impossible on real hardware;
    /// fail loud.
    ReportedTcbExceedsCommitted {
        reported: TcbVersion,
        committed: TcbVersion,
    },
    /// Reported TCB is below the operator-configured minimum.
    /// Indicates the guest is running on chip firmware older than
    /// the operator's "last-known-safe" threshold.
    TcbBelowMinimum {
        reported: TcbVersion,
        min: TcbVersion,
    },
    /// `platform_info.alias_check_complete` was clear but the
    /// verifier requires it.
    AliasCheckIncomplete,
    /// The launch or current mitigation vector lacks a required bit.
    /// `None` means the report predates version 5 and has no vector.
    MitigationVectorMissing {
        required: u64,
        launch: Option<u64>,
        current: Option<u64>,
    },
    /// MEASUREMENT field doesn't match the operator pin.
    MeasurementMismatch {
        actual: [u8; 48],
        expected: [u8; 48],
    },
    /// `family_id` doesn't match the operator pin.
    FamilyIdMismatch {
        actual: [u8; 16],
        expected: [u8; 16],
    },
    /// `image_id` doesn't match the operator pin.
    ImageIdMismatch {
        actual: [u8; 16],
        expected: [u8; 16],
    },
}

impl core::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::VmplTooHigh { actual, max } => {
                write!(f, "VMPL {} exceeds max {}", actual, max)
            }
            Self::DebugNotAllowed => write!(f, "guest policy allows debug"),
            Self::MigrateMaNotAllowed => {
                write!(f, "guest policy allows MA migration")
            }
            Self::NotSingleSocket => {
                write!(f, "guest policy lacks single_socket_required")
            }
            Self::ReportedTcbExceedsCommitted {
                reported,
                committed,
            } => write!(
                f,
                "reported TCB {:?} > committed TCB {:?}",
                reported, committed
            ),
            Self::TcbBelowMinimum { reported, min } => {
                write!(f, "reported TCB {:?} < required min {:?}", reported, min)
            }
            Self::AliasCheckIncomplete => {
                write!(f, "platform_info lacks ALIAS_CHECK_COMPLETE")
            }
            Self::MitigationVectorMissing {
                required,
                launch,
                current,
            } => write!(
                f,
                "mitigation vector lacks required bits {:#x} (launch {:?}, current {:?})",
                required, launch, current
            ),
            Self::MeasurementMismatch { actual, expected } => write!(
                f,
                "MEASUREMENT mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual),
            ),
            Self::FamilyIdMismatch { actual, expected } => write!(
                f,
                "family_id mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual),
            ),
            Self::ImageIdMismatch { actual, expected } => write!(
                f,
                "image_id mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual),
            ),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Apply the policy to a parsed [`SnpReport`]. Returns `Ok(())` if
/// every check passes; otherwise the first failure (checks are
/// short-circuiting in a stable order — see the source).
///
/// **Order matters for readability of failure messages**: VMPL → policy
/// bits → TCB monotonicity → TCB minimum → alias check → mitigation
/// vector → measurement → family/image.
/// Callers should NOT depend on a specific order of multiple
/// concurrent violations, but the order is stable for a given build.
pub fn verify_policy(report: &SnpReport, req: &PolicyRequirements) -> Result<(), PolicyError> {
    if report.vmpl > req.max_vmpl {
        return Err(PolicyError::VmplTooHigh {
            actual: report.vmpl,
            max: req.max_vmpl,
        });
    }
    if !req.allow_debug && report.policy.debug_allowed() {
        return Err(PolicyError::DebugNotAllowed);
    }
    if !req.allow_migrate_ma && report.policy.migrate_ma_allowed() {
        return Err(PolicyError::MigrateMaNotAllowed);
    }
    if req.require_single_socket && !report.policy.single_socket_required() {
        return Err(PolicyError::NotSingleSocket);
    }
    // TCB monotonicity: the firmware claiming a higher reported_tcb
    // than what's been actually committed by the chip would be a
    // bug-or-tamper signal.
    if report.reported_tcb > report.committed_tcb {
        return Err(PolicyError::ReportedTcbExceedsCommitted {
            reported: report.reported_tcb,
            committed: report.committed_tcb,
        });
    }
    if let Some(min) = req.min_tcb {
        if !tcb_meets_minimum(&report.reported_tcb, &min) {
            return Err(PolicyError::TcbBelowMinimum {
                reported: report.reported_tcb,
                min,
            });
        }
    }
    if req.require_alias_check_complete && !report.plat_info.alias_check_complete() {
        return Err(PolicyError::AliasCheckIncomplete);
    }
    let required = req.required_mit_vector_bits;
    let has_required = |vector: Option<u64>| vector.is_some_and(|v| v & required == required);
    if required != 0
        && !(has_required(report.launch_mit_vector) && has_required(report.current_mit_vector))
    {
        return Err(PolicyError::MitigationVectorMissing {
            required,
            launch: report.launch_mit_vector,
            current: report.current_mit_vector,
        });
    }
    if let Some(exp) = req.expected_measurement {
        if report.measurement != exp {
            return Err(PolicyError::MeasurementMismatch {
                actual: report.measurement,
                expected: exp,
            });
        }
    }
    if let Some(exp) = req.expected_family_id {
        if report.family_id != exp {
            return Err(PolicyError::FamilyIdMismatch {
                actual: report.family_id,
                expected: exp,
            });
        }
    }
    if let Some(exp) = req.expected_image_id {
        if report.image_id != exp {
            return Err(PolicyError::ImageIdMismatch {
                actual: report.image_id,
                expected: exp,
            });
        }
    }
    Ok(())
}

/// Whether every SVN in `reported` reaches the one in `min`.
/// `TcbVersion`'s derived `Ord` is lexicographic, so a newer boot
/// loader would otherwise hide an older SNP firmware or microcode. A
/// minimum with an FMC SVN (Turin) requires the report to carry one.
fn tcb_meets_minimum(reported: &TcbVersion, min: &TcbVersion) -> bool {
    let fmc_ok = match min.fmc {
        None => true,
        Some(min_fmc) => reported.fmc.is_some_and(|fmc| fmc >= min_fmc),
    };
    fmc_ok
        && reported.bootloader >= min.bootloader
        && reported.tee >= min.tee
        && reported.snp >= min.snp
        && reported.microcode >= min.microcode
}

#[cfg(test)]
mod tests;
