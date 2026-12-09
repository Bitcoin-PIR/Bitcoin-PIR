//! `bpir-admin sign-identity` — operator signs an IdentityCert.
//!
//! Runs OFFLINE on the operator's workstation. Reads the operator's
//! long-term Ed25519 secret key from disk, takes the server's
//! identity_pubkey (hex) + server_id + validity window as inputs, and
//! produces a canonically-encoded [`pir_identity::IdentityCert`] blob.
//!
//! The blob is then deployed to the server (path passed to
//! unified_server via `--identity-cert-path`) alongside the matching
//! server-identity key file (`--identity-key-path`).
//!
//! [HUMAN-decided 2026-05-21] No default validity window: the operator
//! MUST pass `--valid-until` explicitly. Pass `0` for an indefinite
//! upper bound if you actually want that.

use clap::Args;
use pir_identity::{
    hybrid::{sign_identity_cert_v2, HybridSigningKey, HybridVerifyingKey, MLDSA65_PK_LEN},
    sign_identity_cert,
};
use std::fs;
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct SignIdentityArgs {
    /// Path to the operator's secret key (`32`-byte Ed25519 seed, or
    /// `64`-byte hybrid Ed25519+ML-DSA-65 seed when `--hybrid` is set).
    #[arg(long)]
    pub operator_key_path: PathBuf,

    /// Server identifier this cert is endorsed for, e.g. "pir1" or
    /// "pir2". MUST match the value the server will start with via
    /// `--identity-server-id`.
    #[arg(long)]
    pub server_id: String,

    /// Hex-encoded (64 chars / 32 bytes) Ed25519 public key of the
    /// server's identity keypair (from `bpir-admin keygen`'s stdout).
    #[arg(long)]
    pub identity_pubkey_hex: String,

    /// Sign a hybrid Ed25519 + ML-DSA-65 `IdentityCertV2` (requires a 64-byte
    /// hybrid `--operator-key-path` and `--identity-mldsa65-pubkey-hex`).
    #[arg(long)]
    pub hybrid: bool,

    /// Hex-encoded ML-DSA-65 public key (3904 chars / 1952 bytes) of the
    /// server's hybrid identity keypair (required when `--hybrid` is set).
    #[arg(long)]
    pub identity_mldsa65_pubkey_hex: Option<String>,

    /// Earliest unix-seconds timestamp at which the cert is valid.
    /// Default 0 (no lower bound).
    #[arg(long, default_value_t = 0)]
    pub valid_from: i64,

    /// Latest unix-seconds timestamp at which the cert is valid.
    /// REQUIRED — the operator MUST think about cert expiry. Pass
    /// 0 for "no upper bound" (indefinite), but that's a deliberate
    /// choice, not a default.
    #[arg(long)]
    pub valid_until: i64,

    /// Write the encoded cert to this path. Default:
    /// `./<server_id>.cert`.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

pub fn run(args: SignIdentityArgs) -> Result<(), String> {
    let mut identity_pubkey = [0u8; 32];
    hex::decode_to_slice(args.identity_pubkey_hex.trim(), &mut identity_pubkey)
        .map_err(|e| format!("--identity-pubkey-hex: {e}"))?;

    let (encoded, op_ed_pk) = if args.hybrid {
        let mldsa_hex = args
            .identity_mldsa65_pubkey_hex
            .as_deref()
            .ok_or_else(|| "--hybrid requires --identity-mldsa65-pubkey-hex".to_string())?;
        let mut mldsa_pk = [0u8; MLDSA65_PK_LEN];
        hex::decode_to_slice(mldsa_hex.trim(), &mut mldsa_pk)
            .map_err(|e| format!("--identity-mldsa65-pubkey-hex: {e}"))?;
        let operator_sk: HybridSigningKey =
            crate::keygen::read_hybrid_signing_key(&args.operator_key_path)?;
        let ed_pk = operator_sk.verifying_key().ed25519;
        let cert = sign_identity_cert_v2(
            &operator_sk,
            &args.server_id,
            HybridVerifyingKey {
                ed25519: identity_pubkey,
                mldsa65: Box::new(mldsa_pk),
            },
            args.valid_from,
            args.valid_until,
        )
        .map_err(|e| format!("sign_identity_cert_v2: {e}"))?;
        (cert.encode(), ed_pk)
    } else {
        let operator_sk = crate::keygen::read_secret_key(&args.operator_key_path)?;
        let ed_pk = operator_sk.verifying_key().to_bytes();
        let cert = sign_identity_cert(
            &operator_sk,
            &args.server_id,
            identity_pubkey,
            args.valid_from,
            args.valid_until,
        );
        (cert.encode(), ed_pk)
    };

    let out = args
        .out
        .unwrap_or_else(|| PathBuf::from(format!("{}.cert", args.server_id)));
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {}", parent.display(), e))?;
        }
    }
    fs::write(&out, &encoded).map_err(|e| format!("write {}: {}", out.display(), e))?;

    eprintln!(
        "wrote {} ({} bytes) to {}",
        if args.hybrid {
            "IdentityCertV2"
        } else {
            "IdentityCert"
        },
        encoded.len(),
        out.display()
    );
    eprintln!("  server_id:        {}", args.server_id);
    eprintln!("  identity_pubkey:  {}", hex::encode(identity_pubkey));
    eprintln!("  operator_pubkey:  {}", hex::encode(op_ed_pk));
    eprintln!("  valid_from:       {}", args.valid_from);
    eprintln!(
        "  valid_until:      {}{}",
        args.valid_until,
        if args.valid_until == 0 {
            " (indefinite)"
        } else {
            ""
        }
    );
    Ok(())
}

#[cfg(test)]
mod tests;
