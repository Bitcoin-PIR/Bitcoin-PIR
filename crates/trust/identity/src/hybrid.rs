//! Post-quantum hybrid Ed25519 + ML-DSA-65 (FIPS 204) V2 identity certs,
//! channel manifests (binding both static X25519 and ML-KEM-768 keys), and
//! announcement bundles.

use ed25519_dalek::{Signature, Signer as EdSigner, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MldsaSigner, Verifier as MldsaVerifier};
use zeroize::Zeroizing;

use super::{
    read_fixed, read_i64_le, read_slice, read_u16_le, read_u32_le, read_u8, IdentityError,
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, MAX_GIT_REV_LEN, MAX_MANIFEST_ROOTS,
    MAX_SERVER_ID_LEN, X25519_PUBKEY_LEN,
};

pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const HYBRID_SEED_LEN: usize = 64;

pub const IDENTITY_CERT_V2_DOMAIN_TAG: &[u8] = b"BPIR-IDENTITY-CERT-V2";
pub const CHANNEL_MANIFEST_V2_DOMAIN_TAG: &[u8] = b"BPIR-CHANNEL-MANIFEST-V2";
pub const BUNDLE_V2_MAGIC: &[u8; 4] = b"BP2\x02";

/// Hybrid Ed25519 + ML-DSA-65 public verifying key (1984 bytes serialized).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    pub ed25519: [u8; ED25519_PUBKEY_LEN],
    pub mldsa65: Box<[u8; MLDSA65_PK_LEN]>,
}

impl HybridVerifyingKey {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ED25519_PUBKEY_LEN + MLDSA65_PK_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&*self.mldsa65);
        out
    }

    pub fn decode_at(
        buf: &[u8],
        pos: &mut usize,
        field: &'static str,
    ) -> Result<Self, IdentityError> {
        let ed25519 = read_fixed::<ED25519_PUBKEY_LEN>(buf, pos, field)?;
        let mldsa_slice = read_slice(buf, pos, MLDSA65_PK_LEN, field)?;
        let mldsa65: [u8; MLDSA65_PK_LEN] = mldsa_slice.try_into().expect("checked PK len");
        Ok(Self {
            ed25519,
            mldsa65: Box::new(mldsa65),
        })
    }

    pub fn verify(
        &self,
        preimage: &[u8],
        ed_sig: &[u8; ED25519_SIG_LEN],
        mldsa_sig: &[u8; MLDSA65_SIG_LEN],
    ) -> Result<(), IdentityError> {
        let ed_pk =
            VerifyingKey::from_bytes(&self.ed25519).map_err(|_| IdentityError::BadPubkey)?;
        ed_pk
            .verify_strict(preimage, &Signature::from_bytes(ed_sig))
            .map_err(|_| IdentityError::BadSignature)?;
        let mldsa_pk = ml_dsa_65::PublicKey::try_from_bytes(*self.mldsa65)
            .map_err(|_| IdentityError::BadPubkey)?;
        if !mldsa_pk.verify(preimage, mldsa_sig, &[]) {
            return Err(IdentityError::BadSignature);
        }
        Ok(())
    }
}

/// Hybrid Ed25519 + ML-DSA-65 signing key derived from a compact 64-byte seed
/// (`32B ed25519_seed || 32B mldsa65_seed`).
pub struct HybridSigningKey {
    ed25519: SigningKey,
    mldsa65_pk: Box<[u8; MLDSA65_PK_LEN]>,
    mldsa65_sk: Box<ml_dsa_65::PrivateKey>,
}

impl HybridSigningKey {
    pub fn from_seed(seed: &[u8; HYBRID_SEED_LEN]) -> Self {
        let ed_seed: [u8; 32] = seed[..32].try_into().expect("32B ed25519 seed");
        let mldsa_seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(seed[32..64].try_into().expect("32B mldsa seed"));
        let ed25519 = SigningKey::from_bytes(&ed_seed);
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);
        Self {
            ed25519,
            mldsa65_pk: Box::new(pk.into_bytes()),
            mldsa65_sk: Box::new(sk),
        }
    }

    pub fn ed25519_key(&self) -> &SigningKey {
        &self.ed25519
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            mldsa65: self.mldsa65_pk.clone(),
        }
    }

    pub fn sign_deterministic(
        &self,
        preimage: &[u8],
        mldsa_rnd: &[u8; 32],
    ) -> Result<([u8; ED25519_SIG_LEN], Box<[u8; MLDSA65_SIG_LEN]>), IdentityError> {
        let ed_sig = self.ed25519.sign(preimage).to_bytes();
        let mldsa_sig = self
            .mldsa65_sk
            .try_sign_with_seed(mldsa_rnd, preimage, &[])
            .map_err(|_| IdentityError::BadSignature)?;
        Ok((ed_sig, Box::new(mldsa_sig)))
    }

    pub fn sign(
        &self,
        preimage: &[u8],
    ) -> Result<([u8; ED25519_SIG_LEN], Box<[u8; MLDSA65_SIG_LEN]>), IdentityError> {
        // Hedged signing seed derived deterministically from private hash + preimage? Wait:
        // caller wanting hedged randomness uses sign_deterministic; default uses zero rnd per FIPS 204.
        self.sign_deterministic(preimage, &[0u8; 32])
    }
}

/// Hybrid Tier-1 operator-signed identity certificate (`version = 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCertV2 {
    pub version: u8,
    pub operator_pubkey: HybridVerifyingKey,
    pub server_id: String,
    pub identity_pubkey: HybridVerifyingKey,
    pub valid_from: i64,
    pub valid_until: i64,
    pub ed25519_sig: [u8; ED25519_SIG_LEN],
    pub mldsa65_sig: Box<[u8; MLDSA65_SIG_LEN]>,
}

impl IdentityCertV2 {
    pub const CURRENT_VERSION: u8 = 2;

    pub fn signing_preimage(
        version: u8,
        operator_pubkey: &HybridVerifyingKey,
        server_id: &str,
        identity_pubkey: &HybridVerifyingKey,
        valid_from: i64,
        valid_until: i64,
    ) -> Vec<u8> {
        let sid = server_id.as_bytes();
        let mut p = Vec::with_capacity(
            IDENTITY_CERT_V2_DOMAIN_TAG.len()
                + 1
                + ED25519_PUBKEY_LEN
                + MLDSA65_PK_LEN
                + 2
                + sid.len()
                + ED25519_PUBKEY_LEN
                + MLDSA65_PK_LEN
                + 16,
        );
        p.extend_from_slice(IDENTITY_CERT_V2_DOMAIN_TAG);
        p.push(version);
        p.extend_from_slice(&operator_pubkey.ed25519);
        p.extend_from_slice(&*operator_pubkey.mldsa65);
        p.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        p.extend_from_slice(sid);
        p.extend_from_slice(&identity_pubkey.ed25519);
        p.extend_from_slice(&*identity_pubkey.mldsa65);
        p.extend_from_slice(&valid_from.to_le_bytes());
        p.extend_from_slice(&valid_until.to_le_bytes());
        p
    }

    pub fn verify(&self) -> Result<(), IdentityError> {
        if self.version != Self::CURRENT_VERSION {
            return Err(IdentityError::UnknownVersion {
                kind: "IdentityCertV2",
                version: self.version,
            });
        }
        let preimage = Self::signing_preimage(
            self.version,
            &self.operator_pubkey,
            &self.server_id,
            &self.identity_pubkey,
            self.valid_from,
            self.valid_until,
        );
        self.operator_pubkey
            .verify(&preimage, &self.ed25519_sig, &self.mldsa65_sig)
    }

    pub fn check_validity(&self, now_unix_seconds: i64) -> Result<(), IdentityError> {
        if now_unix_seconds < self.valid_from
            || (self.valid_until != 0 && now_unix_seconds > self.valid_until)
        {
            return Err(IdentityError::OutsideValidity {
                now: now_unix_seconds,
                valid_from: self.valid_from,
                valid_until: self.valid_until,
            });
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let sid = self.server_id.as_bytes();
        let mut out = Vec::with_capacity(
            2 + (ED25519_PUBKEY_LEN + MLDSA65_PK_LEN) * 2
                + 2
                + sid.len()
                + 16
                + ED25519_SIG_LEN
                + MLDSA65_SIG_LEN,
        );
        out.push(self.version);
        out.push(1);
        out.extend_from_slice(&self.operator_pubkey.ed25519);
        out.extend_from_slice(&*self.operator_pubkey.mldsa65);
        out.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        out.extend_from_slice(sid);
        out.extend_from_slice(&self.identity_pubkey.ed25519);
        out.extend_from_slice(&*self.identity_pubkey.mldsa65);
        out.extend_from_slice(&self.valid_from.to_le_bytes());
        out.extend_from_slice(&self.valid_until.to_le_bytes());
        out.extend_from_slice(&self.ed25519_sig);
        out.extend_from_slice(&*self.mldsa65_sig);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        let mut p = 0;
        let version = read_u8(bytes, &mut p, "IdentityCertV2.version")?;
        if version != Self::CURRENT_VERSION {
            return Err(IdentityError::UnknownVersion {
                kind: "IdentityCertV2",
                version,
            });
        }
        let cert_type = read_u8(bytes, &mut p, "IdentityCertV2.type")?;
        if cert_type != 1 {
            return Err(IdentityError::UnknownVersion {
                kind: "IdentityCertV2.type",
                version: cert_type,
            });
        }
        let operator_pubkey =
            HybridVerifyingKey::decode_at(bytes, &mut p, "IdentityCertV2.operator_pubkey")?;
        let sid_len = read_u16_le(bytes, &mut p, "IdentityCertV2.server_id_len")? as usize;
        if sid_len > MAX_SERVER_ID_LEN {
            return Err(IdentityError::FieldTooLong {
                field: "server_id",
                len: sid_len,
            });
        }
        let sid_bytes = read_slice(bytes, &mut p, sid_len, "IdentityCertV2.server_id")?;
        let server_id =
            String::from_utf8(sid_bytes.to_vec()).map_err(|_| IdentityError::FieldTooLong {
                field: "server_id (utf8)",
                len: sid_len,
            })?;
        let identity_pubkey =
            HybridVerifyingKey::decode_at(bytes, &mut p, "IdentityCertV2.identity_pubkey")?;
        let valid_from = read_i64_le(bytes, &mut p, "IdentityCertV2.valid_from")?;
        let valid_until = read_i64_le(bytes, &mut p, "IdentityCertV2.valid_until")?;
        let ed25519_sig = read_fixed::<ED25519_SIG_LEN>(bytes, &mut p, "IdentityCertV2.ed_sig")?;
        let mldsa_slice = read_slice(bytes, &mut p, MLDSA65_SIG_LEN, "IdentityCertV2.mldsa_sig")?;
        let mldsa65_sig = Box::new(mldsa_slice.try_into().expect("checked sig len"));
        if p != bytes.len() {
            return Err(IdentityError::TrailingBytes(bytes.len() - p));
        }
        Ok(Self {
            version,
            operator_pubkey,
            server_id,
            identity_pubkey,
            valid_from,
            valid_until,
            ed25519_sig,
            mldsa65_sig,
        })
    }
}

pub fn sign_identity_cert_v2(
    operator_sk: &HybridSigningKey,
    server_id: &str,
    identity_pubkey: HybridVerifyingKey,
    valid_from: i64,
    valid_until: i64,
) -> Result<IdentityCertV2, IdentityError> {
    let operator_pubkey = operator_sk.verifying_key();
    let preimage = IdentityCertV2::signing_preimage(
        IdentityCertV2::CURRENT_VERSION,
        &operator_pubkey,
        server_id,
        &identity_pubkey,
        valid_from,
        valid_until,
    );
    let (ed25519_sig, mldsa65_sig) = operator_sk.sign(&preimage)?;
    Ok(IdentityCertV2 {
        version: IdentityCertV2::CURRENT_VERSION,
        operator_pubkey,
        server_id: server_id.to_string(),
        identity_pubkey,
        valid_from,
        valid_until,
        ed25519_sig,
        mldsa65_sig,
    })
}

/// Hybrid Tier-2 per-boot manifest (`version = 2`), binding both X25519 and
/// ML-KEM-768 channel keys under Ed25519 + ML-DSA-65 signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelManifestV2 {
    pub version: u8,
    pub identity_pubkey: HybridVerifyingKey,
    pub server_id: String,
    pub channel_pub: [u8; X25519_PUBKEY_LEN],
    pub channel_kem_ek: Box<[u8; MLKEM768_EK_LEN]>,
    pub binary_sha256: [u8; HASH_LEN],
    pub git_rev: String,
    pub manifest_roots: Vec<[u8; HASH_LEN]>,
    pub issued_at: i64,
    pub ed25519_sig: [u8; ED25519_SIG_LEN],
    pub mldsa65_sig: Box<[u8; MLDSA65_SIG_LEN]>,
}

impl ChannelManifestV2 {
    pub const CURRENT_VERSION: u8 = 2;

    #[allow(clippy::too_many_arguments)]
    pub fn signing_preimage(
        version: u8,
        identity_pubkey: &HybridVerifyingKey,
        server_id: &str,
        channel_pub: &[u8; X25519_PUBKEY_LEN],
        channel_kem_ek: &[u8; MLKEM768_EK_LEN],
        binary_sha256: &[u8; HASH_LEN],
        git_rev: &str,
        manifest_roots: &[[u8; HASH_LEN]],
        issued_at: i64,
    ) -> Vec<u8> {
        let sid = server_id.as_bytes();
        let grev = git_rev.as_bytes();
        let mut p = Vec::with_capacity(
            CHANNEL_MANIFEST_V2_DOMAIN_TAG.len()
                + 1
                + ED25519_PUBKEY_LEN
                + MLDSA65_PK_LEN
                + 2
                + sid.len()
                + X25519_PUBKEY_LEN
                + MLKEM768_EK_LEN
                + HASH_LEN
                + 2
                + grev.len()
                + 1
                + manifest_roots.len() * HASH_LEN
                + 8,
        );
        p.extend_from_slice(CHANNEL_MANIFEST_V2_DOMAIN_TAG);
        p.push(version);
        p.extend_from_slice(&identity_pubkey.ed25519);
        p.extend_from_slice(&*identity_pubkey.mldsa65);
        p.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        p.extend_from_slice(sid);
        p.extend_from_slice(channel_pub);
        p.extend_from_slice(channel_kem_ek);
        p.extend_from_slice(binary_sha256);
        p.extend_from_slice(&(grev.len() as u16).to_le_bytes());
        p.extend_from_slice(grev);
        p.push(manifest_roots.len() as u8);
        for r in manifest_roots {
            p.extend_from_slice(r);
        }
        p.extend_from_slice(&issued_at.to_le_bytes());
        p
    }

    pub fn verify(&self) -> Result<(), IdentityError> {
        if self.version != Self::CURRENT_VERSION {
            return Err(IdentityError::UnknownVersion {
                kind: "ChannelManifestV2",
                version: self.version,
            });
        }
        let preimage = Self::signing_preimage(
            self.version,
            &self.identity_pubkey,
            &self.server_id,
            &self.channel_pub,
            &self.channel_kem_ek,
            &self.binary_sha256,
            &self.git_rev,
            &self.manifest_roots,
            self.issued_at,
        );
        self.identity_pubkey
            .verify(&preimage, &self.ed25519_sig, &self.mldsa65_sig)
    }

    pub fn encode(&self) -> Vec<u8> {
        let sid = self.server_id.as_bytes();
        let grev = self.git_rev.as_bytes();
        let mut out = Vec::with_capacity(
            2 + ED25519_PUBKEY_LEN
                + MLDSA65_PK_LEN
                + 2
                + sid.len()
                + X25519_PUBKEY_LEN
                + MLKEM768_EK_LEN
                + HASH_LEN
                + 2
                + grev.len()
                + 1
                + self.manifest_roots.len() * HASH_LEN
                + 8
                + ED25519_SIG_LEN
                + MLDSA65_SIG_LEN,
        );
        out.push(self.version);
        out.push(2);
        out.extend_from_slice(&self.identity_pubkey.ed25519);
        out.extend_from_slice(&*self.identity_pubkey.mldsa65);
        out.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        out.extend_from_slice(sid);
        out.extend_from_slice(&self.channel_pub);
        out.extend_from_slice(&*self.channel_kem_ek);
        out.extend_from_slice(&self.binary_sha256);
        out.extend_from_slice(&(grev.len() as u16).to_le_bytes());
        out.extend_from_slice(grev);
        out.push(self.manifest_roots.len() as u8);
        for r in &self.manifest_roots {
            out.extend_from_slice(r);
        }
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.ed25519_sig);
        out.extend_from_slice(&*self.mldsa65_sig);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        let mut p = 0;
        let version = read_u8(bytes, &mut p, "ChannelManifestV2.version")?;
        if version != Self::CURRENT_VERSION {
            return Err(IdentityError::UnknownVersion {
                kind: "ChannelManifestV2",
                version,
            });
        }
        let m_type = read_u8(bytes, &mut p, "ChannelManifestV2.type")?;
        if m_type != 2 {
            return Err(IdentityError::UnknownVersion {
                kind: "ChannelManifestV2.type",
                version: m_type,
            });
        }
        let identity_pubkey =
            HybridVerifyingKey::decode_at(bytes, &mut p, "ChannelManifestV2.identity_pubkey")?;
        let sid_len = read_u16_le(bytes, &mut p, "ChannelManifestV2.server_id_len")? as usize;
        if sid_len > MAX_SERVER_ID_LEN {
            return Err(IdentityError::FieldTooLong {
                field: "server_id",
                len: sid_len,
            });
        }
        let sid_bytes = read_slice(bytes, &mut p, sid_len, "ChannelManifestV2.server_id")?;
        let server_id =
            String::from_utf8(sid_bytes.to_vec()).map_err(|_| IdentityError::FieldTooLong {
                field: "server_id (utf8)",
                len: sid_len,
            })?;
        let channel_pub =
            read_fixed::<X25519_PUBKEY_LEN>(bytes, &mut p, "ChannelManifestV2.channel_pub")?;
        let kem_slice = read_slice(bytes, &mut p, MLKEM768_EK_LEN, "ChannelManifestV2.kem_ek")?;
        let channel_kem_ek = Box::new(kem_slice.try_into().expect("checked EK len"));
        let binary_sha256 =
            read_fixed::<HASH_LEN>(bytes, &mut p, "ChannelManifestV2.binary_sha256")?;
        let grev_len = read_u16_le(bytes, &mut p, "ChannelManifestV2.git_rev_len")? as usize;
        if grev_len > MAX_GIT_REV_LEN {
            return Err(IdentityError::FieldTooLong {
                field: "git_rev",
                len: grev_len,
            });
        }
        let grev_bytes = read_slice(bytes, &mut p, grev_len, "ChannelManifestV2.git_rev")?;
        let git_rev =
            String::from_utf8(grev_bytes.to_vec()).map_err(|_| IdentityError::FieldTooLong {
                field: "git_rev (utf8)",
                len: grev_len,
            })?;
        let n_roots = read_u8(bytes, &mut p, "ChannelManifestV2.n_roots")? as usize;
        if n_roots > MAX_MANIFEST_ROOTS {
            return Err(IdentityError::TooManyManifestRoots(n_roots));
        }
        let mut manifest_roots = Vec::with_capacity(n_roots);
        for _ in 0..n_roots {
            manifest_roots.push(read_fixed::<HASH_LEN>(
                bytes,
                &mut p,
                "ChannelManifestV2.manifest_roots",
            )?);
        }
        let issued_at = read_i64_le(bytes, &mut p, "ChannelManifestV2.issued_at")?;
        let ed25519_sig = read_fixed::<ED25519_SIG_LEN>(bytes, &mut p, "ChannelManifestV2.ed_sig")?;
        let mldsa_slice = read_slice(
            bytes,
            &mut p,
            MLDSA65_SIG_LEN,
            "ChannelManifestV2.mldsa_sig",
        )?;
        let mldsa65_sig = Box::new(mldsa_slice.try_into().expect("checked sig len"));
        if p != bytes.len() {
            return Err(IdentityError::TrailingBytes(bytes.len() - p));
        }
        Ok(Self {
            version,
            identity_pubkey,
            server_id,
            channel_pub,
            channel_kem_ek,
            binary_sha256,
            git_rev,
            manifest_roots,
            issued_at,
            ed25519_sig,
            mldsa65_sig,
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sign_channel_manifest_v2(
    identity_sk: &HybridSigningKey,
    server_id: &str,
    channel_pub: [u8; X25519_PUBKEY_LEN],
    channel_kem_ek: [u8; MLKEM768_EK_LEN],
    binary_sha256: [u8; HASH_LEN],
    git_rev: &str,
    manifest_roots: Vec<[u8; HASH_LEN]>,
    issued_at: i64,
) -> Result<ChannelManifestV2, IdentityError> {
    let identity_pubkey = identity_sk.verifying_key();
    let preimage = ChannelManifestV2::signing_preimage(
        ChannelManifestV2::CURRENT_VERSION,
        &identity_pubkey,
        server_id,
        &channel_pub,
        &channel_kem_ek,
        &binary_sha256,
        git_rev,
        &manifest_roots,
        issued_at,
    );
    let (ed25519_sig, mldsa65_sig) = identity_sk.sign(&preimage)?;
    Ok(ChannelManifestV2 {
        version: ChannelManifestV2::CURRENT_VERSION,
        identity_pubkey,
        server_id: server_id.to_string(),
        channel_pub,
        channel_kem_ek: Box::new(channel_kem_ek),
        binary_sha256,
        git_rev: git_rev.to_string(),
        manifest_roots,
        issued_at,
        ed25519_sig,
        mldsa65_sig,
    })
}

/// Hybrid V2 announcement bundle prefixed with [`BUNDLE_V2_MAGIC`] (`"BP2\x02"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncementBundleV2 {
    pub cert: IdentityCertV2,
    pub manifest: ChannelManifestV2,
}

impl AnnouncementBundleV2 {
    pub fn verify_chain(&self) -> Result<(), IdentityError> {
        self.manifest.verify()?;
        if self.manifest.identity_pubkey != self.cert.identity_pubkey {
            return Err(IdentityError::BadSignature);
        }
        if self.manifest.server_id != self.cert.server_id {
            return Err(IdentityError::BadSignature);
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let cert_bytes = self.cert.encode();
        let manifest_bytes = self.manifest.encode();
        let mut out = Vec::with_capacity(
            BUNDLE_V2_MAGIC.len() + 4 + cert_bytes.len() + 4 + manifest_bytes.len(),
        );
        out.extend_from_slice(BUNDLE_V2_MAGIC);
        out.extend_from_slice(&(cert_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&cert_bytes);
        out.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&manifest_bytes);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        let mut p = 0;
        let magic = read_slice(
            bytes,
            &mut p,
            BUNDLE_V2_MAGIC.len(),
            "AnnouncementBundleV2.magic",
        )?;
        if magic != BUNDLE_V2_MAGIC {
            return Err(IdentityError::UnknownVersion {
                kind: "AnnouncementBundleV2",
                version: magic.first().copied().unwrap_or(0),
            });
        }
        let cert_len = read_u32_le(bytes, &mut p, "AnnouncementBundleV2.cert_len")? as usize;
        let cert_bytes = read_slice(bytes, &mut p, cert_len, "AnnouncementBundleV2.cert")?;
        let cert = IdentityCertV2::decode(cert_bytes)?;
        let manifest_len =
            read_u32_le(bytes, &mut p, "AnnouncementBundleV2.manifest_len")? as usize;
        let manifest_bytes =
            read_slice(bytes, &mut p, manifest_len, "AnnouncementBundleV2.manifest")?;
        let manifest = ChannelManifestV2::decode(manifest_bytes)?;
        if p != bytes.len() {
            return Err(IdentityError::TrailingBytes(bytes.len() - p));
        }
        Ok(Self { cert, manifest })
    }
}

#[cfg(test)]
mod tests;
