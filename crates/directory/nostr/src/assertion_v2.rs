//! Post-quantum hybrid Ed25519 + ML-DSA-65 (FIPS 204) directory operator
//! assertion (`version = 2`).

use ed25519_dalek::{Signature, Signer as EdSigner, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MldsaSigner, Verifier as MldsaVerifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::assertion::{
    put_bytes_u16, Decoder, DirectoryAssertionErrorV1, DirectoryAssertionRollbackGuardV1,
    DirectoryEndpointV1, ProviderId, MAX_DIRECTORY_ASSERTION_VALIDITY_SECONDS_V1,
    MAX_DIRECTORY_ENDPOINTS_V1, MAX_DIRECTORY_SERVER_ID_LEN_V1,
};

pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
pub const HYBRID_ASSERTION_SEED_LEN: usize = 64;
pub const DIRECTORY_ASSERTION_VERSION_V2: u8 = 2;
pub const PROVIDER_ID_DOMAIN_V2: &[u8] = b"BitcoinPIR/provider-id/v2";
pub const DIRECTORY_OPERATOR_ASSERTION_SIGNATURE_DOMAIN_V2: &[u8] =
    b"BitcoinPIR/directory-operator-assertion/v2";
pub const DIRECTORY_OPERATOR_ASSERTION_DIGEST_DOMAIN_V2: &[u8] =
    b"BitcoinPIR/directory-operator-assertion-digest/v2";
pub const MAX_DIRECTORY_ASSERTION_LEN_V2: usize = 16 * 1024;

pub fn derive_provider_id_v2(
    operator_ed25519_pubkey: &[u8; 32],
    operator_mldsa65_pubkey: &[u8; MLDSA65_PK_LEN],
    stable_server_id: &str,
) -> ProviderId {
    let mut hasher = Sha256::new();
    hasher.update(PROVIDER_ID_DOMAIN_V2);
    hasher.update(operator_ed25519_pubkey);
    hasher.update(operator_mldsa65_pubkey);
    hasher.update((stable_server_id.len() as u32).to_le_bytes());
    hasher.update(stable_server_id.as_bytes());
    hasher.finalize().into()
}

pub struct HybridDirectorySigningKey {
    ed25519: SigningKey,
    mldsa65_pk: Box<[u8; MLDSA65_PK_LEN]>,
    mldsa65_sk: Box<ml_dsa_65::PrivateKey>,
}

impl HybridDirectorySigningKey {
    pub fn from_seed(seed: &[u8; HYBRID_ASSERTION_SEED_LEN]) -> Self {
        let ed_seed: [u8; 32] = seed[..32].try_into().expect("32B seed");
        let mldsa_seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(seed[32..64].try_into().expect("32B seed"));
        let ed25519 = SigningKey::from_bytes(&ed_seed);
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);
        Self {
            ed25519,
            mldsa65_pk: Box::new(pk.into_bytes()),
            mldsa65_sk: Box::new(sk),
        }
    }

    pub fn ed25519_pubkey(&self) -> [u8; 32] {
        self.ed25519.verifying_key().to_bytes()
    }

    pub fn mldsa65_pubkey(&self) -> &[u8; MLDSA65_PK_LEN] {
        &self.mldsa65_pk
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridOperatorAssertionV2 {
    pub operator_ed25519_pubkey: [u8; 32],
    pub operator_mldsa65_pubkey: Box<[u8; MLDSA65_PK_LEN]>,
    pub stable_server_id: String,
    pub provider_id: ProviderId,
    pub assertion_epoch: u64,
    pub not_before: u64,
    pub valid_until: u64,
    pub endpoints: Vec<DirectoryEndpointV1>,
    pub signature_ed25519: [u8; 64],
    pub signature_mldsa65: Box<[u8; MLDSA65_SIG_LEN]>,
}

impl HybridOperatorAssertionV2 {
    pub fn sign(
        stable_server_id: String,
        assertion_epoch: u64,
        not_before: u64,
        valid_until: u64,
        endpoints: Vec<DirectoryEndpointV1>,
        key: &HybridDirectorySigningKey,
        mldsa_rnd: &[u8; 32],
    ) -> Result<Self, DirectoryAssertionErrorV1> {
        let operator_ed25519_pubkey = key.ed25519_pubkey();
        let operator_mldsa65_pubkey = key.mldsa65_pk.clone();
        let provider_id = derive_provider_id_v2(
            &operator_ed25519_pubkey,
            &operator_mldsa65_pubkey,
            &stable_server_id,
        );
        let mut value = Self {
            operator_ed25519_pubkey,
            operator_mldsa65_pubkey,
            stable_server_id,
            provider_id,
            assertion_epoch,
            not_before,
            valid_until,
            endpoints,
            signature_ed25519: [0u8; 64],
            signature_mldsa65: Box::new([0u8; MLDSA65_SIG_LEN]),
        };
        value.validate()?;
        let preimage = value.signing_preimage()?;
        value.signature_ed25519 = key.ed25519.sign(&preimage).to_bytes();
        let pq_sig = key
            .mldsa65_sk
            .try_sign_with_seed(mldsa_rnd, &preimage, &[])
            .map_err(|_| DirectoryAssertionErrorV1::BadSignature)?;
        value.signature_mldsa65 = Box::new(pq_sig);
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), DirectoryAssertionErrorV1> {
        if self.stable_server_id.is_empty()
            || self.stable_server_id.len() > MAX_DIRECTORY_SERVER_ID_LEN_V1
        {
            return Err(DirectoryAssertionErrorV1::FieldTooLong {
                field: "HybridOperatorAssertionV2.stable_server_id",
                len: self.stable_server_id.len(),
                max: MAX_DIRECTORY_SERVER_ID_LEN_V1,
            });
        }
        if self.valid_until < self.not_before
            || self.valid_until - self.not_before > MAX_DIRECTORY_ASSERTION_VALIDITY_SECONDS_V1
        {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2.valid_until",
                reason: "invalid validity window",
            });
        }
        if self.endpoints.is_empty() || self.endpoints.len() > MAX_DIRECTORY_ENDPOINTS_V1 {
            return Err(DirectoryAssertionErrorV1::TooManyItems {
                field: "HybridOperatorAssertionV2.endpoints",
                len: self.endpoints.len(),
                max: MAX_DIRECTORY_ENDPOINTS_V1,
            });
        }
        if self.endpoints.windows(2).any(|w| w[0] >= w[1]) {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2.endpoints",
                reason: "endpoints must be strictly sorted and unique",
            });
        }
        for ep in &self.endpoints {
            ep.encode_into(&mut Vec::new())?;
        }
        Ok(())
    }

    fn unsigned_encoding(&self) -> Result<Vec<u8>, DirectoryAssertionErrorV1> {
        self.validate()?;
        let mut out = Vec::with_capacity(256 + MLDSA65_PK_LEN);
        out.push(DIRECTORY_ASSERTION_VERSION_V2);
        out.extend_from_slice(&self.operator_ed25519_pubkey);
        out.extend_from_slice(&*self.operator_mldsa65_pubkey);
        put_bytes_u16(&mut out, self.stable_server_id.as_bytes());
        out.extend_from_slice(&self.provider_id);
        out.extend_from_slice(&self.assertion_epoch.to_le_bytes());
        out.extend_from_slice(&self.not_before.to_le_bytes());
        out.extend_from_slice(&self.valid_until.to_le_bytes());
        out.push(self.endpoints.len() as u8);
        for ep in &self.endpoints {
            ep.encode_into(&mut out)?;
        }
        Ok(out)
    }

    pub fn signing_preimage(&self) -> Result<Vec<u8>, DirectoryAssertionErrorV1> {
        let unsigned = self.unsigned_encoding()?;
        let mut out = Vec::with_capacity(
            DIRECTORY_OPERATOR_ASSERTION_SIGNATURE_DOMAIN_V2.len() + unsigned.len(),
        );
        out.extend_from_slice(DIRECTORY_OPERATOR_ASSERTION_SIGNATURE_DOMAIN_V2);
        out.extend_from_slice(&unsigned);
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>, DirectoryAssertionErrorV1> {
        let mut out = self.unsigned_encoding()?;
        out.extend_from_slice(&self.signature_ed25519);
        out.extend_from_slice(&*self.signature_mldsa65);
        if out.len() > MAX_DIRECTORY_ASSERTION_LEN_V2 {
            return Err(DirectoryAssertionErrorV1::FieldTooLong {
                field: "HybridOperatorAssertionV2",
                len: out.len(),
                max: MAX_DIRECTORY_ASSERTION_LEN_V2,
            });
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DirectoryAssertionErrorV1> {
        if bytes.len() > MAX_DIRECTORY_ASSERTION_LEN_V2 {
            return Err(DirectoryAssertionErrorV1::FieldTooLong {
                field: "HybridOperatorAssertionV2",
                len: bytes.len(),
                max: MAX_DIRECTORY_ASSERTION_LEN_V2,
            });
        }
        let mut decoder = Decoder::new(bytes);
        let version = decoder.u8("HybridOperatorAssertionV2.version")?;
        if version != DIRECTORY_ASSERTION_VERSION_V2 {
            return Err(DirectoryAssertionErrorV1::UnknownVersion {
                kind: "HybridOperatorAssertionV2",
                version,
            });
        }
        let operator_ed25519_pubkey =
            decoder.fixed("HybridOperatorAssertionV2.operator_ed25519_pubkey")?;
        let mldsa_pk_slice = decoder.take(
            MLDSA65_PK_LEN,
            "HybridOperatorAssertionV2.operator_mldsa65_pubkey",
        )?;
        let operator_mldsa65_pubkey = Box::new(mldsa_pk_slice.try_into().expect("checked PK len"));
        let stable_server_id = decoder.string_u16(
            "HybridOperatorAssertionV2.stable_server_id",
            MAX_DIRECTORY_SERVER_ID_LEN_V1,
        )?;
        let provider_id = decoder.fixed("HybridOperatorAssertionV2.provider_id")?;
        let assertion_epoch = decoder.u64("HybridOperatorAssertionV2.assertion_epoch")?;
        let not_before = decoder.u64("HybridOperatorAssertionV2.not_before")?;
        let valid_until = decoder.u64("HybridOperatorAssertionV2.valid_until")?;
        let ep_count = decoder.u8("HybridOperatorAssertionV2.endpoint_count")? as usize;
        if ep_count == 0 || ep_count > MAX_DIRECTORY_ENDPOINTS_V1 {
            return Err(DirectoryAssertionErrorV1::TooManyItems {
                field: "HybridOperatorAssertionV2.endpoints",
                len: ep_count,
                max: MAX_DIRECTORY_ENDPOINTS_V1,
            });
        }
        let mut endpoints = Vec::with_capacity(ep_count);
        for _ in 0..ep_count {
            endpoints.push(DirectoryEndpointV1::decode_from(&mut decoder)?);
        }
        let signature_ed25519 = decoder.fixed("HybridOperatorAssertionV2.signature_ed25519")?;
        let mldsa_sig_slice = decoder.take(
            MLDSA65_SIG_LEN,
            "HybridOperatorAssertionV2.signature_mldsa65",
        )?;
        let signature_mldsa65 = Box::new(mldsa_sig_slice.try_into().expect("checked sig len"));
        decoder.finish()?;

        let value = Self {
            operator_ed25519_pubkey,
            operator_mldsa65_pubkey,
            stable_server_id,
            provider_id,
            assertion_epoch,
            not_before,
            valid_until,
            endpoints,
            signature_ed25519,
            signature_mldsa65,
        };
        value.validate()?;
        if value.encode()?.as_slice() != bytes {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2",
                reason: "encoding is not canonical",
            });
        }
        Ok(value)
    }

    pub fn assertion_digest(&self) -> Result<[u8; 32], DirectoryAssertionErrorV1> {
        let mut hasher = Sha256::new();
        hasher.update(DIRECTORY_OPERATOR_ASSERTION_DIGEST_DOMAIN_V2);
        hasher.update(self.encode()?);
        Ok(hasher.finalize().into())
    }

    pub fn verify_current_for(
        &self,
        expected_provider_id: &ProviderId,
        expected_ed25519: &[u8; 32],
        expected_mldsa65: &[u8; MLDSA65_PK_LEN],
        now_unix: u64,
        rollback_guard: &DirectoryAssertionRollbackGuardV1,
    ) -> Result<[u8; 32], DirectoryAssertionErrorV1> {
        if &self.operator_ed25519_pubkey != expected_ed25519
            || &*self.operator_mldsa65_pubkey != expected_mldsa65
        {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2.operator_pubkey",
                reason: "assertion operator keys do not match expected keys",
            });
        }
        let derived = derive_provider_id_v2(
            &self.operator_ed25519_pubkey,
            &self.operator_mldsa65_pubkey,
            &self.stable_server_id,
        );
        if &derived != expected_provider_id || &self.provider_id != expected_provider_id {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2.provider_id",
                reason: "provider_id mismatch",
            });
        }
        let preimage = self.signing_preimage()?;
        let ed_vk = VerifyingKey::from_bytes(&self.operator_ed25519_pubkey)
            .map_err(|_| DirectoryAssertionErrorV1::BadPublicKey)?;
        ed_vk
            .verify_strict(&preimage, &Signature::from_bytes(&self.signature_ed25519))
            .map_err(|_| DirectoryAssertionErrorV1::BadSignature)?;
        let pq_vk = ml_dsa_65::PublicKey::try_from_bytes(*self.operator_mldsa65_pubkey)
            .map_err(|_| DirectoryAssertionErrorV1::BadPublicKey)?;
        if !pq_vk.verify(&preimage, &self.signature_mldsa65, &[]) {
            return Err(DirectoryAssertionErrorV1::BadSignature);
        }
        if now_unix < self.not_before || now_unix > self.valid_until {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2.validity",
                reason: "assertion is not currently valid",
            });
        }
        if self.assertion_epoch < rollback_guard.highest_assertion_epoch {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2.assertion_epoch",
                reason: "operator assertion epoch rollback",
            });
        }
        let digest = self.assertion_digest()?;
        if self.assertion_epoch == rollback_guard.highest_assertion_epoch
            && self.assertion_epoch != 0
            && digest != rollback_guard.digest_at_highest_epoch
        {
            return Err(DirectoryAssertionErrorV1::InvalidValue {
                field: "HybridOperatorAssertionV2.assertion_digest",
                reason: "different operator assertion at an accepted epoch",
            });
        }
        Ok(digest)
    }
}

#[cfg(test)]
mod tests;
