//! Hybrid Ed25519 + ML-DSA-65 (FIPS 204) attested builder root bundle V2.

use ed25519_dalek::{Signature, Signer as EdSigner, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MldsaSigner, Verifier as MldsaVerifier};
use zeroize::Zeroizing;

use super::{BundleError, RootBundlePayload};

pub const SIGNING_DOMAIN_V2: &[u8] = b"BitcoinPIR/attested-builder/root-bundle/v2\0";
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
pub const HYBRID_BUILDER_SEED_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridBuilderPubkey {
    pub ed25519: [u8; 32],
    pub mldsa65: Box<[u8; MLDSA65_PK_LEN]>,
}

pub struct HybridBuilderSigningKey {
    ed25519: SigningKey,
    mldsa65_pk: Box<[u8; MLDSA65_PK_LEN]>,
    mldsa65_sk: Box<ml_dsa_65::PrivateKey>,
}

impl HybridBuilderSigningKey {
    pub fn from_seed(seed: &[u8; HYBRID_BUILDER_SEED_LEN]) -> Self {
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

    pub fn verifying_key(&self) -> HybridBuilderPubkey {
        HybridBuilderPubkey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            mldsa65: self.mldsa65_pk.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridBuilderSignature {
    pub signer: HybridBuilderPubkey,
    pub ed25519_sig: [u8; 64],
    pub mldsa65_sig: Box<[u8; MLDSA65_SIG_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRootBundleV2 {
    pub payload: RootBundlePayload,
    pub signatures: Vec<HybridBuilderSignature>,
}

pub fn signing_preimage_v2(payload: &RootBundlePayload) -> Result<Vec<u8>, BundleError> {
    let encoded = payload.encode()?;
    let mut out = Vec::with_capacity(SIGNING_DOMAIN_V2.len() + encoded.len());
    out.extend_from_slice(SIGNING_DOMAIN_V2);
    out.extend_from_slice(&encoded);
    Ok(out)
}

pub fn sign_hybrid_root_bundle(
    payload: &RootBundlePayload,
    key: &HybridBuilderSigningKey,
    mldsa_rnd: &[u8; 32],
) -> Result<HybridBuilderSignature, BundleError> {
    let preimage = signing_preimage_v2(payload)?;
    let ed25519_sig = key.ed25519.sign(&preimage).to_bytes();
    let mldsa65_sig = key
        .mldsa65_sk
        .try_sign_with_seed(mldsa_rnd, &preimage, &[])
        .map_err(|_| BundleError::BadSignature)?;
    Ok(HybridBuilderSignature {
        signer: key.verifying_key(),
        ed25519_sig,
        mldsa65_sig: Box::new(mldsa65_sig),
    })
}

fn take<'a>(cur: &mut &'a [u8], n: usize, _what: &'static str) -> Result<&'a [u8], BundleError> {
    if cur.len() < n {
        return Err(BundleError::Malformed("truncated root bundle v2"));
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    Ok(head)
}

fn take_arr<const N: usize>(cur: &mut &[u8], what: &'static str) -> Result<[u8; N], BundleError> {
    Ok(take(cur, N, what)?.try_into().unwrap())
}

impl SignedRootBundleV2 {
    pub fn verify_hybrid_threshold(
        &self,
        trusted: &[HybridBuilderPubkey],
        threshold: usize,
    ) -> Result<usize, BundleError> {
        if threshold == 0 {
            return Err(BundleError::Malformed("threshold must be >= 1"));
        }
        let preimage = signing_preimage_v2(&self.payload)?;
        let mut seen: Vec<&HybridBuilderPubkey> = Vec::with_capacity(self.signatures.len());
        let mut valid = 0usize;
        for sig in &self.signatures {
            if seen.contains(&&sig.signer) {
                return Err(BundleError::DuplicateSigner);
            }
            seen.push(&sig.signer);
            if !trusted.contains(&sig.signer) {
                continue;
            }
            let ed_vk = VerifyingKey::from_bytes(&sig.signer.ed25519)
                .map_err(|_| BundleError::BadSignature)?;
            ed_vk
                .verify_strict(&preimage, &Signature::from_bytes(&sig.ed25519_sig))
                .map_err(|_| BundleError::BadSignature)?;
            let mldsa_pk = ml_dsa_65::PublicKey::try_from_bytes(*sig.signer.mldsa65)
                .map_err(|_| BundleError::BadSignature)?;
            if !mldsa_pk.verify(&preimage, &sig.mldsa65_sig, &[]) {
                return Err(BundleError::BadSignature);
            }
            valid += 1;
        }
        if valid < threshold {
            return Err(BundleError::QuorumNotMet { valid, threshold });
        }
        Ok(valid)
    }

    pub fn encode(&self) -> Result<Vec<u8>, BundleError> {
        let payload_bytes = self.payload.encode()?;
        if self.signatures.len() > u16::MAX as usize {
            return Err(BundleError::Malformed("too many signatures"));
        }
        let mut out = Vec::with_capacity(
            4 + payload_bytes.len()
                + 2
                + self.signatures.len() * (32 + MLDSA65_PK_LEN + 64 + MLDSA65_SIG_LEN),
        );
        out.extend_from_slice(&(payload_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload_bytes);
        out.extend_from_slice(&(self.signatures.len() as u16).to_le_bytes());
        for s in &self.signatures {
            out.extend_from_slice(&s.signer.ed25519);
            out.extend_from_slice(&*s.signer.mldsa65);
            out.extend_from_slice(&s.ed25519_sig);
            out.extend_from_slice(&*s.mldsa65_sig);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BundleError> {
        let cur = &mut &bytes[..];
        let payload_len = u32::from_le_bytes(take_arr::<4>(cur, "payload len")?) as usize;
        let payload_bytes = take(cur, payload_len, "payload")?;
        let payload = RootBundlePayload::decode(payload_bytes)?;
        let n_sigs = u16::from_le_bytes(take_arr::<2>(cur, "sig count")?) as usize;
        if n_sigs > 64 {
            return Err(BundleError::Malformed("too many signatures"));
        }
        let mut signatures = Vec::with_capacity(n_sigs);
        for _ in 0..n_sigs {
            let ed25519 = take_arr::<32>(cur, "ed25519 pk")?;
            let mldsa65 = Box::new(take_arr::<MLDSA65_PK_LEN>(cur, "mldsa65 pk")?);
            let ed25519_sig = take_arr::<64>(cur, "ed25519 sig")?;
            let mldsa65_sig = Box::new(take_arr::<MLDSA65_SIG_LEN>(cur, "mldsa65 sig")?);
            signatures.push(HybridBuilderSignature {
                signer: HybridBuilderPubkey { ed25519, mldsa65 },
                ed25519_sig,
                mldsa65_sig,
            });
        }
        if !cur.is_empty() {
            return Err(BundleError::Malformed("trailing bytes"));
        }
        Ok(Self {
            payload,
            signatures,
        })
    }
}

#[cfg(test)]
mod tests;
