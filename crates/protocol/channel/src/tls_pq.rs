//! Pure-Rust hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`) for
//! `rustls 0.23` built over `ring` + `ml-kem` (FIPS 203) with zero C/CMake deps.

use std::sync::Arc;

use ml_kem::{
    kem::{Decapsulate, KeyExport},
    ml_kem_768::Ciphertext as Ciphertext768,
    DecapsulationKey768, EncapsulationKey768, Seed, B32,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{ClientConfig, Error, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore};
use zeroize::Zeroizing;

use crate::{
    MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_ENCAP_RAND_LEN, MLKEM768_SEED_LEN, MLKEM768_SS_LEN,
    X25519_PUBKEY_LEN,
};

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Hybrid post-quantum key exchange (`NamedGroup::X25519MLKEM768`, `0x11ec`)
/// following IETF `draft-ietf-tls-ecdhe-mlkem` (`ML-KEM-768 || X25519` layout).
pub static X25519MLKEM768: &dyn SupportedKxGroup = &HybridX25519MlKem768;

#[derive(Debug)]
struct HybridX25519MlKem768;

impl SupportedKxGroup for HybridX25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let mut kem_seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        getrandom::getrandom(&mut *kem_seed).map_err(|_| Error::FailedToGetRandomBytes)?;
        let dk = DecapsulationKey768::from_seed(Seed::from(*kem_seed));
        let ek_bytes = dk.encapsulation_key().to_bytes();

        let mut combined_pub_key = Vec::with_capacity(MLKEM768_EK_LEN + X25519_PUBKEY_LEN);
        combined_pub_key.extend_from_slice(ek_bytes.as_slice());
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveHybridKx {
            classical,
            dk,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_EK_LEN + X25519_PUBKEY_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ek_bytes, classical_share) = client_share.split_at(MLKEM768_EK_LEN);
        let ek_arr: [u8; MLKEM768_EK_LEN] = ek_bytes.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let ek = EncapsulationKey768::new((&ek_arr).into()).map_err(|_| INVALID_KEY_SHARE)?;

        let mut m = Zeroizing::new([0u8; MLKEM768_ENCAP_RAND_LEN]);
        getrandom::getrandom(&mut *m).map_err(|_| Error::FailedToGetRandomBytes)?;
        let (ct_arr, ss_pq) = ek.encapsulate_deterministic(&B32::from(*m));
        let ss_pq = Zeroizing::new(ss_pq);

        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(classical_share)?;

        let mut pub_key = Vec::with_capacity(MLKEM768_CT_LEN + cl.pub_key.len());
        pub_key.extend_from_slice(ct_arr.as_slice());
        pub_key.extend_from_slice(&cl.pub_key);

        let mut secret = Zeroizing::new(Vec::with_capacity(
            MLKEM768_SS_LEN + cl.secret.secret_bytes().len(),
        ));
        secret.extend_from_slice(ss_pq.as_slice());
        secret.extend_from_slice(cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret.as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybridKx {
    classical: Box<dyn ActiveKeyExchange>,
    dk: DecapsulationKey768,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybridKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CT_LEN + X25519_PUBKEY_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ct_bytes, classical_share) = peer_pub_key.split_at(MLKEM768_CT_LEN);
        let ct_arr: [u8; MLKEM768_CT_LEN] = ct_bytes.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let ss_pq = Zeroizing::new(self.dk.decapsulate(&Ciphertext768::from(ct_arr)));
        let ss_cl = self.classical.complete(classical_share)?;

        let mut secret = Zeroizing::new(Vec::with_capacity(
            MLKEM768_SS_LEN + ss_cl.secret_bytes().len(),
        ));
        secret.extend_from_slice(ss_pq.as_slice());
        secret.extend_from_slice(ss_cl.secret_bytes());

        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Build a pure-Rust `CryptoProvider` backed by `ring` with `X25519MLKEM768`
/// offered first, classical ECDHE fallbacks, and TLS 1.3 cipher suites.
pub fn pq_ring_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        X25519MLKEM768,
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
        rustls::crypto::ring::kx_group::SECP384R1,
    ];
    provider.cipher_suites = vec![
        rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider
}

/// Build a TLS 1.3-only `ClientConfig` configured with [`pq_ring_provider`] and
/// the given root certificate store.
pub fn tls13_client_config(roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(pq_ring_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be supported")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[cfg(test)]
mod tests;
