//! Live-server session helpers shared by the integration tests.

#![allow(dead_code)]

use pir_sdk::{PirError, PirResult};
use pir_sdk_client::{DatabaseProofPolicy, OnionClient};

fn fresh_32() -> PirResult<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|error| {
        PirError::Protocol(format!("getrandom failed while preparing session: {error}"))
    })?;
    Ok(bytes)
}

/// Operator-issued API key from `PIR_API_KEY` (docs/CREDITS.md "API keys").
pub fn api_key() -> Option<String> {
    std::env::var("PIR_API_KEY")
        .ok()
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty())
}

/// The database the live tests query: the best full snapshot of the catalog.
#[allow(dead_code)]
pub fn main_db(catalog: &pir_sdk::DatabaseCatalog) -> PirResult<&pir_sdk::DatabaseInfo> {
    catalog
        .best_full_snapshot()
        .ok_or_else(|| PirError::NoSyncPath("the catalog lists no full snapshot".into()))
}

/// Complete the live session sequence for an OnionPIR session on the
/// Hetzner provider: install the v2 database proof, attest, then open the
/// secure channel.
pub async fn admit_onion_live(
    client: &mut OnionClient,
    db_id: u8,
    proof_policy: &DatabaseProofPolicy,
) -> PirResult<()> {
    let roots = client.verify_database_proof_v2(db_id, proof_policy).await?;
    client.install_verified_database_roots(roots)?;

    let nonce = fresh_32()?;
    let attestation = client.attest(nonce).await?;
    if attestation
        .response
        .server_static_pub
        .iter()
        .all(|b| *b == 0)
    {
        return Err(PirError::VerificationFailed(
            "OnionPIR attestation returned all-zero server static pubkey".into(),
        ));
    }
    let eph_seed = fresh_32()?;
    let hs_nonce = fresh_32()?;
    client
        .upgrade_to_secure_channel_with_seeds(
            attestation.response.server_static_pub,
            eph_seed,
            hs_nonce,
        )
        .await?;
    if let Some(key) = api_key() {
        client.present_api_key(&key).await?;
    }
    Ok(())
}
