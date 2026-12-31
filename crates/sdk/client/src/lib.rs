//! PIR SDK Client: Native Rust client for PIR queries.
//!
//! This crate provides client implementations for supported backends:
//!
//! - **OnionPIR** (`OnionClient`): Single-server FHE-based client.
//! - **Direct ORAM** (`OramClient`): Single-server TEE-backed oblivious client.

pub mod announce;
pub mod attest;
pub mod channel;
mod connection;
pub mod credit_frames;
pub mod credit_transport;
pub mod credits;
pub mod db_proof;
#[cfg(not(target_arch = "wasm32"))]
pub mod directory;
mod onion;
#[cfg(feature = "onion")]
mod onion_merkle;
mod oram;
#[cfg(feature = "onion")]
mod platform_time;
mod protocol;
#[cfg(any(feature = "onion", test))]
mod tag_matches;
mod transport;
mod verified_roots;
#[cfg(any(target_arch = "wasm32", test))]
mod wasm_chunk;
#[cfg(target_arch = "wasm32")]
mod wasm_iroh_transport;
#[cfg(target_arch = "wasm32")]
mod wasm_transport;

pub use connection::{transport_over_iroh, IROH_WS_ALPN};
#[cfg(not(target_arch = "wasm32"))]
pub use connection::{
    RetryPolicy, WsConnection, DEFAULT_CONNECT_TIMEOUT, DEFAULT_INITIAL_BACKOFF_DELAY,
    DEFAULT_MAX_BACKOFF_DELAY, DEFAULT_MAX_CONNECT_ATTEMPTS, DEFAULT_REQUEST_TIMEOUT,
};
pub use db_proof::{
    fetch_database_proof_v2, verify_database_proof_v2, verify_database_proof_v2_response,
    DatabaseProofBundle, DatabaseProofPolicy, VerifiedDatabaseRoots,
};
pub use onion::OnionClient;
pub use oram::{OramClient, OramLookupItem, OramLookupResult, OramLookupSlot};
pub use transport::PirTransport;
#[cfg(target_arch = "wasm32")]
pub use wasm_iroh_transport::WasmIrohTransport;
#[cfg(target_arch = "wasm32")]
pub use wasm_transport::WasmWebSocketTransport;

// Re-export SDK types
pub use pir_sdk::{
    compute_sync_plan, merge_delta, merge_delta_batch, DatabaseCatalog, DatabaseInfo,
    PirBackendType, PirClient, PirError, PirResult, QueryResult, ScriptHash, SyncPlan, SyncResult,
};
