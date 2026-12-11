//! Error types for PIR SDK.
//!
//! # Error taxonomy
//!
//! `PirError` has many specific variants, but for retry and UI decisions
//! callers usually only care about the **cause category**. The [`ErrorKind`]
//! enum provides exactly that categorical view:
//!
//! | `ErrorKind`                | What it means                                   | Recommended action                           |
//! |----------------------------|-------------------------------------------------|----------------------------------------------|
//! | `TransientNetwork`         | Timeout / connection drop / transient blip     | Retry with exponential backoff               |
//! | `SessionEvicted`           | Server lost our session (LRU, stale hint)       | Reconnect then retry once                    |
//! | `ProtocolSkew`             | Client/server version or feature mismatch       | Bail; caller must upgrade one side           |
//! | `MerkleVerificationFailed` | Merkle proof rejected at the batch level        | Bail; surface data as untrusted              |
//! | `ServerError`              | Server returned an error payload                | Bail (usually caller-side config bug)        |
//! | `ClientError`              | Not connected, bad input, invalid state         | Fix caller state, do not retry automatically |
//! | `DataError`                | Payload shape / encoding / merge failure        | Bail; surface to caller                      |
//! | `Other`                    | I/O error or internal bug                       | Surface to user, log                         |
//!
//! The three most common helpers (`is_transient_network`,
//! `is_session_lost`, `is_verification_failure`) are what you want inside
//! a retry loop. For anything more nuanced, match on [`PirError::kind`]
//! directly.
//!
//! # Per-query Merkle failures vs batch-level Merkle failures
//!
//! The native clients **do not** raise `MerkleVerificationFailed` when a
//! single query's Merkle proof is rejected — instead that query's result
//! reports `merkle_verified = false` (a not-found query becomes
//! [`QueryResult::merkle_failed()`](crate::types::QueryResult::merkle_failed))
//! so the caller sees "this specific result is unverified" without
//! aborting the rest of the batch. `MerkleVerificationFailed` is for
//! pipeline-level failures (e.g. the server refuses to serve tree-tops
//! despite advertising `has_bucket_merkle = true`).

use std::io;
use thiserror::Error;

/// Result type alias for PIR operations.
pub type PirResult<T> = Result<T, PirError>;

/// Categorical classification of an error's cause.
///
/// Obtained via [`PirError::kind`]. Callers that need finer-grained
/// detail should match on `PirError` directly — `ErrorKind` is meant for
/// retry-strategy decisions and UI taxonomy, not for precise recovery.
///
/// See the module-level docs for the mapping table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Network transport failure that may succeed on retry (timeout,
    /// connection drop, DNS blip). Retry with exponential backoff.
    TransientNetwork,
    /// Server lost our session (OnionPIR LRU eviction after in-session
    /// retry failed; Harmony hint session expired; etc.). Retry
    /// requires a reconnect that re-establishes per-session state.
    SessionEvicted,
    /// Client and server disagree on protocol version or feature
    /// support. Not retryable — one side must be upgraded.
    ProtocolSkew,
    /// Merkle verification failed at the pipeline level (not
    /// per-query). The server is either serving bad data or proofs
    /// genuinely don't match. Not retryable.
    MerkleVerificationFailed,
    /// Server returned an error payload (database not found
    /// server-side, unsupported query, etc.). Not retryable.
    ServerError,
    /// Client-side misuse: not connected, invalid state, missing
    /// config, bad input. Not retryable without a caller-side change.
    ClientError,
    /// Data parsing, encoding, or merge error. Not retryable — the
    /// payload shape is wrong.
    DataError,
    /// I/O error, `from_str`, or unclassified internal error.
    Other,
}

/// Unified error type for all PIR operations.
#[derive(Error, Debug)]
pub enum PirError {
    // ─── Connection errors ──────────────────────────────────────────────────
    /// Failed to connect to a PIR server.
    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    /// Connection was closed unexpectedly.
    #[error("connection closed: {0}")]
    ConnectionClosed(String),

    /// Timeout waiting for server response.
    #[error("timeout: {0}")]
    Timeout(String),

    /// Not connected to server.
    #[error("not connected")]
    NotConnected,

    /// Transient failure surfaced from a background path (retry layer,
    /// keep-alive, etc.). Classified as [`ErrorKind::TransientNetwork`];
    /// prefer this over `ConnectionClosed` / `Timeout` when the cause
    /// is a general "transient blip" rather than a specific wire event.
    ///
    /// The field is named `origin` (not `source`) so that
    /// `#[derive(thiserror::Error)]` does not try to treat it as a
    /// [`std::error::Error`] source chain — `&'static str` does not
    /// implement `Error`.
    #[error("transient ({origin}): {context}")]
    Transient {
        /// Short label for the origin of the transient failure
        /// (e.g. `"reconnect"`, `"keepalive"`, `"retry"`).
        origin: &'static str,
        /// Human-readable detail.
        context: String,
    },

    // ─── Protocol errors ────────────────────────────────────────────────────
    /// Invalid protocol message received. Use for wire-format violations
    /// within the agreed protocol — if the mismatch is a version or
    /// feature gap, prefer [`PirError::ProtocolSkew`].
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Server returned an error response. For LRU-eviction specifically,
    /// prefer [`PirError::SessionEvicted`] so callers can reconnect
    /// cleanly.
    #[error("server error: {0}")]
    ServerError(String),

    /// Unexpected response variant.
    #[error("unexpected response: expected {expected}, got {actual}")]
    UnexpectedResponse {
        /// Human description of the expected variant
        /// (e.g. `"RESP_BUCKET_MERKLE_TREE_TOPS (0x34)"`).
        expected: &'static str,
        /// String form of what was actually received.
        actual: String,
    },

    /// Client and server disagree on protocol version or feature
    /// support. Distinct from [`PirError::Protocol`], which is for
    /// malformed wire data *within* the agreed protocol. `ProtocolSkew`
    /// means the caller cannot recover without a software upgrade.
    #[error("protocol skew: expected {expected}, got {actual}")]
    ProtocolSkew {
        /// Short description of the expected protocol feature or
        /// version (e.g. `"bucket_merkle support"`, `"catalog v2"`).
        expected: String,
        /// Short description of what the server actually advertised or
        /// returned.
        actual: String,
    },

    /// Server session state was lost (e.g. OnionPIR LRU eviction, stale
    /// Harmony hint session) and the internal in-session retry also
    /// failed. Callers should reconnect before retrying; the dedicated
    /// variant (instead of `ServerError`) lets retry logic target this
    /// cause specifically.
    #[error("session evicted: {0}")]
    SessionEvicted(String),

    // ─── Database errors ────────────────────────────────────────────────────
    /// Database not found.
    #[error("database not found: db_id={0}")]
    DatabaseNotFound(u8),

    /// Invalid database catalog.
    #[error("invalid catalog: {0}")]
    InvalidCatalog(String),

    /// No valid sync path found.
    #[error("no sync path: {0}")]
    NoSyncPath(String),

    // ─── Query errors ───────────────────────────────────────────────────────
    /// Invalid script hash.
    #[error("invalid script hash: {0}")]
    InvalidScriptHash(String),

    /// Query failed.
    #[error("query failed: {0}")]
    QueryFailed(String),

    /// Generic verification failure (legacy). Prefer the more specific
    /// [`PirError::MerkleVerificationFailed`] for Merkle-proof failures
    /// — it's the variant that pipeline-level retry logic expects to
    /// match on.
    #[error("verification failed: {0}")]
    VerificationFailed(String),

    /// Merkle verification failed at the batch/pipeline level.
    ///
    /// Per-query Merkle failures set the result's `merkle_verified =
    /// false` (see [`crate::types::QueryResult::merkle_failed`]) and do
    /// **not** raise this error. This variant fires only when the pipeline
    /// itself fails — e.g. the server advertised `has_bucket_merkle =
    /// true` in the catalog but its tree-tops response came back as
    /// `RESP_ERROR`, or the caller explicitly asked for a batch-level
    /// verification verdict and one item rejected.
    #[error("merkle verification failed: {0}")]
    MerkleVerificationFailed(String),

    // ─── State errors ───────────────────────────────────────────────────────
    /// Client is in invalid state for this operation.
    #[error("invalid state: {0}")]
    InvalidState(String),

    /// Backend-specific state error (e.g., HarmonyPIR hints not computed).
    #[error("backend state error: {0}")]
    BackendState(String),

    // ─── Configuration errors ───────────────────────────────────────────────
    /// Invalid configuration.
    #[error("configuration error: {0}")]
    Config(String),

    /// Missing required server URL.
    #[error("missing server: {0}")]
    MissingServer(String),

    // ─── I/O errors ─────────────────────────────────────────────────────────
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    // ─── Codec errors ───────────────────────────────────────────────────────
    /// Failed to decode data.
    #[error("decode error: {0}")]
    Decode(String),

    /// Failed to encode data.
    #[error("encode error: {0}")]
    Encode(String),

    // ─── Delta merge errors ─────────────────────────────────────────────────
    /// Failed to merge delta into snapshot.
    #[error("merge error: {0}")]
    MergeError(String),

    // ─── Internal errors ────────────────────────────────────────────────────
    /// Internal error (bug).
    #[error("internal error: {0}")]
    Internal(String),
}

impl PirError {
    /// Two INDEX slots among the bins probed for one script carry that
    /// script's fingerprint tag and point to different data. A slot holds no
    /// script key, so a client cannot tell which is the script's and refuses
    /// the batch instead of taking the first. (The two cuckoo bins of a
    /// script can be one bin; the same slot seen twice is not ambiguous.) A
    /// database build refuses two keys with one tag
    /// (`tools/db-builder/src/tag_check.rs`).
    pub fn ambiguous_index_entry() -> Self {
        Self::VerificationFailed(
            "two INDEX slots carry the queried fingerprint tag; the entry is ambiguous".into(),
        )
    }

    /// Classify this error into a categorical [`ErrorKind`].
    ///
    /// This is the primary entry point for retry logic and UI decisions
    /// — see the module-level docs for the full mapping table.
    pub fn kind(&self) -> ErrorKind {
        match self {
            // Transport / transient
            PirError::Timeout(_)
            | PirError::ConnectionClosed(_)
            | PirError::ConnectionFailed(_)
            | PirError::Transient { .. } => ErrorKind::TransientNetwork,

            // Session loss
            PirError::SessionEvicted(_) => ErrorKind::SessionEvicted,

            // Version / feature skew
            PirError::ProtocolSkew { .. } | PirError::UnexpectedResponse { .. } => {
                ErrorKind::ProtocolSkew
            }

            // Merkle verification
            PirError::MerkleVerificationFailed(_) | PirError::VerificationFailed(_) => {
                ErrorKind::MerkleVerificationFailed
            }

            // Server-side generic errors (non-eviction)
            PirError::Protocol(_) | PirError::ServerError(_) => ErrorKind::ServerError,

            // Client-side misuse
            PirError::NotConnected
            | PirError::InvalidState(_)
            | PirError::BackendState(_)
            | PirError::Config(_)
            | PirError::MissingServer(_)
            | PirError::InvalidScriptHash(_) => ErrorKind::ClientError,

            // Data/payload errors
            PirError::DatabaseNotFound(_)
            | PirError::InvalidCatalog(_)
            | PirError::NoSyncPath(_)
            | PirError::QueryFailed(_)
            | PirError::Decode(_)
            | PirError::Encode(_)
            | PirError::MergeError(_) => ErrorKind::DataError,

            // Everything else
            PirError::Io(_) | PirError::Internal(_) => ErrorKind::Other,
        }
    }

    /// Returns true if this is a connection-related error (transport
    /// failure, timeout, or not-connected). Retained for backwards
    /// compatibility with [`crate::error::PirError`] callers in
    /// `pir-sdk-client`'s reconnect loop.
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            PirError::ConnectionFailed(_)
                | PirError::ConnectionClosed(_)
                | PirError::Timeout(_)
                | PirError::NotConnected
                | PirError::Transient { .. }
        )
    }

    /// Returns true if this is a protocol-related error (malformed
    /// wire data, server-error frame, unexpected response, or
    /// protocol skew).
    pub fn is_protocol_error(&self) -> bool {
        matches!(
            self,
            PirError::Protocol(_)
                | PirError::ServerError(_)
                | PirError::UnexpectedResponse { .. }
                | PirError::ProtocolSkew { .. }
        )
    }

    /// Returns true if retrying the same operation (possibly after
    /// transparent reconnect) might succeed. Covers both
    /// [`ErrorKind::TransientNetwork`] and [`ErrorKind::SessionEvicted`]
    /// — the latter requires reconnecting before the retry, which the
    /// caller is expected to handle (e.g. via
    /// `WsConnection::reconnect` + re-registration).
    ///
    /// Callers that want to distinguish "retry in place" from "retry
    /// after reconnect" should use [`is_transient_network`] and
    /// [`is_session_lost`] instead.
    ///
    /// [`is_transient_network`]: PirError::is_transient_network
    /// [`is_session_lost`]: PirError::is_session_lost
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.kind(),
            ErrorKind::TransientNetwork | ErrorKind::SessionEvicted,
        )
    }

    /// Returns true if this is a transient network failure that should
    /// be retried with exponential backoff, without needing to
    /// reconnect first.
    pub fn is_transient_network(&self) -> bool {
        matches!(self.kind(), ErrorKind::TransientNetwork)
    }

    /// Returns true if the server lost our session (LRU eviction,
    /// expired hint session) — the caller should reconnect and retry.
    /// Also true for [`ErrorKind::TransientNetwork`] since a dropped
    /// connection also destroys session state; callers that want to
    /// handle those two cases differently should use [`kind`] directly.
    ///
    /// [`kind`]: PirError::kind
    pub fn is_session_lost(&self) -> bool {
        matches!(
            self.kind(),
            ErrorKind::SessionEvicted | ErrorKind::TransientNetwork,
        )
    }

    /// Returns true if Merkle verification failed at the pipeline
    /// level. Per-query Merkle failures are **not** surfaced this way
    /// — they set the result's `merkle_verified = false` (see
    /// [`QueryResult::merkle_failed`](crate::types::QueryResult::merkle_failed))
    /// so the rest of the batch can succeed.
    pub fn is_verification_failure(&self) -> bool {
        matches!(self.kind(), ErrorKind::MerkleVerificationFailed)
    }

    /// Returns true if this is a protocol-version or feature-support
    /// mismatch. Not retryable — one side must be upgraded.
    pub fn is_protocol_skew(&self) -> bool {
        matches!(self.kind(), ErrorKind::ProtocolSkew)
    }
}

// ─── Conversion helpers ─────────────────────────────────────────────────────

impl From<&str> for PirError {
    fn from(s: &str) -> Self {
        PirError::Internal(s.to_string())
    }
}

impl From<String> for PirError {
    fn from(s: String) -> Self {
        PirError::Internal(s)
    }
}

#[cfg(test)]
mod tests;
