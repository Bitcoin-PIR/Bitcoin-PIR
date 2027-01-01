use super::*;

#[test]
fn kind_classifies_transient_network() {
    assert_eq!(
        PirError::Timeout("slow".into()).kind(),
        ErrorKind::TransientNetwork
    );
    assert_eq!(
        PirError::ConnectionClosed("eof".into()).kind(),
        ErrorKind::TransientNetwork
    );
    assert_eq!(
        PirError::ConnectionFailed("dns".into()).kind(),
        ErrorKind::TransientNetwork
    );
    assert_eq!(
        PirError::Transient {
            origin: "keepalive",
            context: "blip".into(),
        }
        .kind(),
        ErrorKind::TransientNetwork
    );
}

#[test]
fn kind_classifies_session_evicted() {
    assert_eq!(
        PirError::SessionEvicted("LRU".into()).kind(),
        ErrorKind::SessionEvicted
    );
}

#[test]
fn kind_classifies_protocol_skew() {
    assert_eq!(
        PirError::ProtocolSkew {
            expected: "catalog v2".into(),
            actual: "catalog v1".into(),
        }
        .kind(),
        ErrorKind::ProtocolSkew
    );
    assert_eq!(
        PirError::UnexpectedResponse {
            expected: "RESP_X",
            actual: "0xff".into(),
        }
        .kind(),
        ErrorKind::ProtocolSkew
    );
}

#[test]
fn kind_classifies_merkle_verification() {
    assert_eq!(
        PirError::MerkleVerificationFailed("tampered".into()).kind(),
        ErrorKind::MerkleVerificationFailed
    );
    // Legacy alias still classifies correctly.
    assert_eq!(
        PirError::VerificationFailed("legacy".into()).kind(),
        ErrorKind::MerkleVerificationFailed
    );
}

#[test]
fn kind_classifies_server_errors() {
    assert_eq!(
        PirError::Protocol("bad frame".into()).kind(),
        ErrorKind::ServerError
    );
    assert_eq!(
        PirError::ServerError("db not found".into()).kind(),
        ErrorKind::ServerError
    );
}

#[test]
fn kind_classifies_client_errors() {
    assert_eq!(PirError::NotConnected.kind(), ErrorKind::ClientError);
    assert_eq!(
        PirError::InvalidState("x".into()).kind(),
        ErrorKind::ClientError
    );
    assert_eq!(
        PirError::BackendState("hints".into()).kind(),
        ErrorKind::ClientError
    );
    assert_eq!(
        PirError::Config("bad".into()).kind(),
        ErrorKind::ClientError
    );
    assert_eq!(
        PirError::MissingServer("hint".into()).kind(),
        ErrorKind::ClientError
    );
    assert_eq!(
        PirError::InvalidScriptHash("short".into()).kind(),
        ErrorKind::ClientError
    );
}

#[test]
fn kind_classifies_data_errors() {
    assert_eq!(PirError::DatabaseNotFound(7).kind(), ErrorKind::DataError);
    assert_eq!(
        PirError::InvalidCatalog("bad".into()).kind(),
        ErrorKind::DataError
    );
    assert_eq!(
        PirError::NoSyncPath("gap".into()).kind(),
        ErrorKind::DataError
    );
    assert_eq!(
        PirError::QueryFailed("boom".into()).kind(),
        ErrorKind::DataError
    );
    assert_eq!(
        PirError::Decode("short".into()).kind(),
        ErrorKind::DataError
    );
    assert_eq!(PirError::Encode("huh".into()).kind(), ErrorKind::DataError);
    assert_eq!(
        PirError::MergeError("conflict".into()).kind(),
        ErrorKind::DataError
    );
}

#[test]
fn kind_classifies_other() {
    let io_err = io::Error::other("oops");
    assert_eq!(PirError::Io(io_err).kind(), ErrorKind::Other);
    assert_eq!(PirError::Internal("bug".into()).kind(), ErrorKind::Other);
}

#[test]
fn is_transient_network_matches_kind() {
    assert!(PirError::Timeout("t".into()).is_transient_network());
    assert!(PirError::ConnectionClosed("c".into()).is_transient_network());
    assert!(PirError::ConnectionFailed("c".into()).is_transient_network());
    assert!(PirError::Transient {
        origin: "x",
        context: "y".into(),
    }
    .is_transient_network());
    assert!(!PirError::SessionEvicted("e".into()).is_transient_network());
    assert!(!PirError::NotConnected.is_transient_network());
}

#[test]
fn is_session_lost_covers_transient_and_evicted() {
    assert!(PirError::Timeout("t".into()).is_session_lost());
    assert!(PirError::ConnectionClosed("c".into()).is_session_lost());
    assert!(PirError::SessionEvicted("e".into()).is_session_lost());
    // Not session-lost:
    assert!(!PirError::NotConnected.is_session_lost());
    assert!(!PirError::Protocol("x".into()).is_session_lost());
    assert!(!PirError::MerkleVerificationFailed("m".into()).is_session_lost());
}

#[test]
fn is_verification_failure_matches_merkle_variants() {
    assert!(PirError::MerkleVerificationFailed("m".into()).is_verification_failure());
    assert!(PirError::VerificationFailed("legacy".into()).is_verification_failure());
    assert!(!PirError::ServerError("s".into()).is_verification_failure());
    assert!(!PirError::Timeout("t".into()).is_verification_failure());
}

#[test]
fn is_protocol_skew_matches_skew_variants() {
    assert!(PirError::ProtocolSkew {
        expected: "a".into(),
        actual: "b".into(),
    }
    .is_protocol_skew());
    assert!(PirError::UnexpectedResponse {
        expected: "x",
        actual: "y".into(),
    }
    .is_protocol_skew());
    assert!(!PirError::Protocol("p".into()).is_protocol_skew());
    assert!(!PirError::ServerError("s".into()).is_protocol_skew());
}

#[test]
fn is_retryable_covers_transient_and_session_evicted() {
    assert!(PirError::Timeout("t".into()).is_retryable());
    assert!(PirError::ConnectionClosed("c".into()).is_retryable());
    assert!(PirError::ConnectionFailed("f".into()).is_retryable());
    assert!(PirError::Transient {
        origin: "r",
        context: "b".into()
    }
    .is_retryable());
    assert!(PirError::SessionEvicted("e".into()).is_retryable());
    // Non-retryable:
    assert!(!PirError::NotConnected.is_retryable());
    assert!(!PirError::Protocol("p".into()).is_retryable());
    assert!(!PirError::ServerError("s".into()).is_retryable());
    assert!(!PirError::MerkleVerificationFailed("m".into()).is_retryable());
    assert!(!PirError::ProtocolSkew {
        expected: "a".into(),
        actual: "b".into()
    }
    .is_retryable());
    assert!(!PirError::InvalidState("s".into()).is_retryable());
}

#[test]
fn is_connection_error_back_compat() {
    // Original behaviour: Timeout / ConnectionClosed / ConnectionFailed / NotConnected.
    assert!(PirError::Timeout("t".into()).is_connection_error());
    assert!(PirError::ConnectionClosed("c".into()).is_connection_error());
    assert!(PirError::ConnectionFailed("f".into()).is_connection_error());
    assert!(PirError::NotConnected.is_connection_error());
    // New: Transient also counts as a connection error.
    assert!(PirError::Transient {
        origin: "r",
        context: "b".into(),
    }
    .is_connection_error());
    // Non-connection errors still aren't.
    assert!(!PirError::Protocol("p".into()).is_connection_error());
    assert!(!PirError::SessionEvicted("e".into()).is_connection_error());
}

#[test]
fn is_protocol_error_covers_skew_and_unexpected() {
    assert!(PirError::Protocol("p".into()).is_protocol_error());
    assert!(PirError::ServerError("s".into()).is_protocol_error());
    assert!(PirError::UnexpectedResponse {
        expected: "x",
        actual: "y".into(),
    }
    .is_protocol_error());
    assert!(PirError::ProtocolSkew {
        expected: "a".into(),
        actual: "b".into(),
    }
    .is_protocol_error());
    // Non-protocol errors.
    assert!(!PirError::Timeout("t".into()).is_protocol_error());
    assert!(!PirError::SessionEvicted("e".into()).is_protocol_error());
}

#[test]
fn error_kind_is_copy() {
    let k = ErrorKind::SessionEvicted;
    let k2 = k;
    assert_eq!(k, k2);
}

#[test]
fn new_variants_format_properly() {
    let e = PirError::Transient {
        origin: "reconnect",
        context: "peer reset".into(),
    };
    assert_eq!(e.to_string(), "transient (reconnect): peer reset");

    let e = PirError::SessionEvicted("LRU".into());
    assert_eq!(e.to_string(), "session evicted: LRU");

    let e = PirError::MerkleVerificationFailed("tampered".into());
    assert_eq!(e.to_string(), "merkle verification failed: tampered");

    let e = PirError::ProtocolSkew {
        expected: "v2".into(),
        actual: "v1".into(),
    };
    assert_eq!(e.to_string(), "protocol skew: expected v2, got v1");
}

#[test]
fn detects_server_overloaded_errors() {
    assert!(
        PirError::ServerError("server overloaded: host memory pressure; retry later".into())
            .is_server_overloaded()
    );
    assert!(
        PirError::ServerError("query: server overloaded: host memory pressure".into())
            .is_server_overloaded()
    );
    assert!(!PirError::ServerError("free capacity busy: onion".into()).is_server_overloaded());
    assert!(!PirError::Timeout("t".into()).is_server_overloaded());
}
