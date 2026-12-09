use std::io::{Read, Write};
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConnection, Error, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection,
};

use super::*;

// Generated Ed25519 test root CA + end-entity leaf cert (`CN=localhost`,
// SAN `DNS:localhost`, valid 2026-12-09 to 2126-11-15) for offline TLS tests.
const TEST_CA_CERT_DER: &[u8] = &[
    48, 130, 1, 51, 48, 129, 230, 160, 3, 2, 1, 2, 2, 20, 92, 145, 95, 226, 195, 113, 202, 72, 124,
    169, 222, 247, 252, 109, 172, 143, 48, 189, 27, 245, 48, 5, 6, 3, 43, 101, 112, 48, 23, 49, 21,
    48, 19, 6, 3, 85, 4, 3, 12, 12, 84, 101, 115, 116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 32,
    23, 13, 50, 54, 49, 50, 48, 57, 49, 48, 50, 54, 53, 56, 90, 24, 15, 50, 49, 50, 54, 49, 49, 49,
    53, 49, 48, 50, 54, 53, 56, 90, 48, 23, 49, 21, 48, 19, 6, 3, 85, 4, 3, 12, 12, 84, 101, 115,
    116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0, 91, 159,
    208, 55, 110, 243, 108, 93, 254, 70, 55, 136, 128, 90, 10, 208, 94, 90, 209, 101, 153, 246,
    231, 98, 4, 229, 206, 169, 173, 37, 183, 169, 163, 66, 48, 64, 48, 29, 6, 3, 85, 29, 14, 4, 22,
    4, 20, 154, 218, 24, 23, 21, 129, 205, 163, 54, 141, 56, 241, 254, 132, 82, 75, 13, 10, 176,
    13, 48, 15, 6, 3, 85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 14, 6, 3, 85, 29, 15, 1,
    1, 255, 4, 4, 3, 2, 1, 6, 48, 5, 6, 3, 43, 101, 112, 3, 65, 0, 86, 127, 219, 161, 224, 135,
    135, 70, 102, 228, 20, 44, 167, 160, 79, 61, 42, 172, 8, 247, 113, 96, 135, 58, 35, 156, 201,
    231, 236, 163, 70, 79, 204, 217, 174, 40, 139, 208, 213, 91, 180, 241, 54, 180, 217, 122, 72,
    179, 251, 51, 3, 196, 48, 149, 139, 219, 152, 177, 88, 24, 100, 64, 102, 1,
];

const TEST_KEY_DER: &[u8] = &[
    48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32, 185, 7, 59, 72, 88, 78, 237, 20, 11,
    236, 141, 149, 17, 40, 190, 131, 117, 66, 167, 113, 197, 24, 205, 85, 199, 199, 90, 152, 12,
    122, 200, 60,
];

const TEST_CERT_DER: &[u8] = &[
    48, 130, 1, 57, 48, 129, 236, 160, 3, 2, 1, 2, 2, 20, 112, 150, 100, 71, 58, 77, 4, 1, 155,
    239, 15, 244, 227, 63, 72, 179, 127, 104, 136, 0, 48, 5, 6, 3, 43, 101, 112, 48, 23, 49, 21,
    48, 19, 6, 3, 85, 4, 3, 12, 12, 84, 101, 115, 116, 32, 82, 111, 111, 116, 32, 67, 65, 48, 32,
    23, 13, 50, 54, 49, 50, 48, 57, 49, 48, 50, 54, 53, 56, 90, 24, 15, 50, 49, 50, 54, 49, 49, 49,
    53, 49, 48, 50, 54, 53, 56, 90, 48, 20, 49, 18, 48, 16, 6, 3, 85, 4, 3, 12, 9, 108, 111, 99,
    97, 108, 104, 111, 115, 116, 48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0, 187, 160, 96, 143,
    231, 143, 48, 209, 52, 112, 232, 70, 104, 89, 31, 13, 224, 71, 208, 70, 216, 107, 233, 125,
    111, 195, 6, 57, 230, 23, 74, 209, 163, 75, 48, 73, 48, 12, 6, 3, 85, 29, 19, 1, 1, 255, 4, 2,
    48, 0, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 7, 128, 48, 19, 6, 3, 85, 29, 37, 4,
    12, 48, 10, 6, 8, 43, 6, 1, 5, 5, 7, 3, 1, 48, 20, 6, 3, 85, 29, 17, 4, 13, 48, 11, 130, 9,
    108, 111, 99, 97, 108, 104, 111, 115, 116, 48, 5, 6, 3, 43, 101, 112, 3, 65, 0, 13, 64, 65,
    178, 73, 175, 152, 151, 0, 127, 216, 154, 163, 210, 190, 200, 166, 20, 7, 208, 235, 142, 139,
    27, 166, 75, 47, 81, 49, 219, 104, 191, 21, 47, 164, 173, 164, 203, 46, 12, 199, 101, 75, 182,
    114, 57, 168, 165, 34, 113, 163, 92, 212, 26, 33, 88, 120, 169, 173, 165, 255, 209, 167, 3,
];

fn test_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(TEST_CA_CERT_DER.to_vec()))
        .expect("valid test CA cert");
    roots
}

fn test_server_config(provider: CryptoProvider) -> Arc<ServerConfig> {
    let certs = vec![CertificateDer::from(TEST_CERT_DER.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 supported")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("valid test server cert/key"),
    )
}

fn drive_tls_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
    let mut buf = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            server.read_tls(&mut &buf[..]).unwrap();
            server.process_new_packets().unwrap();
        }
        buf.clear();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            client.read_tls(&mut &buf[..]).unwrap();
            client.process_new_packets().unwrap();
        }
    }
}

#[test]
fn pq_tls13_negotiates_x25519mlkem768_and_transfers_data() {
    let client_cfg = Arc::new(tls13_client_config(test_roots()));
    let server_cfg = test_server_config(pq_ring_provider());

    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();

    drive_tls_handshake(&mut client, &mut server);

    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );

    client.writer().write_all(b"ping-pq").unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    server.read_tls(&mut &wire[..]).unwrap();
    server.process_new_packets().unwrap();
    let mut got = [0u8; 7];
    server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping-pq");
}

#[test]
fn pq_client_falls_back_to_x25519_against_classical_ring_server() {
    let client_cfg = Arc::new(tls13_client_config(test_roots()));
    let server_cfg = test_server_config(rustls::crypto::ring::default_provider());

    let mut client =
        ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();

    drive_tls_handshake(&mut client, &mut server);

    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
}

#[test]
fn pq_client_config_enforces_tls13_and_rejects_bad_shares() {
    let provider = pq_ring_provider();
    assert!(!provider.cipher_suites.is_empty());
    assert!(provider
        .cipher_suites
        .iter()
        .all(|s| s.version().version == ProtocolVersion::TLSv1_3));
    assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);

    let err = X25519MLKEM768
        .start_and_complete(&[0u8; 32])
        .err()
        .expect("short client share must fail");
    assert_eq!(err, Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));

    let active = X25519MLKEM768.start().unwrap();
    assert_eq!(active.pub_key().len(), MLKEM768_EK_LEN + X25519_PUBKEY_LEN);
    assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
    assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
    let complete_err = active
        .complete(&[0u8; 32])
        .err()
        .expect("short server share must fail");
    assert_eq!(
        complete_err,
        Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
    );
}
