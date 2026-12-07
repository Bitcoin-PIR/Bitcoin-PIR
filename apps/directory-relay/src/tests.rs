use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn configuration_is_loopback_only_and_key_strict() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("relay.toml");
    let render = |public_listen: &str, publisher_listen: &str, key: &str| {
        format!(
            r#"
profile = "bitcoinpir-directory-relay-v1"
public_listen = "{public_listen}"
publisher_listen = "{publisher_listen}"
database = "/tmp/bitcoinpir-directory-test.sqlite"
directory_pubkey_hex = "{key}"
max_connections = 2
max_public_connections = 1
max_publisher_connections = 1
max_in_flight_operations = 2
max_public_in_flight_operations = 1
max_publisher_in_flight_operations = 1
max_operations_per_second = 2
max_public_operations_per_second = 1
max_publisher_operations_per_second = 1
max_egress_bytes_per_second = 2097152
max_public_egress_bytes_per_second = 1048576
max_publisher_egress_bytes_per_second = 1048576
max_egress_bytes_per_connection = 2097152
max_archive_events = 16400
max_archive_bytes = 16777216
handshake_timeout_seconds = 1
idle_timeout_seconds = 1
connection_timeout_seconds = 1
operation_timeout_seconds = 1
egress_timeout_seconds = 1
"#
        )
    };
    fs::write(
        &path,
        render("127.0.0.1:8080", "127.0.0.1:8081", &"01".repeat(32)),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(RelayConfig::try_from(Cli {
        config: path.clone()
    })
    .is_ok());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    for invalid_key in [&"00".repeat(32), &"06".repeat(32), &"ff".repeat(32)] {
        fs::write(
            &path,
            render("127.0.0.1:8080", "127.0.0.1:8081", invalid_key),
        )
        .unwrap();
        assert!(RelayConfig::try_from(Cli {
            config: path.clone()
        })
        .is_err());
    }
    fs::write(
        &path,
        render("0.0.0.0:8080", "127.0.0.1:8081", &"01".repeat(32)),
    )
    .unwrap();
    assert!(RelayConfig::try_from(Cli {
        config: path.clone()
    })
    .is_err());
    fs::write(
        &path,
        render("127.0.0.1:8080", "127.0.0.1:8081", &"AA".repeat(32)),
    )
    .unwrap();
    assert!(RelayConfig::try_from(Cli { config: path }).is_err());
}
