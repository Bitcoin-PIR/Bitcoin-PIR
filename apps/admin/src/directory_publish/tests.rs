use super::*;
use std::collections::VecDeque;

use futures_util::future;
use pir_directory_nostr::{
    DirectoryCatalogCheckpointV1, DirectoryEntryV1, DirectoryHealthClassV1, DirectoryHealthV1,
    DirectoryPublisherKeyV1,
};
use tokio_tungstenite::tungstenite::protocol::Role;

const NOW: u64 = 1_500;

fn entry_event(key: &DirectoryPublisherKeyV1, sequence: u64) -> PublishEventV1 {
    let entry = DirectoryEntryV1::new_tombstone(
        [sequence as u8; 32],
        sequence,
        2_000,
        DirectoryHealthV1 {
            class: DirectoryHealthClassV1::Unavailable,
            observed_bucket: NOW,
        },
        NOW,
    )
    .unwrap();
    let event = key
        .sign_entry_event(&entry, NOW, &[sequence as u8; 32])
        .unwrap();
    PublishEventV1 {
        exact_message: String::from_utf8(event.to_event_message_json_bytes().unwrap()).unwrap(),
        event_id: *event.id(),
        signature: *event.signature(),
    }
}

fn ok_message(event: &PublishEventV1, accepted: bool) -> String {
    serde_json::to_string(&("OK", hex::encode(event.event_id), accepted, "stored")).unwrap()
}

#[test]
fn relay_targets_require_explicit_centralized_opt_in_or_two_to_eight_strict_hosts() {
    assert!(validate_relay_targets_v1(vec![], RelaySetModeV1::StrictMultiRelay).is_err());
    assert!(validate_relay_targets_v1(
        vec!["wss://one.example".into()],
        RelaySetModeV1::StrictMultiRelay
    )
    .is_err());
    let centralized = validate_relay_targets_v1(
        vec!["wss://one.example".into()],
        RelaySetModeV1::CentralizedSingleRelay,
    )
    .unwrap();
    assert_eq!(centralized.len(), 1);
    assert_eq!(
        RelaySetModeV1::CentralizedSingleRelay.assurance(),
        "centralized-degraded-no-relay-cross-check"
    );
    assert!(validate_relay_targets_v1(
        vec!["wss://one.example".into(), "wss://two.example".into()],
        RelaySetModeV1::CentralizedSingleRelay,
    )
    .is_err());
    assert!(validate_relay_targets_v1(
        (0..=MAX_RELAYS_V1)
            .map(|index| format!("wss://relay-{index}.example"))
            .collect(),
        RelaySetModeV1::StrictMultiRelay,
    )
    .is_err());
    assert!(validate_relay_targets_v1(
        vec!["ws://one.example".into(), "wss://two.example".into()],
        RelaySetModeV1::StrictMultiRelay
    )
    .is_err());
    assert!(validate_relay_targets_v1(
        vec!["wss://user@one.example".into(), "wss://two.example".into()],
        RelaySetModeV1::StrictMultiRelay
    )
    .is_err());
    assert!(validate_relay_targets_v1(
        vec!["wss://one.example/v1".into(), "wss://two.example".into()],
        RelaySetModeV1::StrictMultiRelay
    )
    .is_err());
    assert!(validate_relay_targets_v1(
        vec!["wss://one.example/a".into(), "wss://one.example/b".into()],
        RelaySetModeV1::StrictMultiRelay
    )
    .is_err());
    let targets = validate_relay_targets_v1(
        vec!["wss://one.example".into(), "wss://two.example:8443".into()],
        RelaySetModeV1::StrictMultiRelay,
    )
    .unwrap();
    assert_eq!(targets[0].host, "one.example");
    assert_eq!(targets[1].host, "two.example");
}

#[test]
fn loopback_publisher_mode_accepts_only_exact_loopback_ws_ports() {
    let one = validate_relay_targets_with_mode_v1(
        vec!["ws://127.0.0.1:8097".into()],
        RelaySetModeV1::CentralizedSingleRelay,
        true,
    )
    .unwrap();
    assert_eq!(one[0].host, "127.0.0.1:8097");
    assert_eq!(one[0].url, "ws://127.0.0.1:8097");
    for bad in [
        "wss://127.0.0.1:8097",
        "ws://localhost:8097",
        "ws://127.0.0.1:08097",
        "ws://127.0.0.1:8097/",
        "ws://127.0.0.1:8097/publish",
        "ws://127.0.0.1",
        "ws://127.0.0.1:0",
        "ws://127.0.0.1:65536",
        "ws://10.0.0.1:8097",
        "ws://[::1]:8097",
    ] {
        assert!(
            validate_relay_targets_with_mode_v1(
                vec![bad.into()],
                RelaySetModeV1::CentralizedSingleRelay,
                true,
            )
            .is_err(),
            "accepted {bad}"
        );
    }
    assert!(validate_relay_targets_with_mode_v1(
        vec!["ws://127.0.0.1:8097".into()],
        RelaySetModeV1::CentralizedSingleRelay,
        false,
    )
    .is_err());
    let two = validate_relay_targets_with_mode_v1(
        vec!["ws://127.0.0.1:8097".into(), "ws://127.0.0.1:8099".into()],
        RelaySetModeV1::StrictMultiRelay,
        true,
    )
    .unwrap();
    assert_eq!(two.len(), 2);
    assert!(validate_relay_targets_with_mode_v1(
        vec!["ws://127.0.0.1:8097".into(), "ws://127.0.0.1:8097".into()],
        RelaySetModeV1::StrictMultiRelay,
        true,
    )
    .is_err());
}

#[test]
fn event_set_digest_fixture_is_stable_and_order_independent() {
    let events = vec![
        PublishEventV1 {
            exact_message: String::new(),
            event_id: [3; 32],
            signature: [4; 64],
        },
        PublishEventV1 {
            exact_message: String::new(),
            event_id: [1; 32],
            signature: [2; 64],
        },
    ];
    assert_eq!(
        hex::encode(event_set_digest_v1(&events).unwrap()),
        "56ae675b14cb305c03b5d6d9a6f9475702fc263629e9f33a4ac93d4c8399dd6c"
    );
}

#[test]
fn artifact_loader_accepts_exact_single_and_checkpoint_bundle() {
    let directory = tempfile::tempdir().unwrap();
    let key = DirectoryPublisherKeyV1::from_secret_bytes([21; 32]).unwrap();
    let entry = entry_event(&key, 1);
    let entry_path = directory.path().join("entry.json");
    std::fs::write(&entry_path, entry.exact_message.as_bytes()).unwrap();

    let mut checkpoint_messages = Vec::new();
    for shard in 0..DIRECTORY_SHARD_COUNT_V1 {
        let checkpoint =
            DirectoryCatalogCheckpointV1::new(shard, 8, 1_000, 2_000, Vec::new(), NOW).unwrap();
        let event = key
            .sign_checkpoint_event(&checkpoint, NOW, &[shard; 32])
            .unwrap();
        checkpoint_messages.push(event.to_event_message_json_bytes().unwrap());
    }
    let checkpoints =
        encode_json_array(&checkpoint_messages, MAX_CHECKPOINT_BUNDLE_BYTES_V1).unwrap();
    let checkpoint_path = directory.path().join("checkpoints.json");
    std::fs::write(&checkpoint_path, checkpoints).unwrap();

    let loaded =
        load_publish_events_v1(&[entry_path, checkpoint_path], key.public_key(), NOW).unwrap();
    assert_eq!(loaded.events.len(), 17);
    assert_eq!(loaded.events[0].exact_message, entry.exact_message);
    assert_eq!(loaded.artifacts.len(), 2);
}

#[test]
fn artifact_loader_rejects_wrong_key_tamper_noncanonical_and_duplicates() {
    let directory = tempfile::tempdir().unwrap();
    let key = DirectoryPublisherKeyV1::from_secret_bytes([22; 32]).unwrap();
    let wrong = DirectoryPublisherKeyV1::from_secret_bytes([23; 32]).unwrap();
    let event = entry_event(&key, 1);
    let path = directory.path().join("entry.json");
    std::fs::write(&path, event.exact_message.as_bytes()).unwrap();
    assert!(load_publish_events_v1(std::slice::from_ref(&path), wrong.public_key(), NOW).is_err());
    let duplicate = load_publish_events_v1(&[path.clone(), path.clone()], key.public_key(), NOW);
    assert!(duplicate.is_err());
    assert!(duplicate.err().unwrap().contains("duplicate"));

    let noncanonical = directory.path().join("noncanonical.json");
    std::fs::write(
        &noncanonical,
        format!(" {}", event.exact_message).as_bytes(),
    )
    .unwrap();
    assert!(load_publish_events_v1(&[noncanonical], key.public_key(), NOW).is_err());

    let mut tampered = event.exact_message.into_bytes();
    let last = tampered.len() - 2;
    tampered[last] ^= 1;
    let tampered_path = directory.path().join("tampered.json");
    std::fs::write(&tampered_path, tampered).unwrap();
    assert!(load_publish_events_v1(&[tampered_path], key.public_key(), NOW).is_err());
}

#[tokio::test]
async fn websocket_session_sends_exact_events_and_accepts_ordered_true_ok() {
    let key = DirectoryPublisherKeyV1::from_secret_bytes([24; 32]).unwrap();
    let events = vec![entry_event(&key, 1), entry_event(&key, 2)];
    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
    let server_events = events.clone();
    let server_task = async move {
        for event in &server_events {
            let received = server.next().await.unwrap().unwrap();
            assert_eq!(received, Message::Text(event.exact_message.clone()));
            server
                .send(Message::Text(ok_message(event, true)))
                .await
                .unwrap();
        }
    };
    let (result, ()) = tokio::join!(
        publish_websocket_session_v1(&mut client, &events),
        server_task
    );
    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn websocket_session_rejects_false_unexpected_duplicate_and_non_text_replies() {
    let key = DirectoryPublisherKeyV1::from_secret_bytes([25; 32]).unwrap();
    let events = vec![entry_event(&key, 1), entry_event(&key, 2)];
    let cases = vec![
        (
            vec![Message::Text(ok_message(&events[0], false))],
            RelayPublishFailureV1::RelayRejected,
        ),
        (
            vec![Message::Text(
                serde_json::to_string(&("NOTICE", "no")).unwrap(),
            )],
            RelayPublishFailureV1::UnexpectedReply,
        ),
        (
            vec![Message::Text(
                serde_json::to_string(&("CLOSED", "subscription", "no")).unwrap(),
            )],
            RelayPublishFailureV1::UnexpectedReply,
        ),
        (
            vec![Message::Text(ok_message(&events[1], true))],
            RelayPublishFailureV1::UnexpectedReply,
        ),
        (
            vec![
                Message::Text(ok_message(&events[0], true)),
                Message::Text(ok_message(&events[0], true)),
            ],
            RelayPublishFailureV1::DuplicateOk,
        ),
        (
            vec![Message::Binary(b"not text".to_vec())],
            RelayPublishFailureV1::NonTextReply,
        ),
        (
            vec![Message::Ping(Vec::new())],
            RelayPublishFailureV1::NonTextReply,
        ),
    ];
    for (replies, expected) in cases {
        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let server_task = async move {
            for reply in replies {
                let _ = server.next().await.unwrap().unwrap();
                server.send(reply).await.unwrap();
            }
        };
        let (result, ()) = tokio::join!(
            publish_websocket_session_v1(&mut client, &events),
            server_task
        );
        assert_eq!(result, Err(expected));
    }
}

#[tokio::test]
async fn websocket_session_rejects_missing_and_oversized_ok() {
    let key = DirectoryPublisherKeyV1::from_secret_bytes([26; 32]).unwrap();
    let events = vec![entry_event(&key, 1)];

    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
    let server_task = async move {
        let _ = server.next().await.unwrap().unwrap();
        server.close(None).await.unwrap();
    };
    let (missing, ()) = tokio::join!(
        publish_websocket_session_v1(&mut client, &events),
        server_task
    );
    assert_eq!(missing, Err(RelayPublishFailureV1::MissingOk));

    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
    let server_task = async move {
        let _ = server.next().await.unwrap().unwrap();
        server
            .send(Message::Text(
                "x".repeat(MAX_RELAY_REPLY_MESSAGE_BYTES_V1 + 1),
            ))
            .await
            .unwrap();
    };
    let (oversized, ()) = tokio::join!(
        publish_websocket_session_v1(&mut client, &events),
        server_task
    );
    assert_eq!(oversized, Err(RelayPublishFailureV1::ReplyTooLarge));
}

enum FakeActionV1 {
    CreateReceiptCollision(PathBuf),
    Result(Result<(), RelayPublishFailureV1>),
    Pending,
}

struct FakePublisherV1 {
    actions: VecDeque<FakeActionV1>,
    attempted_hosts: Vec<String>,
}

impl RelayPublisherV1 for FakePublisherV1 {
    fn publish<'a>(
        &'a mut self,
        target: &'a RelayTargetV1,
        _events: &'a [PublishEventV1],
    ) -> Pin<Box<dyn Future<Output = Result<(), RelayPublishFailureV1>> + 'a>> {
        self.attempted_hosts.push(target.host.clone());
        match self.actions.pop_front().unwrap() {
            FakeActionV1::CreateReceiptCollision(path) => {
                std::fs::write(path, b"untrusted same-uid collision\n").unwrap();
                Box::pin(future::ready(Ok(())))
            }
            FakeActionV1::Result(result) => Box::pin(future::ready(result)),
            FakeActionV1::Pending => Box::pin(future::pending()),
        }
    }
}

#[tokio::test]
async fn all_relays_are_attempted_and_partial_failure_or_timeout_is_non_success() {
    let targets = validate_relay_targets_v1(
        vec![
            "wss://one.example".into(),
            "wss://two.example".into(),
            "wss://three.example".into(),
        ],
        RelaySetModeV1::StrictMultiRelay,
    )
    .unwrap();
    let key = DirectoryPublisherKeyV1::from_secret_bytes([27; 32]).unwrap();
    let events = vec![entry_event(&key, 1)];
    let mut publisher = FakePublisherV1 {
        actions: VecDeque::from([
            FakeActionV1::Result(Ok(())),
            FakeActionV1::Result(Err(RelayPublishFailureV1::RelayRejected)),
            FakeActionV1::Pending,
        ]),
        attempted_hosts: Vec::new(),
    };
    let digest = event_set_digest_v1(&events).unwrap();
    let outcomes = publish_all_relays_v1(
        &mut publisher,
        &targets,
        &events,
        digest,
        Duration::from_millis(10),
    )
    .await;
    assert_eq!(publisher.attempted_hosts.len(), 3);
    assert_eq!(outcomes[0].result, Ok(()));
    assert_eq!(
        outcomes[1].result,
        Err(RelayPublishFailureV1::RelayRejected)
    );
    assert_eq!(outcomes[2].result, Err(RelayPublishFailureV1::Timeout));
    assert!(outcomes
        .iter()
        .all(|outcome| outcome.event_set_digest == digest));
    assert_eq!(
        emit_publish_outcomes_v1(&outcomes, RelaySetModeV1::StrictMultiRelay),
        2
    );
}

#[tokio::test]
async fn validate_only_checks_the_exact_publish_inputs_without_calling_transport() {
    let directory = tempfile::tempdir().unwrap();
    let key = DirectoryPublisherKeyV1::from_secret_bytes([28; 32]).unwrap();
    let event = entry_event(&key, 1);
    let artifact = directory.path().join("entry.json");
    std::fs::write(&artifact, event.exact_message.as_bytes()).unwrap();
    let mut publisher = FakePublisherV1 {
        actions: VecDeque::new(),
        attempted_hosts: Vec::new(),
    };

    run_with_publisher_v1(
        DirectoryPublishArgs {
            artifacts: vec![artifact],
            artifact_manifest: None,
            relays: vec!["wss://one.example".into(), "wss://two.example".into()],
            centralized_single_relay: false,
            loopback_publisher: false,
            directory_pubkey_hex: hex::encode(key.public_key()),
            now_unix: NOW,
            relay_timeout_seconds: 1,
            receipt_directory: None,
            validate_only: true,
        },
        &mut publisher,
    )
    .await
    .unwrap();

    assert!(publisher.attempted_hosts.is_empty());
    assert!(publisher.actions.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn per_invocation_receipts_preflight_conflicts_and_converge_a_to_b() {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let directory = tempfile::tempdir().unwrap();
    let key = DirectoryPublisherKeyV1::from_secret_bytes([29; 32]).unwrap();
    let event = entry_event(&key, 1);
    let artifact = directory.path().join("entry.json");
    std::fs::write(&artifact, event.exact_message.as_bytes()).unwrap();
    let manifest = directory.path().join("artifacts.sha256");
    std::fs::write(
        &manifest,
        format!(
            "{}  {}\n",
            sha256_hex_v1(event.exact_message.as_bytes()),
            artifact.display()
        ),
    )
    .unwrap();
    let receipt_directory = directory.path().join("receipts");
    let mut receipt_directory_builder = std::fs::DirBuilder::new();
    receipt_directory_builder.mode(0o700);
    receipt_directory_builder
        .create(&receipt_directory)
        .unwrap();
    let args = || DirectoryPublishArgs {
        artifacts: vec![artifact.clone()],
        artifact_manifest: Some(manifest.clone()),
        relays: vec!["wss://one.example".into()],
        centralized_single_relay: true,
        loopback_publisher: false,
        directory_pubkey_hex: hex::encode(key.public_key()),
        now_unix: NOW,
        relay_timeout_seconds: 1,
        receipt_directory: Some(receipt_directory.clone()),
        validate_only: false,
    };
    let invocation = |id: u8| ExactInvocationV1 {
        argv: vec![
            "/opt/bitcoinpir/bpir-admin/test/bpir-admin".into(),
            "directory-artifact".into(),
            "publish".into(),
        ],
        invocation_id: format!("{id:02x}").repeat(16),
    };

    let receipt_a = publication_receipt_path_v1(&receipt_directory, &"01".repeat(16)).unwrap();
    let mut publisher_a = FakePublisherV1 {
        actions: VecDeque::from([FakeActionV1::CreateReceiptCollision(receipt_a.clone())]),
        attempted_hosts: Vec::new(),
    };
    let error = run_with_publisher_and_invocation_v1(args(), &mut publisher_a, Some(invocation(1)))
        .await
        .unwrap_err();
    assert!(
        error.contains("all relays accepted the exact event set"),
        "unexpected post-relay failure: {error}"
    );
    assert!(
        error.contains("already exists"),
        "receipt collision was not strict: {error}"
    );
    assert_eq!(publisher_a.attempted_hosts, vec!["one.example"]);
    let first = std::fs::read(&receipt_a).unwrap();
    assert_eq!(first, b"untrusted same-uid collision\n");

    // Model the reviewed centralized relay contract: replaying the exact
    // durable NIP-01 EVENT returns OK true. Invocation A may have failed
    // after its immutable receipt commit; approved invocation B can replay
    // the same bytes and publish a distinct receipt without mutating A.
    let mut exact_duplicate_b = FakePublisherV1 {
        actions: VecDeque::from([FakeActionV1::Result(Ok(()))]),
        attempted_hosts: Vec::new(),
    };
    run_with_publisher_and_invocation_v1(args(), &mut exact_duplicate_b, Some(invocation(2)))
        .await
        .unwrap();
    assert_eq!(exact_duplicate_b.attempted_hosts, vec!["one.example"]);
    let receipt_b = publication_receipt_path_v1(&receipt_directory, &"02".repeat(16)).unwrap();
    let second = std::fs::read(&receipt_b).unwrap();
    let parsed_b: serde_json::Value = serde_json::from_slice(&second).unwrap();
    assert_eq!(parsed_b["invocation_id"], "02".repeat(16));
    assert_eq!(
        parsed_b["artifacts"][0]["sha256"],
        sha256_hex_v1(event.exact_message.as_bytes())
    );

    let mut conflicting_b = FakePublisherV1 {
        actions: VecDeque::from([FakeActionV1::Result(Ok(()))]),
        attempted_hosts: Vec::new(),
    };
    let error =
        run_with_publisher_and_invocation_v1(args(), &mut conflicting_b, Some(invocation(2)))
            .await
            .unwrap_err();
    assert!(error.contains("preflight failed before relay I/O"));
    assert!(conflicting_b.attempted_hosts.is_empty());
    assert_eq!(std::fs::read(&receipt_a).unwrap(), first);
    assert_eq!(std::fs::read(&receipt_b).unwrap(), second);
    assert_eq!(std::fs::symlink_metadata(&receipt_a).unwrap().nlink(), 1);
    assert_eq!(std::fs::symlink_metadata(&receipt_b).unwrap().nlink(), 1);
}
