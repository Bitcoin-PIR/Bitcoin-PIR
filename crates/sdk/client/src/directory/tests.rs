use super::*;

const NOW: u64 = 1_800_000_000;
const KEY: [u8; 32] = [7; 32];

#[derive(Clone, Copy)]
enum Relay {
    /// Answers every REQ with EOSE and no events.
    Empty,
    /// Refuses every subscription.
    Closed,
    /// Sends an EVENT under an unknown subscription id.
    Stray,
    /// Never answers.
    Silent,
}

/// An in-process relay with one behaviour; returns its `ws://` URL.
async fn relay(behaviour: Relay) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        while let Some(Ok(message)) = socket.next().await {
            let Message::Text(text) = message else {
                continue;
            };
            let request: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
            let id = request[1].as_str().unwrap();
            let reply = match behaviour {
                Relay::Empty => format!(r#"["EOSE","{id}"]"#),
                Relay::Closed => format!(r#"["CLOSED","{id}","error: not here"]"#),
                Relay::Stray => r#"["EVENT","bitcoinpir-directory-v1-elsewhere",{}]"#.to_owned(),
                Relay::Silent => continue,
            };
            if socket.send(Message::Text(reply)).await.is_err() {
                break;
            }
        }
    });
    url
}

fn config(mode: DirectoryRelayModeV1, relays: Vec<String>) -> DirectoryConfigV1 {
    DirectoryConfigV1 {
        mode,
        relays,
        directory_pubkey: KEY,
        timeout: Duration::from_millis(500),
    }
}

#[tokio::test]
async fn an_empty_relay_yields_a_degraded_catalog_with_every_shard_rejected() {
    let url = relay(Relay::Empty).await;
    let config = config(
        DirectoryRelayModeV1::CentralizedSingleRelay,
        vec![url.clone()],
    );
    let found = discover_directory_v1(&config, DirectoryRollbackFloorsV1::default(), NOW)
        .await
        .unwrap();
    assert_eq!(found.relays, [url]);
    assert!(found.unreachable.is_empty());
    assert!(found.degraded);
    assert_eq!(found.catalog.valid_until, 0);
    assert!(found.catalog.shards.is_empty() && found.catalog.entries.is_empty());
    // Each shard is rejected for the relay view, then as a whole.
    assert_eq!(found.catalog.rejected.len(), 32);
    assert!(found.catalog.rejected[..16]
        .iter()
        .all(|rejection| rejection.relay == Some(0)));
    assert!(found.catalog.rejected[16..]
        .iter()
        .all(|rejection| rejection.relay.is_none()));
    assert_eq!(found.catalog.state, DirectoryRollbackFloorsV1::default());
    assert_eq!(found.candidates(DirectoryBackendV1::Onion).count(), 0);
}

#[tokio::test]
async fn a_relay_that_closes_stalls_or_strays_contributes_no_view() {
    let good = relay(Relay::Empty).await;
    let closed = relay(Relay::Closed).await;
    let silent = relay(Relay::Silent).await;
    let stray = relay(Relay::Stray).await;
    let config = config(
        DirectoryRelayModeV1::StrictMultiRelay,
        vec![good.clone(), closed.clone(), silent.clone(), stray.clone()],
    );
    let found = discover_directory_v1(&config, DirectoryRollbackFloorsV1::default(), NOW)
        .await
        .unwrap();
    assert_eq!(found.relays, [good]);
    let reasons = found
        .unreachable
        .iter()
        .map(|failure| (failure.relay.as_str(), failure.reason.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(reasons.len(), 3);
    assert!(reasons.contains(&(
        closed.as_str(),
        "relay closed a subscription: error: not here"
    )));
    assert!(reasons.contains(&(silent.as_str(), "no EOSE on every shard within 500 ms")));
    assert!(reasons.contains(&(
        stray.as_str(),
        "relay sent an EVENT outside an open subscription"
    )));
    assert!(found.degraded);
}

#[tokio::test]
async fn a_relay_that_is_not_listening_is_unreachable_not_an_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    drop(listener);
    let config = config(
        DirectoryRelayModeV1::CentralizedSingleRelay,
        vec![url.clone()],
    );
    let found = discover_directory_v1(&config, DirectoryRollbackFloorsV1::default(), NOW)
        .await
        .unwrap();
    assert!(found.relays.is_empty());
    assert_eq!(found.unreachable.len(), 1);
    assert_eq!(found.unreachable[0].relay, url);
    assert!(found.unreachable[0].reason.starts_with("connect failed"));
    assert_eq!(found.catalog.rejected.len(), 16);
}

#[tokio::test]
async fn the_mode_fixes_the_relay_count() {
    let one = "wss://one.example".to_owned();
    let two = "wss://two.example".to_owned();
    for (mode, relays) in [
        (
            DirectoryRelayModeV1::CentralizedSingleRelay,
            vec![one.clone(), two.clone()],
        ),
        (DirectoryRelayModeV1::CentralizedSingleRelay, vec![]),
        (DirectoryRelayModeV1::StrictMultiRelay, vec![one.clone()]),
        (
            DirectoryRelayModeV1::StrictMultiRelay,
            vec![one.clone(), one.clone()],
        ),
        (
            DirectoryRelayModeV1::StrictMultiRelay,
            (0..9).map(|i| format!("wss://{i}.example")).collect(),
        ),
    ] {
        let error = discover_directory_v1(
            &config(mode, relays),
            DirectoryRollbackFloorsV1::default(),
            NOW,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, PirError::Config(_)), "{error:?}");
    }
}

#[test]
fn candidates_pair_each_entry_with_its_hint_for_the_backend() {
    let entry = |server_id: &str, hints: Vec<DirectoryCatalogHintV1>| DirectoryCatalogEntryV1 {
        provider_id: "00".repeat(32),
        event_id: "11".repeat(32),
        directory_sequence: 1,
        valid_until: NOW + 60,
        server_id: server_id.to_owned(),
        operator_pubkey: "22".repeat(32),
        endpoints: vec![format!("wss://{server_id}.example")],
        health: DirectoryHealthClassV1::Available,
        hints,
    };
    let hint = |backend, access| DirectoryCatalogHintV1 {
        backend,
        role: DirectoryServerRoleV1::Primary,
        access,
        attestation: DirectoryAttestationV1::None,
    };
    let found = DirectoryDiscoveryV1 {
        mode: DirectoryRelayModeV1::CentralizedSingleRelay,
        degraded: true,
        relays: vec![],
        unreachable: vec![],
        catalog: DirectoryCatalogV1 {
            valid_until: NOW + 60,
            shards: vec![],
            entries: vec![
                entry(
                    "a",
                    vec![hint(
                        DirectoryBackendV1::Onion,
                        DirectoryAccessClassV1::Free,
                    )],
                ),
                entry(
                    "b",
                    vec![
                        hint(DirectoryBackendV1::Onion, DirectoryAccessClassV1::Paid),
                        hint(DirectoryBackendV1::Oram, DirectoryAccessClassV1::BestEffort),
                    ],
                ),
            ],
            rejected: vec![],
            state: DirectoryRollbackFloorsV1::default(),
        },
    };
    let onion = found
        .candidates(DirectoryBackendV1::Onion)
        .map(|(entry, hint)| (entry.server_id.as_str(), hint.access))
        .collect::<Vec<_>>();
    assert_eq!(
        onion,
        [
            ("a", DirectoryAccessClassV1::Free),
            ("b", DirectoryAccessClassV1::Paid)
        ]
    );
    assert_eq!(found.candidates(DirectoryBackendV1::Oram).count(), 1);
}
