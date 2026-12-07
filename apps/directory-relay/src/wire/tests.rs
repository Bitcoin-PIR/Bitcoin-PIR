use super::*;
use pir_directory_nostr::{
    catalog_req_json_v1, DirectoryEntryV1, DirectoryHealthClassV1, DirectoryHealthV1,
    DirectoryPublisherKeyV1,
};

const NOW: u64 = 1_800_000;

fn signed_event(publisher: &DirectoryPublisherKeyV1) -> NostrEventV1 {
    let entry = DirectoryEntryV1::new_tombstone(
        [0x21; 32],
        1,
        NOW + 10_000,
        DirectoryHealthV1 {
            class: DirectoryHealthClassV1::Unknown,
            observed_bucket: NOW,
        },
        NOW,
    )
    .unwrap();
    publisher.sign_entry_event(&entry, NOW, &[8; 32]).unwrap()
}

#[test]
fn readback_accepts_current_publish_bound_and_rejects_duplicate() {
    let ids = (0..MAX_READBACK_IDS)
        .map(|value| format!("{value:064x}"))
        .collect::<Vec<_>>();
    let wire = serde_json::json!(["REQ", "readback", {"ids": ids}]).to_string();
    let parsed = parse_client_message(wire.as_bytes(), &[7; 32], 1).unwrap();
    let ClientMessage::Req {
        filter: RequestFilter::Ids(parsed),
        ..
    } = parsed
    else {
        panic!("wrong message");
    };
    assert_eq!(parsed.len(), MAX_READBACK_IDS);
    assert!(wire.len() < MAX_WIRE_MESSAGE_BYTES);

    let too_many = (0..=MAX_READBACK_IDS)
        .map(|value| format!("{value:064x}"))
        .collect::<Vec<_>>();
    let too_many = serde_json::json!(["REQ", "readback", {"ids": too_many}]).to_string();
    assert!(parse_client_message(too_many.as_bytes(), &[7; 32], 1).is_err());

    let duplicate =
        serde_json::json!(["REQ", "readback", {"ids": ["01".repeat(32), "01".repeat(32)]}])
            .to_string();
    assert!(parse_client_message(duplicate.as_bytes(), &[7; 32], 1).is_err());
}

#[test]
fn request_filters_are_exact() {
    let key = [9; 32];
    let valid = String::from_utf8(catalog_req_json_v1(&key, 10).unwrap()).unwrap();
    assert!(matches!(
        parse_client_message(valid.as_bytes(), &key, 1).unwrap(),
        ClientMessage::Req {
            filter: RequestFilter::Catalog { shard: 10 },
            ..
        }
    ));
    for extra in [
        serde_json::json!(["REQ", "s", {"authors": [hex::encode(key)], "kinds": [30078], "#s": [shard_tag_value_v1(0)], "limit": 1}]),
        serde_json::json!(["REQ", "s", {"ids": ["01".repeat(32)], "limit": 1}]),
        serde_json::json!(["REQ", "s", {"ids": ["01"]}]),
    ] {
        assert!(parse_client_message(extra.to_string().as_bytes(), &key, 1).is_err());
    }
}

#[test]
fn unknown_and_duplicate_filter_fields_are_rejected() {
    let key = [3; 32];
    let duplicate = format!(
        r#"["REQ","s",{{"ids":["{}"],"ids":["{}"]}}]"#,
        "01".repeat(32),
        "02".repeat(32)
    );
    assert!(parse_client_message(duplicate.as_bytes(), &key, 1).is_err());
}

#[test]
fn event_requires_signature_key_kind_profile_and_exact_envelope() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([51; 32]).unwrap();
    let wrong = DirectoryPublisherKeyV1::from_secret_bytes([52; 32]).unwrap();
    let event = signed_event(&publisher);
    let message = event.to_event_message_json_bytes().unwrap();
    let parsed = parse_client_message(&message, publisher.public_key(), NOW).unwrap();
    assert!(matches!(parsed, ClientMessage::Event(_)));
    assert!(parse_client_message(&message, wrong.public_key(), NOW).is_err());

    let mut whitespace = message.clone();
    whitespace.push(b' ');
    assert!(parse_client_message(&whitespace, publisher.public_key(), NOW).is_err());

    let wrong_kind = String::from_utf8(message.clone())
        .unwrap()
        .replace("\"kind\":30078", "\"kind\":30079");
    assert!(parse_client_message(wrong_kind.as_bytes(), publisher.public_key(), NOW).is_err());

    let event_json = String::from_utf8(event.to_json_bytes().unwrap()).unwrap();
    let duplicate_id = format!(
        "{{\"id\":\"{}\",{}",
        hex::encode(event.id()),
        &event_json[1..]
    );
    let duplicate_id = format!("[\"EVENT\",{duplicate_id}]");
    assert!(parse_client_message(duplicate_id.as_bytes(), publisher.public_key(), NOW).is_err());
}

#[test]
fn wire_size_bounds_are_fail_closed() {
    let oversized = vec![b' '; MAX_WIRE_MESSAGE_BYTES + 1];
    assert!(parse_client_message(&oversized, &[7; 32], NOW).is_err());
    let event_oversized = format!(
        "[\"EVENT\",{{\"padding\":\"{}\"}}]",
        "x".repeat(MAX_EVENT_MESSAGE_BYTES)
    );
    assert!(event_oversized.len() > MAX_EVENT_MESSAGE_BYTES);
    assert!(parse_client_message(event_oversized.as_bytes(), &[7; 32], NOW).is_err());
}
