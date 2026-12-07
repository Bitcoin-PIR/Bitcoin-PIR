use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use pir_directory_nostr::{
    DirectoryCatalogCheckpointV1, DirectoryEntryV1, DirectoryHealthClassV1, DirectoryHealthV1,
    DirectoryPublisherKeyV1,
};

const NOW: u64 = 2_000_000;

fn test_store(key: &[u8; 32]) -> (tempfile::TempDir, DirectoryStore) {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("relay.sqlite");
    let store = DirectoryStore::open_or_create(
        &path,
        *key,
        StoreLimits {
            max_archive_events: 10_000,
            max_archive_bytes: 64 * 1024 * 1024,
        },
        NOW,
    )
    .unwrap();
    (directory, store)
}

fn event(
    publisher: &DirectoryPublisherKeyV1,
    provider: [u8; 32],
    sequence: u64,
    created_at: u64,
    randomness: u8,
) -> ValidatedEvent {
    let entry = DirectoryEntryV1::new_tombstone(
        provider,
        sequence,
        created_at + 10_000,
        DirectoryHealthV1 {
            class: DirectoryHealthClassV1::Unknown,
            observed_bucket: created_at - (created_at % 300),
        },
        created_at,
    )
    .unwrap();
    let signed = publisher
        .sign_entry_event(&entry, created_at, &[randomness; 32])
        .unwrap();
    validate_event_json(
        &signed.to_json_bytes().unwrap(),
        publisher.public_key(),
        NOW,
    )
    .unwrap()
}

#[test]
fn replacement_duplicate_restart_and_superseded_readback() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([41; 32]).unwrap();
    let (directory, mut store) = test_store(publisher.public_key());
    let provider = [0x21; 32];
    let first = event(&publisher, provider, 1, NOW - 20, 1);
    let second = event(&publisher, provider, 2, NOW - 10, 2);
    assert_eq!(store.ingest(&first, NOW).unwrap(), IngestDisposition::Saved);
    let frozen_before_replacement = store
        .freeze_snapshot(&RequestFilter::Catalog { shard: 2 })
        .unwrap();
    assert_eq!(frozen_before_replacement.event_ids, vec![*first.event.id()]);
    assert_eq!(
        store.ingest(&first, NOW).unwrap(),
        IngestDisposition::Duplicate
    );
    assert_eq!(
        store.ingest(&second, NOW).unwrap(),
        IngestDisposition::Saved
    );
    assert_eq!(
        store.ingest(&first, NOW).unwrap(),
        IngestDisposition::Duplicate,
        "superseded archive remains an idempotent positive duplicate"
    );
    let catalog = store
        .freeze_snapshot(&RequestFilter::Catalog { shard: 2 })
        .unwrap();
    assert_eq!(catalog.event_ids, vec![*second.event.id()]);
    let frozen_events = store
        .load_snapshot_page(&frozen_before_replacement.event_ids)
        .unwrap();
    assert_eq!(frozen_events, vec![first.canonical_json.clone()]);
    let readback = store
        .freeze_snapshot(&RequestFilter::Ids(vec![
            *first.event.id(),
            *second.event.id(),
        ]))
        .unwrap();
    assert_eq!(readback.event_ids.len(), 2);
    assert_eq!(
        store.load_snapshot_page(&readback.event_ids).unwrap().len(),
        2
    );
    let path = directory.path().join("relay.sqlite");
    drop(store);
    DirectoryStore::open_or_create(
        &path,
        *publisher.public_key(),
        StoreLimits {
            max_archive_events: 10_000,
            max_archive_bytes: 64 * 1024 * 1024,
        },
        NOW,
    )
    .unwrap();
}

#[test]
fn commit_failure_never_persists_event() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([42; 32]).unwrap();
    let (directory, mut store) = test_store(publisher.public_key());
    let candidate = event(&publisher, [0x31; 32], 1, NOW - 1, 3);
    let result = store.ingest_with_commit(&candidate, NOW, |_transaction| {
        Err("injected commit failure".to_owned())
    });
    assert!(result.is_err());
    assert!(store
        .freeze_snapshot(&RequestFilter::Ids(vec![*candidate.event.id()]))
        .unwrap()
        .event_ids
        .is_empty());
    let path = directory.path().join("relay.sqlite");
    drop(store);
    let reopened = DirectoryStore::open_or_create(
        &path,
        *publisher.public_key(),
        StoreLimits {
            max_archive_events: 10_000,
            max_archive_bytes: 64 * 1024 * 1024,
        },
        NOW,
    )
    .unwrap();
    assert!(reopened
        .freeze_snapshot(&RequestFilter::Ids(vec![*candidate.event.id()]))
        .unwrap()
        .event_ids
        .is_empty());
}

#[test]
fn equal_timestamp_lower_event_id_wins() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([43; 32]).unwrap();
    let (_directory, mut store) = test_store(publisher.public_key());
    let a = event(&publisher, [0x41; 32], 1, NOW - 1, 4);
    // Schnorr auxiliary randomness changes only the signature, while a
    // Nostr event ID excludes the signature. Vary signed content as well
    // so this genuinely exercises NIP-01's equal-timestamp event-ID
    // tiebreak rather than the same ID with non-canonical alternate bytes.
    let b = event(&publisher, [0x41; 32], 2, NOW - 1, 5);
    assert_ne!(a.event.id(), b.event.id());
    let (lower, higher) = if a.event.id() < b.event.id() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(
        store.ingest(&higher, NOW).unwrap(),
        IngestDisposition::Saved
    );
    assert_eq!(store.ingest(&lower, NOW).unwrap(), IngestDisposition::Saved);
    assert_eq!(
        store.ingest(&higher, NOW).unwrap(),
        IngestDisposition::Duplicate
    );
    let snapshot = store
        .freeze_snapshot(&RequestFilter::Catalog { shard: 4 })
        .unwrap();
    assert_eq!(snapshot.event_ids, vec![*lower.event.id()]);
}

#[test]
fn wrong_key_fails_restart() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([44; 32]).unwrap();
    let wrong = DirectoryPublisherKeyV1::from_secret_bytes([45; 32]).unwrap();
    let (directory, store) = test_store(publisher.public_key());
    let path = directory.path().join("relay.sqlite");
    drop(store);
    assert!(DirectoryStore::open_or_create(
        &path,
        *wrong.public_key(),
        StoreLimits {
            max_archive_events: 10_000,
            max_archive_bytes: 64 * 1024 * 1024,
        },
        NOW,
    )
    .is_err());
}

#[test]
fn expired_and_superseded_exact_duplicate_remains_idempotent() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([46; 32]).unwrap();
    let (directory, mut store) = test_store(publisher.public_key());
    let first = event(&publisher, [0x51; 32], 1, NOW - 20, 7);
    let second = event(&publisher, [0x51; 32], 2, NOW - 10, 8);
    assert_eq!(store.ingest(&first, NOW).unwrap(), IngestDisposition::Saved);
    assert_eq!(
        store.ingest(&second, NOW).unwrap(),
        IngestDisposition::Saved
    );
    assert_eq!(
        store.ingest(&first, first.event.created_at() - 1).unwrap(),
        IngestDisposition::Duplicate
    );
    assert_eq!(
        store.ingest(&first, NOW + 20_000).unwrap(),
        IngestDisposition::Duplicate
    );
    let expired_new = event(&publisher, [0x52; 32], 1, NOW - 20, 9);
    assert_eq!(
        store.ingest(&expired_new, NOW + 20_000).unwrap(),
        IngestDisposition::InvalidCurrentEvent
    );
    assert!(store
        .freeze_snapshot(&RequestFilter::Ids(vec![*expired_new.event.id()]))
        .unwrap()
        .event_ids
        .is_empty());
    let path = directory.path().join("relay.sqlite");
    drop(store);
    let mut reopened = DirectoryStore::open_or_create(
        &path,
        *publisher.public_key(),
        StoreLimits {
            max_archive_events: 10_000,
            max_archive_bytes: 64 * 1024 * 1024,
        },
        NOW + 20_000,
    )
    .unwrap();
    assert_eq!(
        reopened.ingest(&first, NOW + 20_000).unwrap(),
        IngestDisposition::Duplicate,
        "restart and natural expiry cannot invalidate a durable duplicate"
    );
}

#[test]
fn archive_capacity_is_atomic_and_never_evicts_frozen_ids() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([47; 32]).unwrap();
    let first = event(&publisher, [0x61; 32], 1, NOW - 2, 10);
    let second = event(&publisher, [0x62; 32], 1, NOW - 1, 11);
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("capacity.sqlite");
    let limits = StoreLimits {
        max_archive_events: 1,
        max_archive_bytes: first.canonical_json.len() as u64,
    };
    let mut store =
        DirectoryStore::open_or_create(&path, *publisher.public_key(), limits, NOW).unwrap();
    assert_eq!(store.ingest(&first, NOW).unwrap(), IngestDisposition::Saved);
    assert_eq!(
        store.ingest(&second, NOW).unwrap(),
        IngestDisposition::ArchiveCapacityExceeded
    );
    assert_eq!(
        store
            .freeze_snapshot(&RequestFilter::Ids(vec![
                *first.event.id(),
                *second.event.id()
            ]))
            .unwrap()
            .event_ids,
        vec![*first.event.id()]
    );
    drop(store);
    DirectoryStore::open_or_create(&path, *publisher.public_key(), limits, NOW).unwrap();
}

#[test]
fn exact_schema_rejects_added_trigger_on_restart() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([48; 32]).unwrap();
    let (directory, store) = test_store(publisher.public_key());
    store
        .connection
        .execute_batch(
            "CREATE TRIGGER forbidden_trigger AFTER INSERT ON events BEGIN SELECT 1; END;",
        )
        .unwrap();
    let path = directory.path().join("relay.sqlite");
    drop(store);
    assert!(DirectoryStore::open_or_create(
        &path,
        *publisher.public_key(),
        StoreLimits {
            max_archive_events: 10_000,
            max_archive_bytes: 64 * 1024 * 1024,
        },
        NOW,
    )
    .is_err());
}

#[test]
fn shard_supports_1024_entries_plus_one_checkpoint() {
    let publisher = DirectoryPublisherKeyV1::from_secret_bytes([49; 32]).unwrap();
    let (_directory, mut store) = test_store(publisher.public_key());
    let checkpoint =
        DirectoryCatalogCheckpointV1::new(0, 1, NOW - 100, NOW + 1_000, vec![], NOW).unwrap();
    let checkpoint = publisher
        .sign_checkpoint_event(&checkpoint, NOW, &[12; 32])
        .unwrap();
    let checkpoint = validate_event_json(
        &checkpoint.to_json_bytes().unwrap(),
        publisher.public_key(),
        NOW,
    )
    .unwrap();
    assert_eq!(
        store.ingest(&checkpoint, NOW).unwrap(),
        IngestDisposition::Saved
    );
    for index in 0..MAX_DIRECTORY_ENTRIES_PER_SHARD {
        let mut provider = [0_u8; 32];
        provider[0] = 1;
        provider[24..].copy_from_slice(&(index as u64).to_be_bytes());
        let entry = event(&publisher, provider, 1, NOW - 1, index as u8);
        assert_eq!(store.ingest(&entry, NOW).unwrap(), IngestDisposition::Saved);
    }
    let mut extra_provider = [0_u8; 32];
    extra_provider[0] = 1;
    extra_provider[24..].copy_from_slice(&(MAX_DIRECTORY_ENTRIES_PER_SHARD as u64).to_be_bytes());
    let extra = event(&publisher, extra_provider, 1, NOW - 1, 13);
    assert_eq!(
        store.ingest(&extra, NOW).unwrap(),
        IngestDisposition::ShardCapacityExceeded
    );
    assert_eq!(
        store
            .freeze_snapshot(&RequestFilter::Catalog { shard: 0 })
            .unwrap()
            .event_ids
            .len(),
        MAX_CATALOG_EVENTS_PER_SHARD
    );
}
