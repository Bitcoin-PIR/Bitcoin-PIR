//! Strict NIP-01 transport for already-signed directory artifacts.
//!
//! The publisher never accepts a signing key and never reconstructs an EVENT
//! message. It verifies canonical artifacts against an explicit directory-key
//! pin, sends the exact input message bytes, and requires one positive NIP-01
//! `OK` for every event on every independently configured relay.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use clap::Args;
use futures_util::{SinkExt, StreamExt};
use pir_directory_nostr::{
    is_canonical_public_wss_origin_v1, verify_directory_checkpoint_event_v1,
    verify_directory_entry_event_v1, NostrEventV1, DIRECTORY_SHARD_COUNT_V1,
};

use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::directory_artifact::{
    encode_json_array, parse_event_message, read_public_bounded, require_output_absent,
    write_output, MAX_CHECKPOINT_BUNDLE_BYTES_V1, MAX_EVENT_MESSAGE_BYTES_V1,
};

const MIN_STRICT_RELAYS_V1: usize = 2;
const MAX_RELAYS_V1: usize = 8;
const MAX_PUBLISH_ARTIFACTS_V1: usize = 1_024;
const MAX_PUBLISH_EVENTS_V1: usize = 16 * 1_024;
const MAX_TOTAL_EVENT_BYTES_V1: usize = 64 * 1024 * 1024;
const MAX_RELAY_REPLY_MESSAGE_BYTES_V1: usize = 8 * 1024;
const MAX_TOTAL_RELAY_REPLY_BYTES_V1: usize = 8 * 1024 * 1024;
const DEFAULT_RELAY_TIMEOUT_SECONDS_V1: u64 = 60;
const MAX_RELAY_TIMEOUT_SECONDS_V1: u64 = 10 * 60;
const MAX_ARTIFACT_MANIFEST_BYTES_V1: usize = 256 * 1024;
const MAX_PUBLICATION_ARGV_ITEMS_V1: usize = 256;
const MAX_PUBLICATION_ARG_BYTES_V1: usize = 4 * 1024;
const PUBLICATION_RECEIPT_KIND_V1: &str = "bitcoinpir-directory-publication-receipt-v1";

#[derive(Args, Debug)]
pub struct DirectoryPublishArgs {
    /// Signed artifact: one canonical EVENT message or one exact 16-checkpoint array.
    #[arg(long = "artifact", required = true)]
    artifacts: Vec<PathBuf>,
    /// Strict sha256sum manifest that exactly binds every --artifact input.
    #[arg(long)]
    artifact_manifest: Option<PathBuf>,
    /// Distinct exact credential-free public wss origin (no path). Repeat 2..8 by default.
    #[arg(long = "relay", required = true)]
    relays: Vec<String>,
    /// Explicitly publish to exactly one centralized relay (degraded: no relay cross-check).
    #[arg(long)]
    centralized_single_relay: bool,
    /// Dial the relay's loopback publisher lane over plain `ws://` instead of a
    /// public `wss://` origin: on the relay host itself or through an SSH
    /// port-forward. Every `--relay` must then be `ws://127.0.0.1:PORT`.
    #[arg(long)]
    loopback_publisher: bool,
    /// Pinned x-only BIP340 directory publisher key (32-byte lowercase hex).
    #[arg(long)]
    directory_pubkey_hex: String,
    /// Explicit verification time for entry/checkpoint validity.
    #[arg(long)]
    now_unix: u64,
    /// Total connect, send and acknowledgement deadline for each relay.
    #[arg(long, default_value_t = DEFAULT_RELAY_TIMEOUT_SECONDS_V1)]
    relay_timeout_seconds: u64,
    /// Owner-only 0700 directory for immutable <INVOCATION_ID>.json publication receipts.
    #[arg(long)]
    receipt_directory: Option<PathBuf>,
    /// Validate the frozen artifacts, key pin and relay set without network I/O.
    #[arg(long)]
    validate_only: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RelaySetModeV1 {
    StrictMultiRelay,
    CentralizedSingleRelay,
}

impl RelaySetModeV1 {
    const fn directory_mode(self) -> &'static str {
        match self {
            Self::StrictMultiRelay => "strict-multi-relay",
            Self::CentralizedSingleRelay => "centralized-single-relay",
        }
    }

    const fn assurance(self) -> &'static str {
        match self {
            Self::StrictMultiRelay => "multi-origin-split-view-capable",
            Self::CentralizedSingleRelay => "centralized-degraded-no-relay-cross-check",
        }
    }
}

#[derive(Clone)]
struct PublishEventV1 {
    exact_message: String,
    event_id: [u8; 32],
    signature: [u8; 64],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct PublicationFilePinV1 {
    path: String,
    sha256: String,
}

struct LoadedPublishInputsV1 {
    artifacts: Vec<PublicationFilePinV1>,
    events: Vec<PublishEventV1>,
}

struct ExactInvocationV1 {
    argv: Vec<String>,
    invocation_id: String,
}

#[derive(Serialize)]
struct PublicationReceiptV1 {
    artifact_manifest: PublicationFilePinV1,
    artifacts: Vec<PublicationFilePinV1>,
    argv: Vec<String>,
    argv_sha256: String,
    directory_mode: String,
    event_count: usize,
    event_set_digest_hex: String,
    invocation_id: String,
    kind: &'static str,
    outcome: &'static str,
    publisher_pubkey_hex: String,
    relay_origins: Vec<String>,
    schema_version: u8,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PublishArtifactKindV1 {
    Entry,
    Checkpoint { shard: u8, epoch: u64 },
}

struct CheckedPublishEventV1 {
    event: PublishEventV1,
    kind: PublishArtifactKindV1,
}

#[derive(Clone)]
struct RelayTargetV1 {
    url: String,
    host: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RelayPublishFailureV1 {
    Transport,
    Timeout,
    RelayRejected,
    UnexpectedReply,
    DuplicateOk,
    MissingOk,
    NonTextReply,
    ReplyTooLarge,
}

impl RelayPublishFailureV1 {
    const fn code(self) -> &'static str {
        match self {
            Self::Transport => "transport-failed",
            Self::Timeout => "timeout",
            Self::RelayRejected => "relay-rejected",
            Self::UnexpectedReply => "unexpected-reply",
            Self::DuplicateOk => "duplicate-ok",
            Self::MissingOk => "missing-ok",
            Self::NonTextReply => "non-text-reply",
            Self::ReplyTooLarge => "reply-too-large",
        }
    }
}

struct RelayPublishOutcomeV1 {
    host: String,
    event_count: usize,
    event_set_digest: [u8; 32],
    result: Result<(), RelayPublishFailureV1>,
}

trait RelayPublisherV1 {
    fn publish<'a>(
        &'a mut self,
        target: &'a RelayTargetV1,
        events: &'a [PublishEventV1],
    ) -> Pin<Box<dyn Future<Output = Result<(), RelayPublishFailureV1>> + 'a>>;
}

struct NetworkRelayPublisherV1;

impl RelayPublisherV1 for NetworkRelayPublisherV1 {
    fn publish<'a>(
        &'a mut self,
        target: &'a RelayTargetV1,
        events: &'a [PublishEventV1],
    ) -> Pin<Box<dyn Future<Output = Result<(), RelayPublishFailureV1>> + 'a>> {
        Box::pin(async move {
            install_default_crypto_provider();
            let config = WebSocketConfig {
                max_message_size: Some(MAX_RELAY_REPLY_MESSAGE_BYTES_V1),
                max_frame_size: Some(MAX_RELAY_REPLY_MESSAGE_BYTES_V1),
                ..Default::default()
            };
            // This async connector performs one direct TCP+TLS handshake. It
            // does not consult proxy environment variables or follow HTTP
            // redirects. The URL grammar rejected credentials before dialing.
            let (mut websocket, _) = tokio_tungstenite::connect_async_with_config(
                target.url.as_str(),
                Some(config),
                true,
            )
            .await
            .map_err(|_| RelayPublishFailureV1::Transport)?;
            let result = publish_websocket_session_v1(&mut websocket, events).await;
            let _ = websocket.close(None).await;
            result
        })
    }
}

pub async fn run(args: DirectoryPublishArgs) -> Result<(), String> {
    let mut publisher = NetworkRelayPublisherV1;
    let invocation = if args.receipt_directory.is_some() || args.artifact_manifest.is_some() {
        Some(capture_exact_invocation_v1()?)
    } else {
        None
    };
    run_with_publisher_and_invocation_v1(args, &mut publisher, invocation).await
}

#[cfg(test)]
async fn run_with_publisher_v1<P: RelayPublisherV1>(
    args: DirectoryPublishArgs,
    publisher: &mut P,
) -> Result<(), String> {
    run_with_publisher_and_invocation_v1(args, publisher, None).await
}

async fn run_with_publisher_and_invocation_v1<P: RelayPublisherV1>(
    args: DirectoryPublishArgs,
    publisher: &mut P,
    invocation: Option<ExactInvocationV1>,
) -> Result<(), String> {
    if args.now_unix == 0 {
        return Err("--now-unix must be non-zero".to_owned());
    }
    if !(1..=MAX_RELAY_TIMEOUT_SECONDS_V1).contains(&args.relay_timeout_seconds) {
        return Err(format!(
            "--relay-timeout-seconds must be between 1 and {MAX_RELAY_TIMEOUT_SECONDS_V1}"
        ));
    }
    if args.artifact_manifest.is_some() != args.receipt_directory.is_some() {
        return Err(
            "--artifact-manifest and --receipt-directory must be supplied together".to_owned(),
        );
    }
    if args.validate_only && args.receipt_directory.is_some() {
        return Err("--receipt-directory is only valid for a real publication".to_owned());
    }
    if let Some(directory) = &args.receipt_directory {
        validate_canonical_absolute_path_v1(directory, "publication receipt directory")?;
    }
    let directory_pubkey =
        decode_lower_fixed_hex::<32>(&args.directory_pubkey_hex, "directory publisher public key")?;
    let loaded = load_publish_events_v1(&args.artifacts, &directory_pubkey, args.now_unix)?;
    let event_set_digest = event_set_digest_v1(&loaded.events)?;
    let relay_mode = if args.centralized_single_relay {
        RelaySetModeV1::CentralizedSingleRelay
    } else {
        RelaySetModeV1::StrictMultiRelay
    };
    let targets = validate_relay_targets_with_mode_v1(
        args.relays.clone(),
        relay_mode,
        args.loopback_publisher,
    )?;
    let manifest_pin = if let Some(path) = &args.artifact_manifest {
        Some(validate_artifact_manifest_v1(path, &loaded.artifacts)?)
    } else {
        None
    };
    if args.validate_only {
        emit_validation_outcomes_v1(&targets, loaded.events.len(), event_set_digest, relay_mode);
        return Ok(());
    }
    let receipt_output = match (&args.receipt_directory, invocation.as_ref()) {
        (Some(directory), Some(invocation)) => {
            let output = publication_receipt_path_v1(directory, &invocation.invocation_id)?;
            require_output_absent(&output).map_err(|error| {
                format!(
                    "current systemd invocation receipt preflight failed before relay I/O: {error}"
                )
            })?;
            Some(output)
        }
        (Some(_), None) => {
            return Err(
                "publication receipt requires the exact process argv and systemd InvocationID"
                    .to_owned(),
            );
        }
        (None, _) => None,
    };
    let timeout = Duration::from_secs(args.relay_timeout_seconds);
    let outcomes = publish_all_relays_v1(
        publisher,
        &targets,
        &loaded.events,
        event_set_digest,
        timeout,
    )
    .await;
    let failures = emit_publish_outcomes_v1(&outcomes, relay_mode);
    if failures != 0 {
        return Err(format!(
            "publishing failed for {failures} of {} relays; exact artifacts may be rerun manually",
            outcomes.len()
        ));
    }
    if let (Some(output), Some(artifact_manifest), Some(invocation)) =
        (receipt_output.as_deref(), manifest_pin, invocation)
    {
        write_publication_receipt_v1(
            output,
            artifact_manifest,
            loaded.artifacts,
            invocation,
            &targets,
            relay_mode,
            &args.directory_pubkey_hex,
            loaded.events.len(),
            event_set_digest,
        )
        .map_err(|error| {
            format!(
                "all relays accepted the exact event set but immutable receipt creation failed; manual exact-artifact reconciliation/replay is required: {error}"
            )
        })?;
    } else if args.receipt_directory.is_some() {
        return Err(
            "publication receipt requires the exact process argv and systemd InvocationID"
                .to_owned(),
        );
    }
    Ok(())
}

fn publication_receipt_path_v1(directory: &Path, invocation_id: &str) -> Result<PathBuf, String> {
    validate_canonical_absolute_path_v1(directory, "publication receipt directory")?;
    if invocation_id.len() != 32
        || invocation_id == "0".repeat(32)
        || !invocation_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("systemd INVOCATION_ID must be non-zero 32-byte lowercase hex".to_owned());
    }
    Ok(directory.join(format!("{invocation_id}.json")))
}

fn capture_exact_invocation_v1() -> Result<ExactInvocationV1, String> {
    let argv = std::env::args_os()
        .map(|value| {
            value
                .into_string()
                .map_err(|_| "publication argv must be valid UTF-8".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_publication_argv_v1(&argv)?;
    let invocation_id = std::env::var("INVOCATION_ID")
        .map_err(|_| "receipt publication requires systemd INVOCATION_ID".to_owned())?;
    if invocation_id.len() != 32
        || invocation_id == "0".repeat(32)
        || !invocation_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("systemd INVOCATION_ID must be non-zero 32-byte lowercase hex".to_owned());
    }
    Ok(ExactInvocationV1 {
        argv,
        invocation_id,
    })
}

fn validate_publication_argv_v1(argv: &[String]) -> Result<(), String> {
    if argv.is_empty() || argv.len() > MAX_PUBLICATION_ARGV_ITEMS_V1 {
        return Err(format!(
            "publication argv count must be between 1 and {MAX_PUBLICATION_ARGV_ITEMS_V1}"
        ));
    }
    if argv
        .iter()
        .any(|value| value.is_empty() || value.len() > MAX_PUBLICATION_ARG_BYTES_V1)
    {
        return Err(format!(
            "publication argv items must be non-empty and at most {MAX_PUBLICATION_ARG_BYTES_V1} bytes"
        ));
    }
    Ok(())
}

fn argv_sha256_v1(argv: &[String]) -> Result<String, String> {
    validate_publication_argv_v1(argv)?;
    let mut encoded = serde_json::to_vec(argv)
        .map_err(|error| format!("encode publication argv failed: {error}"))?;
    encoded.push(b'\n');
    let mut hasher = Sha256::new();
    hasher.update(b"bitcoinpir-directory-publish-argv-v1\0");
    hasher.update(encoded);
    Ok(hex::encode(hasher.finalize()))
}

#[allow(clippy::too_many_arguments)]
fn write_publication_receipt_v1(
    output: &Path,
    artifact_manifest: PublicationFilePinV1,
    artifacts: Vec<PublicationFilePinV1>,
    invocation: ExactInvocationV1,
    targets: &[RelayTargetV1],
    relay_mode: RelaySetModeV1,
    publisher_pubkey_hex: &str,
    event_count: usize,
    event_set_digest: [u8; 32],
) -> Result<(), String> {
    let argv_sha256 = argv_sha256_v1(&invocation.argv)?;
    let receipt = PublicationReceiptV1 {
        artifact_manifest,
        artifacts,
        argv: invocation.argv,
        argv_sha256,
        directory_mode: relay_mode.directory_mode().to_owned(),
        event_count,
        event_set_digest_hex: hex::encode(event_set_digest),
        invocation_id: invocation.invocation_id,
        kind: PUBLICATION_RECEIPT_KIND_V1,
        outcome: "published",
        publisher_pubkey_hex: publisher_pubkey_hex.to_owned(),
        relay_origins: targets.iter().map(|target| target.url.clone()).collect(),
        schema_version: 1,
    };
    let mut bytes = serde_json::to_vec(&receipt)
        .map_err(|error| format!("encode publication receipt failed: {error}"))?;
    bytes.push(b'\n');
    write_output(output, &bytes, false)
}

fn emit_validation_outcomes_v1(
    targets: &[RelayTargetV1],
    event_count: usize,
    event_set_digest: [u8; 32],
    relay_mode: RelaySetModeV1,
) {
    for target in targets {
        println!(
            "relay_host={} event_count={} event_set_digest_hex={} directory_mode={} assurance={} result=validated",
            target.host,
            event_count,
            hex::encode(event_set_digest),
            relay_mode.directory_mode(),
            relay_mode.assurance(),
        );
    }
}

async fn publish_all_relays_v1<P: RelayPublisherV1>(
    publisher: &mut P,
    targets: &[RelayTargetV1],
    events: &[PublishEventV1],
    event_set_digest: [u8; 32],
    timeout: Duration,
) -> Vec<RelayPublishOutcomeV1> {
    let mut outcomes = Vec::with_capacity(targets.len());
    for target in targets {
        let result = match tokio::time::timeout(timeout, publisher.publish(target, events)).await {
            Ok(result) => result,
            Err(_) => Err(RelayPublishFailureV1::Timeout),
        };
        outcomes.push(RelayPublishOutcomeV1 {
            host: target.host.clone(),
            event_count: events.len(),
            event_set_digest,
            result,
        });
    }
    outcomes
}

fn emit_publish_outcomes_v1(
    outcomes: &[RelayPublishOutcomeV1],
    relay_mode: RelaySetModeV1,
) -> usize {
    let mut failures = 0usize;
    for outcome in outcomes {
        match outcome.result {
            Ok(()) => println!(
                "relay_host={} event_count={} event_set_digest_hex={} directory_mode={} assurance={} result=ok",
                outcome.host,
                outcome.event_count,
                hex::encode(outcome.event_set_digest),
                relay_mode.directory_mode(),
                relay_mode.assurance(),
            ),
            Err(error) => {
                failures += 1;
                eprintln!(
                    "relay_host={} event_count={} event_set_digest_hex={} directory_mode={} assurance={} result={}",
                    outcome.host,
                    outcome.event_count,
                    hex::encode(outcome.event_set_digest),
                    relay_mode.directory_mode(),
                    relay_mode.assurance(),
                    error.code()
                );
            }
        }
    }
    failures
}

fn event_set_digest_v1(events: &[PublishEventV1]) -> Result<[u8; 32], String> {
    let count = u32::try_from(events.len())
        .map_err(|_| "publish event count exceeds digest encoding".to_owned())?;
    let mut identities = events
        .iter()
        .map(|event| (event.event_id, event.signature))
        .collect::<Vec<_>>();
    identities.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(b"bitcoinpir-directory-event-set-v1\0");
    hasher.update(count.to_le_bytes());
    for (event_id, signature) in identities {
        hasher.update(event_id);
        hasher.update(signature);
    }
    Ok(hasher.finalize().into())
}

async fn publish_websocket_session_v1<S>(
    websocket: &mut WebSocketStream<S>,
    events: &[PublishEventV1],
) -> Result<(), RelayPublishFailureV1>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut confirmed = BTreeSet::new();
    let mut total_reply_bytes = 0usize;
    for event in events {
        websocket
            .send(Message::Text(event.exact_message.clone()))
            .await
            .map_err(|_| RelayPublishFailureV1::Transport)?;
        let message = match websocket.next().await {
            Some(Ok(message)) => message,
            Some(Err(_)) => return Err(RelayPublishFailureV1::Transport),
            None => return Err(RelayPublishFailureV1::MissingOk),
        };
        let message_len = match &message {
            Message::Text(value) => value.len(),
            Message::Binary(value) | Message::Ping(value) | Message::Pong(value) => value.len(),
            Message::Close(_) | Message::Frame(_) => 0,
        };
        total_reply_bytes = total_reply_bytes
            .checked_add(message_len)
            .ok_or(RelayPublishFailureV1::ReplyTooLarge)?;
        if message_len > MAX_RELAY_REPLY_MESSAGE_BYTES_V1
            || total_reply_bytes > MAX_TOTAL_RELAY_REPLY_BYTES_V1
        {
            return Err(RelayPublishFailureV1::ReplyTooLarge);
        }
        let Message::Text(text) = message else {
            return if matches!(message, Message::Close(_)) {
                Err(RelayPublishFailureV1::MissingOk)
            } else {
                Err(RelayPublishFailureV1::NonTextReply)
            };
        };
        let (acknowledged_id, accepted) = parse_strict_ok_v1(&text)?;
        if acknowledged_id != event.event_id {
            return if confirmed.contains(&acknowledged_id) {
                Err(RelayPublishFailureV1::DuplicateOk)
            } else {
                Err(RelayPublishFailureV1::UnexpectedReply)
            };
        }
        if !accepted {
            return Err(RelayPublishFailureV1::RelayRejected);
        }
        if !confirmed.insert(acknowledged_id) {
            return Err(RelayPublishFailureV1::DuplicateOk);
        }
    }
    Ok(())
}

fn parse_strict_ok_v1(text: &str) -> Result<([u8; 32], bool), RelayPublishFailureV1> {
    let values: Vec<Box<RawValue>> =
        serde_json::from_str(text).map_err(|_| RelayPublishFailureV1::UnexpectedReply)?;
    if values.len() != 4 {
        return Err(RelayPublishFailureV1::UnexpectedReply);
    }
    let verb: &str = serde_json::from_str(values[0].get())
        .map_err(|_| RelayPublishFailureV1::UnexpectedReply)?;
    if verb != "OK" {
        return Err(RelayPublishFailureV1::UnexpectedReply);
    }
    let id: &str = serde_json::from_str(values[1].get())
        .map_err(|_| RelayPublishFailureV1::UnexpectedReply)?;
    let accepted: bool = serde_json::from_str(values[2].get())
        .map_err(|_| RelayPublishFailureV1::UnexpectedReply)?;
    let _: &str = serde_json::from_str(values[3].get())
        .map_err(|_| RelayPublishFailureV1::UnexpectedReply)?;
    let id = decode_lower_fixed_hex::<32>(id, "relay OK event id")
        .map_err(|_| RelayPublishFailureV1::UnexpectedReply)?;
    Ok((id, accepted))
}

fn validate_canonical_absolute_path_v1(path: &Path, label: &str) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if text.len() < 2
        || text.len() > MAX_PUBLICATION_ARG_BYTES_V1
        || !text.starts_with('/')
        || text.ends_with('/')
        || text.contains("//")
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
        || text
            .split('/')
            .skip(1)
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(format!("{label} must be one canonical ASCII absolute path"));
    }
    Ok(text.to_owned())
}

fn sha256_hex_v1(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn parse_artifact_manifest_v1(bytes: &[u8]) -> Result<Vec<PublicationFilePinV1>, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "artifact manifest must be valid UTF-8".to_owned())?;
    if text.is_empty() || !text.is_ascii() || !text.ends_with('\n') {
        return Err(
            "artifact manifest must be non-empty canonical ASCII ending in newline".to_owned(),
        );
    }
    let mut pins = Vec::new();
    for (index, line) in text[..text.len() - 1].split('\n').enumerate() {
        if line.len() < 68 || &line.as_bytes()[64..66] != b"  " {
            return Err(format!(
                "artifact manifest line {} is not strict sha256sum syntax",
                index + 1
            ));
        }
        let digest = &line[..64];
        if !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!(
                "artifact manifest line {} has a non-canonical SHA-256",
                index + 1
            ));
        }
        let path = validate_canonical_absolute_path_v1(
            Path::new(&line[66..]),
            &format!("artifact manifest line {} path", index + 1),
        )?;
        if pins.last().is_some_and(|previous: &PublicationFilePinV1| {
            previous.path.as_bytes() >= path.as_bytes()
        }) {
            return Err("artifact manifest paths must be unique and bytewise sorted".to_owned());
        }
        pins.push(PublicationFilePinV1 {
            path,
            sha256: digest.to_owned(),
        });
    }
    if pins.is_empty() || pins.len() > MAX_PUBLISH_ARTIFACTS_V1 {
        return Err(format!(
            "artifact manifest entry count must be between 1 and {MAX_PUBLISH_ARTIFACTS_V1}"
        ));
    }
    Ok(pins)
}

fn validate_artifact_manifest_v1(
    path: &Path,
    artifacts: &[PublicationFilePinV1],
) -> Result<PublicationFilePinV1, String> {
    let canonical_path = validate_canonical_absolute_path_v1(path, "artifact manifest path")?;
    let bytes = read_public_bounded(
        path,
        MAX_ARTIFACT_MANIFEST_BYTES_V1,
        "directory publish artifact manifest",
    )?;
    let manifest_artifacts = parse_artifact_manifest_v1(&bytes)?;
    if manifest_artifacts != artifacts {
        return Err(
            "artifact manifest does not exactly bind the sorted --artifact path/digest generation"
                .to_owned(),
        );
    }
    Ok(PublicationFilePinV1 {
        path: canonical_path,
        sha256: sha256_hex_v1(&bytes),
    })
}

fn load_publish_events_v1(
    artifacts: &[PathBuf],
    directory_pubkey: &[u8; 32],
    now_unix: u64,
) -> Result<LoadedPublishInputsV1, String> {
    if artifacts.is_empty() || artifacts.len() > MAX_PUBLISH_ARTIFACTS_V1 {
        return Err(format!(
            "--artifact count must be between 1 and {MAX_PUBLISH_ARTIFACTS_V1}"
        ));
    }
    let mut events = Vec::new();
    let mut artifact_pins = Vec::new();
    let mut seen_artifact_paths = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut total_bytes = 0usize;
    for path in artifacts {
        let canonical_path =
            validate_canonical_absolute_path_v1(path, "directory publish artifact path")?;
        if !seen_artifact_paths.insert(canonical_path.clone()) {
            return Err("duplicate --artifact path".to_owned());
        }
        let bytes = read_public_bounded(
            path,
            MAX_CHECKPOINT_BUNDLE_BYTES_V1,
            "directory publish artifact",
        )?;
        artifact_pins.push(PublicationFilePinV1 {
            path: canonical_path,
            sha256: sha256_hex_v1(&bytes),
        });
        let values: Vec<Box<RawValue>> = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid publish artifact {}: {error}", path.display()))?;
        let is_single_event = values.len() == 2 && values[0].get() == "\"EVENT\"";
        let checked = if is_single_event {
            vec![check_publish_event_message_v1(
                &bytes,
                directory_pubkey,
                now_unix,
            )?]
        } else {
            if values.len() != DIRECTORY_SHARD_COUNT_V1 as usize {
                return Err(format!(
                    "{} must be one EVENT or an exact 16-message checkpoint array",
                    path.display()
                ));
            }
            let item_bytes: Vec<Vec<u8>> = values
                .iter()
                .map(|value| value.get().as_bytes().to_vec())
                .collect();
            if encode_json_array(&item_bytes, MAX_CHECKPOINT_BUNDLE_BYTES_V1)? != bytes {
                return Err(format!(
                    "{} checkpoint array is not the canonical emitted artifact",
                    path.display()
                ));
            }
            let mut checked = Vec::with_capacity(DIRECTORY_SHARD_COUNT_V1 as usize);
            for message in &item_bytes {
                checked.push(check_publish_event_message_v1(
                    message,
                    directory_pubkey,
                    now_unix,
                )?);
            }
            validate_checkpoint_bundle_v1(&checked, path)?;
            checked
        };
        for checked_event in checked {
            total_bytes = total_bytes
                .checked_add(checked_event.event.exact_message.len())
                .ok_or_else(|| "publish event bytes overflow".to_owned())?;
            if total_bytes > MAX_TOTAL_EVENT_BYTES_V1 {
                return Err(format!(
                    "publish artifacts exceed the {MAX_TOTAL_EVENT_BYTES_V1}-byte total bound"
                ));
            }
            if !seen_ids.insert(checked_event.event.event_id) {
                return Err("duplicate event id across publish artifacts".to_owned());
            }
            events.push(checked_event.event);
            if events.len() > MAX_PUBLISH_EVENTS_V1 {
                return Err(format!(
                    "publish artifacts exceed the {MAX_PUBLISH_EVENTS_V1}-event bound"
                ));
            }
        }
    }
    artifact_pins.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    Ok(LoadedPublishInputsV1 {
        artifacts: artifact_pins,
        events,
    })
}

fn check_publish_event_message_v1(
    message: &[u8],
    directory_pubkey: &[u8; 32],
    now_unix: u64,
) -> Result<CheckedPublishEventV1, String> {
    if message.len() > MAX_EVENT_MESSAGE_BYTES_V1 {
        return Err("publish EVENT exceeds the message bound".to_owned());
    }
    let event_json = parse_event_message(message, "publish EVENT")?;
    let event = NostrEventV1::parse_json(&event_json)
        .map_err(|error| format!("publish EVENT parsing failed: {error}"))?;
    event
        .verify_for_directory_key(directory_pubkey)
        .map_err(|error| format!("publish EVENT signature/key verification failed: {error}"))?;
    if event
        .to_event_message_json_bytes()
        .map_err(|error| format!("publish EVENT canonical encoding failed: {error}"))?
        != message
    {
        return Err("publish EVENT is not the exact canonical signed artifact".to_owned());
    }
    let kind = match (
        verify_directory_entry_event_v1(&event_json, directory_pubkey, now_unix),
        verify_directory_checkpoint_event_v1(&event_json, directory_pubkey, now_unix),
    ) {
        (Ok(_), Err(_)) => PublishArtifactKindV1::Entry,
        (Err(_), Ok(verified)) => PublishArtifactKindV1::Checkpoint {
            shard: verified.checkpoint().shard(),
            epoch: verified.checkpoint().checkpoint_epoch(),
        },
        _ => {
            return Err(
                "publish EVENT is not one current BitcoinPIR entry or checkpoint".to_owned(),
            )
        }
    };
    let exact_message = String::from_utf8(message.to_vec())
        .map_err(|_| "publish EVENT must be UTF-8 JSON text".to_owned())?;
    Ok(CheckedPublishEventV1 {
        event: PublishEventV1 {
            exact_message,
            event_id: *event.id(),
            signature: *event.signature(),
        },
        kind,
    })
}

fn validate_checkpoint_bundle_v1(
    events: &[CheckedPublishEventV1],
    path: &std::path::Path,
) -> Result<(), String> {
    let mut shards = BTreeSet::new();
    let mut epoch = None;
    for event in events {
        let PublishArtifactKindV1::Checkpoint {
            shard,
            epoch: event_epoch,
        } = event.kind
        else {
            return Err(format!(
                "{} 16-message array contains a non-checkpoint EVENT",
                path.display()
            ));
        };
        if !shards.insert(shard) || epoch.is_some_and(|value| value != event_epoch) {
            return Err(format!(
                "{} checkpoint array has duplicate shards or mixed epochs",
                path.display()
            ));
        }
        epoch = Some(event_epoch);
    }
    if shards.len() != DIRECTORY_SHARD_COUNT_V1 as usize
        || !shards.iter().copied().eq(0..DIRECTORY_SHARD_COUNT_V1)
    {
        return Err(format!(
            "{} checkpoint array must contain every shard exactly once",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
fn validate_relay_targets_v1(
    relays: Vec<String>,
    relay_mode: RelaySetModeV1,
) -> Result<Vec<RelayTargetV1>, String> {
    validate_relay_targets_with_mode_v1(relays, relay_mode, false)
}

fn validate_relay_targets_with_mode_v1(
    relays: Vec<String>,
    relay_mode: RelaySetModeV1,
    loopback_publisher: bool,
) -> Result<Vec<RelayTargetV1>, String> {
    match relay_mode {
        RelaySetModeV1::StrictMultiRelay
            if !(MIN_STRICT_RELAYS_V1..=MAX_RELAYS_V1).contains(&relays.len()) =>
        {
            return Err(format!(
                "--relay count must be between {MIN_STRICT_RELAYS_V1} and {MAX_RELAYS_V1}; exactly one requires --centralized-single-relay"
            ));
        }
        RelaySetModeV1::CentralizedSingleRelay if relays.len() != 1 => {
            return Err(
                "--centralized-single-relay requires exactly one --relay and never downgrades a multi-relay configuration"
                    .to_owned(),
            );
        }
        _ => {}
    }
    let mut seen_urls = BTreeSet::new();
    let mut seen_hosts = BTreeSet::new();
    let mut targets = Vec::with_capacity(relays.len());
    for url in relays {
        let host = if loopback_publisher {
            if !is_loopback_publisher_url_v1(&url) {
                return Err(
                    "with --loopback-publisher every --relay must be ws://127.0.0.1:PORT with no path"
                        .to_owned(),
                );
            }
            url["ws://".len()..].to_owned()
        } else {
            if !is_canonical_public_wss_origin_v1(&url) {
                return Err(
                    "every --relay must be an exact credential-free public wss origin with no path"
                        .to_owned(),
                );
            }
            relay_host_v1(&url)?
        };
        if !seen_urls.insert(url.clone()) {
            return Err("--relay URLs must be distinct".to_owned());
        }
        if !seen_hosts.insert(host.clone()) {
            return Err("--relay hostnames must be distinct".to_owned());
        }
        targets.push(RelayTargetV1 { url, host });
    }
    Ok(targets)
}

/// `ws://127.0.0.1:PORT` exactly: the relay's loopback publisher lane, which
/// is never published behind TLS. It is reached on the relay host or over an
/// SSH port-forward; plain `ws://` to any other host is rejected.
fn is_loopback_publisher_url_v1(url: &str) -> bool {
    let Some(port) = url.strip_prefix("ws://127.0.0.1:") else {
        return false;
    };
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && !port.starts_with('0')
        && port.parse::<u16>().is_ok_and(|value| value != 0)
}

fn relay_host_v1(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("wss://")
        .ok_or_else(|| "relay URL is not wss".to_owned())?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    if host.is_empty() {
        return Err("relay URL has no host".to_owned());
    }
    Ok(host.to_owned())
}

fn decode_lower_fixed_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "{label} must be exactly {N} bytes of lowercase hex"
        ));
    }
    hex::decode(value)
        .map_err(|_| format!("{label} is invalid hex"))?
        .try_into()
        .map_err(|_| format!("{label} must be exactly {N} bytes"))
}

pub(crate) fn install_default_crypto_provider() {
    use std::sync::OnceLock;
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[cfg(test)]
mod tests;
