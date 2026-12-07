use super::*;
use log::{Log, Metadata};

#[test]
fn dependency_frame_targets_remain_silent_at_trace() {
    let mut builder = env_logger::Builder::new();
    builder.filter_level(LevelFilter::Trace);
    builder.filter_module("tungstenite", LevelFilter::Trace);
    builder.filter_module("tokio_tungstenite", LevelFilter::Trace);
    silence_frame_logging(&mut builder);
    let logger = builder.build();
    let metadata = |target: &'static str| {
        Metadata::builder()
            .level(log::Level::Trace)
            .target(target)
            .build()
    };
    assert!(!logger.enabled(&metadata("tungstenite::protocol")));
    assert!(!logger.enabled(&metadata("tokio_tungstenite::handshake")));
    assert!(logger.enabled(&metadata("bitcoinpir_directory_relay")));
}
