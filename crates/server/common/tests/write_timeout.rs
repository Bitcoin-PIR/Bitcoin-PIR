//! A peer that stops reading must not keep a response write open.

use futures_util::{SinkExt, StreamExt};
use pir_server_common::io::WriteTimeoutSink;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn a_write_the_peer_never_reads_fails_and_stays_failed() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = tokio::spawn(tokio_tungstenite::connect_async(format!("ws://{addr}")));
    let (stream, _) = listener.accept().await.unwrap();
    let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
    // Connected, held open, never read.
    let _client = client.await.unwrap().unwrap();
    let (sink, _stream) = ws.split();
    let mut sink = WriteTimeoutSink::new(sink, Duration::from_millis(200));

    // The first messages fit the socket buffers; then a write stalls.
    let message = || Message::Binary(vec![0u8; 256 * 1024]);
    let stalled = async {
        loop {
            if let Err(error) = sink.send(message()).await {
                break error;
            }
        }
    };
    let error = tokio::time::timeout(Duration::from_secs(30), stalled)
        .await
        .expect("the stalled write never failed");
    assert!(sink.timed_out(), "{error}");
    assert!(sink.send(message()).await.is_err());
}
