//! The largest legitimate client upload must pass the chunk reassembly
//! limits, and nothing above the cap may.
//!
//! OnionPIR `CONFIG_N4096_K2_PQ80` uploads, measured at OnionPIRv2-fork
//! f2b8481: a query is 131,080 bytes, the Galois keys 10,485,884 and the GSW
//! key 2,097,160. An INDEX round carries 150 queries (K = 75 groups, two
//! cuckoo probes each) in one request, 18.75 MiB, which the previous 16 MiB /
//! 64-frame cap refused at the first chunk.

use pir_runtime_core::onionpir::{
    OnionPirBatchQuery, RegisterKeysMsg, REQ_ONIONPIR_CHUNK_QUERY, REQ_ONIONPIR_INDEX_QUERY,
};
use pir_server_common::io::{
    chunk_header_admissible, chunk_piece_admissible, production_ws_config_v1, CHUNK_HDR,
    CHUNK_SIZE, MAX_CHUNK_FRAMES, MAX_GLOBAL_REASSEMBLY_BYTES, MAX_REASSEMBLED,
};

const QUERY_BYTES: usize = 131_080;
const GALOIS_KEY_BYTES: usize = 10_485_884;
const GSW_KEY_BYTES: usize = 2_097_160;
/// Encrypted-channel framing around a request: 4-byte length, frame magic,
/// 8-byte sequence number and the 16-byte AEAD tag.
const SEALED_OVERHEAD: usize = 4 + 1 + 8 + 16;

/// Send an upload of `len` bytes through the checks the serve loop applies
/// to each chunk frame. `Ok` is the reassembled length, `Err` the frame at
/// which the connection is closed.
fn upload(len: usize) -> Result<usize, usize> {
    let total = u16::try_from(len.div_ceil(CHUNK_SIZE)).map_err(|_| 0usize)?;
    let max_message = production_ws_config_v1().max_message_size.unwrap();
    let mut reassembled = 0;
    for seq in 0..total {
        let piece = (len - reassembled).min(CHUNK_SIZE);
        let frame_len = 4 + CHUNK_HDR + piece;
        assert!(
            frame_len <= max_message,
            "a chunk frame must fit one WebSocket message"
        );
        if !chunk_header_admissible(CHUNK_HDR + piece, frame_len, seq, total, seq) {
            return Err(usize::from(seq));
        }
        reassembled = chunk_piece_admissible(reassembled, piece).ok_or(usize::from(seq))?;
    }
    Ok(reassembled)
}

fn batch(queries: usize, variant: u8) -> usize {
    OnionPirBatchQuery {
        round_id: 1,
        queries: vec![vec![0u8; QUERY_BYTES]; queries],
        db_id: 1,
    }
    .encode(variant)
    .len()
        + SEALED_OVERHEAD
}

#[test]
fn pq80_onion_uploads_pass_the_reassembly_limits() {
    let index = batch(150, REQ_ONIONPIR_INDEX_QUERY);
    assert_eq!(index, 19_662_609 + SEALED_OVERHEAD);
    assert_eq!(index.div_ceil(CHUNK_SIZE), 76);
    let chunk = batch(80, REQ_ONIONPIR_CHUNK_QUERY);
    let keys = RegisterKeysMsg {
        galois_keys: vec![0u8; GALOIS_KEY_BYTES],
        gsw_keys: vec![0u8; GSW_KEY_BYTES],
        db_id: 1,
    }
    .encode()
    .len()
        + SEALED_OVERHEAD;

    for len in [index, chunk, keys] {
        assert_eq!(upload(len), Ok(len));
    }
    // The headroom is deliberate, not unbounded.
    assert!(index * 5 / 4 <= MAX_REASSEMBLED);
    // Four maximum-size uploads fit the process-wide budget at once.
    const { assert!(MAX_GLOBAL_REASSEMBLY_BYTES >= 4 * MAX_REASSEMBLED) };
}

#[test]
fn an_upload_above_the_cap_is_refused() {
    assert_eq!(MAX_CHUNK_FRAMES * CHUNK_SIZE, MAX_REASSEMBLED);
    assert_eq!(upload(MAX_REASSEMBLED), Ok(MAX_REASSEMBLED));
    // One byte more needs one frame more than the cap: refused at frame 0.
    assert_eq!(upload(MAX_REASSEMBLED + 1), Err(0));

    // A header that understates `total` cannot smuggle the bytes in: the
    // piece that would pass the cap is refused.
    let total = MAX_CHUNK_FRAMES as u16;
    assert!(chunk_header_admissible(
        CHUNK_HDR + CHUNK_SIZE,
        4 + CHUNK_HDR + CHUNK_SIZE,
        total - 1,
        total,
        total - 1
    ));
    assert_eq!(
        chunk_piece_admissible(MAX_REASSEMBLED - CHUNK_SIZE, CHUNK_SIZE),
        Some(MAX_REASSEMBLED)
    );
    assert_eq!(
        chunk_piece_admissible(MAX_REASSEMBLED - CHUNK_SIZE + 1, CHUNK_SIZE),
        None
    );
    assert_eq!(chunk_piece_admissible(0, 0), None);

    // Out-of-order, out-of-range and mis-declared frames.
    let ok = |declared, frame_len, seq, total, expected| {
        chunk_header_admissible(declared, frame_len, seq, total, expected)
    };
    assert!(!ok(CHUNK_HDR + 1, 4 + CHUNK_HDR + 1, 1, 2, 0));
    assert!(!ok(CHUNK_HDR + 1, 4 + CHUNK_HDR + 1, 2, 2, 2));
    assert!(!ok(CHUNK_HDR + 1, 4 + CHUNK_HDR + 1, 0, 0, 0));
    assert!(!ok(CHUNK_HDR + 2, 4 + CHUNK_HDR + 1, 0, 1, 0));
    assert!(!ok(CHUNK_HDR + 1, 4 + CHUNK_HDR + 1, 0, total + 1, 0));
}
