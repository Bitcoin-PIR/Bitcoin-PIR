use super::*;

const PRODUCTION_TREE_TOPS_RECORD_BYTES: usize = 9_155_414;

fn chunk_message(message: &[u8]) -> Vec<Vec<u8>> {
    let total = message.len().div_ceil(CHUNK_SIZE);
    (0..total)
        .map(|seq| {
            let start = seq * CHUNK_SIZE;
            let end = (start + CHUNK_SIZE).min(message.len());
            let piece = &message[start..end];
            let body_len = CHUNK_HEADER_BYTES + piece.len();
            let mut frame = Vec::with_capacity(4 + body_len);
            frame.extend_from_slice(&(body_len as u32).to_le_bytes());
            frame.push(CHUNK_MAGIC);
            frame.extend_from_slice(&(seq as u16).to_le_bytes());
            frame.extend_from_slice(&(total as u16).to_le_bytes());
            frame.extend_from_slice(piece);
            frame
        })
        .collect()
}

#[test]
fn reassembles_production_sized_tree_tops_record() {
    let mut logical = vec![0x5a; PRODUCTION_TREE_TOPS_RECORD_BYTES];
    let payload_len = (logical.len() - 4) as u32;
    logical[..4].copy_from_slice(&payload_len.to_le_bytes());
    logical[4] = 0xfe;
    let chunks = chunk_message(&logical);
    assert_eq!(chunks.len(), 35);

    let mut reassembler = WasmChunkReassembler::default();
    for chunk in &chunks[..chunks.len() - 1] {
        assert_eq!(
            reassembler.push(chunk.clone()).unwrap(),
            ReassemblyResult::Pending
        );
    }
    assert_eq!(
        reassembler.push(chunks.last().unwrap().clone()).unwrap(),
        ReassemblyResult::Complete(logical)
    );
}

#[test]
fn rejects_out_of_order_chunk_without_delivering_partial_bytes() {
    let logical = vec![0x33; CHUNK_SIZE + 1];
    let chunks = chunk_message(&logical);
    let mut reassembler = WasmChunkReassembler::default();

    let error = reassembler.push(chunks[1].clone()).unwrap_err();
    assert!(error.to_string().contains("chunk out of order"));
}
