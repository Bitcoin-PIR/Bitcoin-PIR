//! Application-level WebSocket chunk reassembly for the browser transport.
//!
//! Cloudflare does not reliably preserve multi-megabyte WebSocket messages, so
//! the server can split one logical PIR record into 256 KiB messages shaped as
//! `[4B len][0xc7][seq:u16][total:u16][piece]`. The native transport performs
//! the same reassembly in `connection.rs`; this module keeps the browser path
//! wire-compatible without depending on `web-sys`, which also makes the state
//! machine directly unit-testable on the native test runner.

use pir_sdk::{PirError, PirResult};

pub(crate) const CHUNK_MAGIC: u8 = 0xc7;
pub(crate) const CHUNK_SIZE: usize = 256 * 1024;
const CHUNK_HEADER_BYTES: usize = 1 + 2 + 2;
pub(crate) const MAX_REASSEMBLED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReassemblyResult {
    Pending,
    Complete(Vec<u8>),
}

#[derive(Default)]
pub(crate) struct WasmChunkReassembler {
    bytes: Vec<u8>,
    expected: u16,
    total: u16,
}

impl WasmChunkReassembler {
    /// Accept one complete browser WebSocket message. Non-chunk messages pass
    /// through unchanged; chunk messages remain pending until the terminal
    /// sequence number arrives, then yield the original logical PIR record.
    pub(crate) fn push(&mut self, message: Vec<u8>) -> PirResult<ReassemblyResult> {
        if message.len() < 4 + CHUNK_HEADER_BYTES || message[4] != CHUNK_MAGIC {
            return Ok(ReassemblyResult::Complete(message));
        }

        let seq = u16::from_le_bytes([message[5], message[6]]);
        let total = u16::from_le_bytes([message[7], message[8]]);
        if total == 0 {
            return Err(PirError::Protocol("chunk frame with total=0".into()));
        }
        if seq != self.expected {
            return Err(PirError::Protocol(format!(
                "chunk out of order: seq {} expected {}",
                seq, self.expected
            )));
        }
        if seq == 0 {
            self.total = total;
            self.bytes.clear();
        } else if total != self.total {
            return Err(PirError::Protocol("chunk total changed mid-stream".into()));
        }

        let piece = &message[4 + CHUNK_HEADER_BYTES..];
        if piece.is_empty() || piece.len() > CHUNK_SIZE {
            return Err(PirError::Protocol(format!(
                "chunk piece length {} is outside 1..={}",
                piece.len(),
                CHUNK_SIZE
            )));
        }
        let next_len = self
            .bytes
            .len()
            .checked_add(piece.len())
            .ok_or_else(|| PirError::Protocol("reassembled message length overflow".into()))?;
        if next_len > MAX_REASSEMBLED_BYTES {
            return Err(PirError::Protocol("reassembled message exceeds cap".into()));
        }
        self.bytes.extend_from_slice(piece);
        self.expected = self
            .expected
            .checked_add(1)
            .ok_or_else(|| PirError::Protocol("chunk sequence overflow".into()))?;

        if self.expected == self.total {
            self.expected = 0;
            self.total = 0;
            return Ok(ReassemblyResult::Complete(std::mem::take(&mut self.bytes)));
        }
        Ok(ReassemblyResult::Pending)
    }
}

#[cfg(test)]
mod tests;
