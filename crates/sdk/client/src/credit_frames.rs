//! Client-side classification of outgoing request frames for credits
//! (docs/CREDITS.md "Metering on the server"): the mirror of the server's
//! `metered_op_for_frame`, reading only the header fields a price depends
//! on. The server's classifier decodes every request in full; this one
//! must agree with it on every frame a client sends, which the server's
//! test suite checks against the real encoders.
//!
//! Also here: the response-size estimates a client pre-funds before a
//! metered frame, so a pipelined follow-up is never refused for egress the
//! server charges after the response.

use pir_credit::gas::{dpf_sibling_round, MeteredOp, TableKind};

// Request opcodes, mirroring `pir_runtime_core::protocol` and
// `pir_runtime_core::onionpir`. Retired opcodes never appear here.
const REQ_INDEX_BATCH: u8 = 0x11;
const REQ_CHUNK_BATCH: u8 = 0x21;
const REQ_BUCKET_MERKLE_SIB_BATCH: u8 = 0x33;
const REQ_BUCKET_MERKLE_TREE_TOPS: u8 = 0x34;
const REQ_REGISTER_KEYS: u8 = 0x50;
const REQ_ONIONPIR_INDEX_QUERY: u8 = 0x51;
const REQ_ONIONPIR_CHUNK_QUERY: u8 = 0x52;
const REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP: u8 = 0x54;
const REQ_ONIONPIR_MERKLE_DATA_TREE_TOP: u8 = 0x56;
const REQ_ORAM_LOOKUP_V2: u8 = 0x61;

/// A little-endian cursor over a request body.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> Option<u8> {
        let v = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.data.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes(bytes.try_into().expect("two bytes")))
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes(bytes.try_into().expect("four bytes")))
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.data.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(())
    }

    /// The optional trailing `db_id` byte every multi-database request
    /// appends only when it is not 0: exactly one byte left means that
    /// byte, none means database 0, anything else is not a frame the
    /// server would accept.
    fn trailing_db_id(&self) -> Option<u8> {
        match self.data.len() - self.pos {
            0 => Some(0),
            1 => Some(self.data[self.pos]),
            _ => None,
        }
    }
}

/// Skip `count` `[len u16][bytes]` items.
fn skip_u16_items(cursor: &mut Cursor<'_>, count: usize) -> Option<()> {
    for _ in 0..count {
        let len = usize::from(cursor.u16()?);
        cursor.skip(len)?;
    }
    Some(())
}

/// Skip `count` `[len u32][bytes]` items.
fn skip_u32_items(cursor: &mut Cursor<'_>, count: usize) -> Option<()> {
    for _ in 0..count {
        let len = usize::try_from(cursor.u32()?).ok()?;
        cursor.skip(len)?;
    }
    Some(())
}

/// The metered request kind and database of a complete outgoing frame
/// (`[len u32][variant][body]`, as `encode_request` builds it), `None` for
/// unmetered variants and for frames the server would not decode.
pub fn classify_frame(frame: &[u8]) -> Option<(MeteredOp, u8)> {
    if frame.len() < 5 {
        return None;
    }
    let declared = usize::try_from(u32::from_le_bytes(
        frame[..4].try_into().expect("four bytes"),
    ))
    .ok()?;
    if declared != frame.len() - 4 {
        return None;
    }
    classify_payload(frame[4], &frame[5..])
}

/// [`classify_frame`] for a variant byte and the body after it.
pub fn classify_payload(variant: u8, body: &[u8]) -> Option<(MeteredOp, u8)> {
    let mut cursor = Cursor::new(body);
    match variant {
        REQ_INDEX_BATCH | REQ_CHUNK_BATCH | REQ_BUCKET_MERKLE_SIB_BATCH => {
            let round_id = cursor.u16()?;
            let num_groups = usize::from(cursor.u8()?);
            let keys_per_group = usize::from(cursor.u8()?);
            skip_u16_items(&mut cursor, num_groups * keys_per_group)?;
            let db_id = cursor.trailing_db_id()?;
            let op = match variant {
                REQ_INDEX_BATCH => MeteredOp::DpfIndexRound,
                REQ_CHUNK_BATCH => MeteredOp::DpfChunkRound,
                _ => {
                    let (table, level) = dpf_sibling_round(round_id)?;
                    MeteredOp::DpfSiblingPass { table, level }
                }
            };
            Some((op, db_id))
        }
        REQ_BUCKET_MERKLE_TREE_TOPS => Some((MeteredOp::TreeTops, cursor.trailing_db_id()?)),
        REQ_ORAM_LOOKUP_V2 => Some((MeteredOp::OramLookup, cursor.u8()?)),
        REQ_REGISTER_KEYS => {
            skip_u32_items(&mut cursor, 2)?; // galois keys, gsw keys
            Some((MeteredOp::OnionRegisterKeys, cursor.trailing_db_id()?))
        }
        REQ_ONIONPIR_INDEX_QUERY | REQ_ONIONPIR_CHUNK_QUERY => {
            cursor.u16()?; // round_id
            let queries = usize::from(cursor.u8()?);
            skip_u32_items(&mut cursor, queries)?;
            let db_id = cursor.trailing_db_id()?;
            let op = match variant {
                REQ_ONIONPIR_INDEX_QUERY => MeteredOp::OnionIndexQuery,
                _ => MeteredOp::OnionChunkQuery,
            };
            Some((op, db_id))
        }
        REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP | REQ_ONIONPIR_MERKLE_DATA_TREE_TOP => {
            Some((MeteredOp::OnionTreeTops, cursor.trailing_db_id()?))
        }
        _ => None,
    }
}

/// Response bytes a client pre-funds for `op` before sending it, so the
/// egress the server charges after the response never leaves a pipelined
/// follow-up refused. Sized from the checkpoint-948454 corpora
/// (docs/CREDITS.md "Measurements") with headroom; a connection replaces
/// them with what it observed once a response of the same kind arrived.
/// The OnionPIR query estimates are exact sizes rounded up: every answer is
/// 24,576 bytes plus 4 of framing, 150 per INDEX frame and 80 per CHUNK
/// frame.
pub fn expected_response_bytes(op: MeteredOp) -> u64 {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    match op {
        MeteredOp::DpfIndexRound => 16 * KB,
        MeteredOp::DpfChunkRound => 32 * KB,
        MeteredOp::DpfSiblingPass { .. } => 32 * KB,
        MeteredOp::TreeTops => 12 * MB,
        MeteredOp::OnionRegisterKeys => KB,
        MeteredOp::OnionIndexQuery => 4 * MB,
        MeteredOp::OnionChunkQuery => 2 * MB,
        MeteredOp::OnionTreeTops => 2 * MB,
        MeteredOp::OramLookup => 64 * KB,
    }
}

/// A stable key for "responses of this kind", used to remember observed
/// response sizes per connection.
pub(crate) fn op_family(op: MeteredOp) -> u32 {
    match op {
        MeteredOp::DpfIndexRound => 0x11,
        MeteredOp::DpfChunkRound => 0x21,
        MeteredOp::DpfSiblingPass { table, level } => {
            0x3300 + table_code(table) * 0x10 + u32::from(level)
        }
        MeteredOp::TreeTops => 0x34,
        MeteredOp::OnionRegisterKeys => 0x50,
        MeteredOp::OnionIndexQuery => 0x51,
        MeteredOp::OnionChunkQuery => 0x52,
        MeteredOp::OnionTreeTops => 0x54,
        MeteredOp::OramLookup => 0x61,
    }
}

fn table_code(table: TableKind) -> u32 {
    match table {
        TableKind::Index => 0,
        TableKind::Chunk => 1,
    }
}

#[cfg(test)]
mod tests;
