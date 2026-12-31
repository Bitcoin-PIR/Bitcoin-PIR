//! Client-side classification of outgoing request frames for credits
//! (docs/CREDITS.md "Metering on the server"): the mirror of the server's
//! `metered_op_for_frame`, reading only the header fields a price depends
//! on.

use pir_credit::gas::MeteredOp;

// Request opcodes, mirroring `pir_runtime_core::protocol` and
// `pir_runtime_core::onionpir`. Retired opcodes never appear here.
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

    fn trailing_db_id(&self) -> Option<u8> {
        match self.data.len() - self.pos {
            0 => Some(0),
            1 => Some(self.data[self.pos]),
            _ => None,
        }
    }
}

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
        REQ_ORAM_LOOKUP_V2 => Some((MeteredOp::OramLookup, cursor.u8()?)),
        REQ_REGISTER_KEYS => {
            skip_u32_items(&mut cursor, 2)?;
            Some((MeteredOp::OnionRegisterKeys, cursor.trailing_db_id()?))
        }
        REQ_ONIONPIR_INDEX_QUERY | REQ_ONIONPIR_CHUNK_QUERY => {
            cursor.u16()?;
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

/// Response bytes a client pre-funds for `op` before sending it.
pub fn expected_response_bytes(op: MeteredOp) -> u64 {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    match op {
        MeteredOp::OnionRegisterKeys => KB,
        MeteredOp::OnionIndexQuery => 4 * MB,
        MeteredOp::OnionChunkQuery => 2 * MB,
        MeteredOp::OnionTreeTops => 2 * MB,
        MeteredOp::OramLookup => 64 * KB,
    }
}

/// A stable key for "responses of this kind".
pub(crate) fn op_family(op: MeteredOp) -> u32 {
    match op {
        MeteredOp::OnionRegisterKeys => 0x50,
        MeteredOp::OnionIndexQuery => 0x51,
        MeteredOp::OnionChunkQuery => 0x52,
        MeteredOp::OnionTreeTops => 0x54,
        MeteredOp::OramLookup => 0x61,
    }
}

#[cfg(test)]
mod tests;
