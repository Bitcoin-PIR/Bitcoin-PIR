//! Grouped delta file, the output of `delta_gen_0`:
//!
//! ```text
//! [u32 LE num_scripts]
//! per script: [script key]
//!             [varint num_spent] { [32B txid][varint vout] }
//!             [varint num_new]   { [32B txid][varint vout][varint amount] }
//! ```
//!
//! The file carries no key width: DB V2 keys are 20 bytes, DB V3 keys 32.

use pir_core::codec::try_read_varint;
use std::ops::Range;

/// Byte ranges of one script's key and of its delta body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupedScript {
    pub key: Range<usize>,
    pub delta: Range<usize>,
}

/// Split a grouped delta file into its per-script records.
///
/// The records must fill the file exactly. Read with the other schema's key
/// width, the walk leaves the varint structure and ends before the file
/// does, runs past its end, or meets a malformed varint; each is an error.
pub fn parse_grouped_delta(data: &[u8], key_len: usize) -> Result<Vec<GroupedScript>, String> {
    let header: [u8; 4] = data
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("grouped delta file is shorter than its 4-byte header")?;
    let num_scripts = u32::from_le_bytes(header) as usize;
    let mut pos = 4usize;
    let mut scripts = Vec::new();
    for index in 0..num_scripts {
        let broken = || format!("grouped delta is malformed in script {index} of {num_scripts}");
        let key = pos..skip(data, pos, key_len).ok_or_else(broken)?;
        pos = key.end;
        // Spent outpoints carry one varint (vout), new UTXOs two (vout, amount).
        for varints_per_item in [1, 2] {
            let items = varint(data, &mut pos).ok_or_else(broken)?;
            for _ in 0..items {
                pos = skip(data, pos, 32).ok_or_else(broken)?;
                for _ in 0..varints_per_item {
                    varint(data, &mut pos).ok_or_else(broken)?;
                }
            }
        }
        scripts.push(GroupedScript {
            delta: key.end..pos,
            key,
        });
    }
    if pos != data.len() {
        return Err(format!(
            "grouped delta has {} bytes left after its {num_scripts} scripts",
            data.len() - pos
        ));
    }
    Ok(scripts)
}

fn skip(data: &[u8], pos: usize, len: usize) -> Option<usize> {
    let end = pos.checked_add(len)?;
    (end <= data.len()).then_some(end)
}

fn varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let (value, consumed) = try_read_varint(&data[*pos..]).ok()?;
    *pos += consumed;
    Some(value)
}
