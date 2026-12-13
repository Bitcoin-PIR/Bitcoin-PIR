//! Grouped delta file, the output of `delta_gen_0`:
//!
//! ```text
//! [u32 LE num_scripts]
//! per script: [32B script key]
//!             [varint num_spent] { [32B txid][varint vout] }
//!             [varint num_new]   { [32B txid][varint vout][varint amount] }
//! ```
//!
//! A script key is the SHA-256 of the scriptPubKey. The file carries no key
//! width.

use pir_core::codec::{try_read_varint, write_varint};
use pir_core::params::SCRIPT_HASH_V3_SIZE;
use std::collections::HashMap;
use std::io::{self, Write};
use std::ops::Range;

/// An outpoint the range spent; it was unspent at the start height.
pub struct SpentRef {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// A UTXO the range created and left unspent at the end height.
pub struct NewUtxo {
    pub txid: [u8; 32],
    pub vout: u32,
    pub amount: u64,
}

/// What the range changed for one script.
#[derive(Default)]
pub struct ScriptDelta {
    pub spent: Vec<SpentRef>,
    pub new_utxos: Vec<NewUtxo>,
}

/// Write a grouped delta file.
///
/// Scripts go in key order and a script's outpoints in `(txid, vout)` order,
/// so the file depends on the delta alone, not on the iteration order of the
/// maps that collected it. The attested builder writes the same order.
pub fn write_grouped_delta<W: Write>(
    out: &mut W,
    deltas: HashMap<Vec<u8>, ScriptDelta>,
) -> io::Result<()> {
    let mut deltas: Vec<(Vec<u8>, ScriptDelta)> = deltas.into_iter().collect();
    deltas.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    out.write_all(&(deltas.len() as u32).to_le_bytes())?;
    let mut body = Vec::new();
    for (key, mut delta) in deltas {
        delta
            .spent
            .sort_unstable_by_key(|spent| (spent.txid, spent.vout));
        delta
            .new_utxos
            .sort_unstable_by_key(|new| (new.txid, new.vout));
        body.clear();
        body.extend_from_slice(&key);
        write_varint(delta.spent.len() as u64, &mut body);
        for spent in &delta.spent {
            body.extend_from_slice(&spent.txid);
            write_varint(spent.vout as u64, &mut body);
        }
        write_varint(delta.new_utxos.len() as u64, &mut body);
        for new in &delta.new_utxos {
            body.extend_from_slice(&new.txid);
            write_varint(new.vout as u64, &mut body);
            write_varint(new.amount, &mut body);
        }
        out.write_all(&body)?;
    }
    Ok(())
}

/// Byte ranges of one script's key and of its delta body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupedScript {
    pub key: Range<usize>,
    pub delta: Range<usize>,
}

/// Split a grouped delta file into its per-script records.
///
/// The records must fill the file exactly. Over a file whose keys are not
/// 32 bytes, the walk leaves the varint structure and ends before the file
/// does, runs past its end, or meets a malformed varint; each is an error.
pub fn parse_grouped_delta(data: &[u8]) -> Result<Vec<GroupedScript>, String> {
    let header: [u8; 4] = data
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("grouped delta file is shorter than its 4-byte header")?;
    let num_scripts = u32::from_le_bytes(header) as usize;
    let mut pos = 4usize;
    let mut scripts = Vec::new();
    for index in 0..num_scripts {
        let broken = || format!("grouped delta is malformed in script {index} of {num_scripts}");
        let key = pos..skip(data, pos, SCRIPT_HASH_V3_SIZE).ok_or_else(broken)?;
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

#[cfg(test)]
mod tests;
