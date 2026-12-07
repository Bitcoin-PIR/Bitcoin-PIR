//! Operator-issued API keys (docs/CREDITS.md "API keys").
//!
//! `--api-key-file FILE` lists one key per line as `SHA256HEX LABEL`; blank
//! lines and `#` comments are ignored. A connection that presents a listed
//! key with `REQ_API_KEY`, inside the encrypted channel, is served unmetered
//! at normal priority for the rest of its life. The server keeps only the
//! hashes; `bpir-admin api-key new` mints a key and its line.

use pir_core::merkle::{sha256, Hash256, HASH_SIZE};
use std::collections::BTreeMap;
use std::path::Path;

/// Longest label a key line may carry.
const MAX_LABEL_LEN: usize = 64;

#[derive(Debug)]
pub struct ApiKeysV1 {
    labels: BTreeMap<Hash256, String>,
}

impl ApiKeysV1 {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("--api-key-file {}: {error}", path.display()))?;
        Self::parse(&text).map_err(|error| format!("--api-key-file {}: {error}", path.display()))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let mut labels = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line_no = index + 1;
            let mut fields = line.split_whitespace();
            let (Some(hash_hex), Some(label), None) = (fields.next(), fields.next(), fields.next())
            else {
                return Err(format!("line {line_no}: expected `SHA256HEX LABEL`"));
            };
            let hash = parse_hash(hash_hex)
                .ok_or_else(|| format!("line {line_no}: the hash must be 64 hex characters"))?;
            if label.len() > MAX_LABEL_LEN
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(format!(
                    "line {line_no}: the label must be 1 to {MAX_LABEL_LEN} of A-Z a-z 0-9 . _ -"
                ));
            }
            if labels.insert(hash, label.to_owned()).is_some() {
                return Err(format!("line {line_no}: this hash is already listed"));
            }
        }
        if labels.is_empty() {
            return Err("lists no keys".into());
        }
        Ok(Self { labels })
    }

    pub(crate) fn len(&self) -> usize {
        self.labels.len()
    }

    /// The label `key` is listed under, if any.
    pub fn label(&self, key: &[u8]) -> Option<&str> {
        self.labels.get(&sha256(key)).map(String::as_str)
    }
}

fn parse_hash(hex: &str) -> Option<Hash256> {
    if hex.len() != HASH_SIZE * 2 {
        return None;
    }
    let mut hash = [0u8; HASH_SIZE];
    for (byte, pair) in hash.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(hash)
}

#[cfg(test)]
mod tests;
