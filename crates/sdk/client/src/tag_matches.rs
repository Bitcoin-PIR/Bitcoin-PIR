//! An INDEX slot holds no script key: a client takes the slot whose
//! fingerprint tag equals the tag of its script. Two slots with that tag and
//! different payloads among the bins probed for one script mean the client
//! cannot tell which is the script's.
//!
//! The query then runs as for any found script (the first match is used, so
//! the rounds on the wire are those of an unambiguous query), and the result
//! is returned unverified: `merkle_verified = false`, whatever the Merkle
//! proofs say. A database build refuses two keys with one tag
//! (`tools/db-builder/src/tag_check.rs`), so an honest database has no such
//! script.

use pir_sdk::QueryResult;

/// Tracks, over the INDEX bins probed for one script, whether two slots
/// carry its tag with different payloads.
#[derive(Clone, Debug, Default)]
pub(crate) struct TagMatches {
    first: Option<Vec<u8>>,
    ambiguous: bool,
}

impl TagMatches {
    /// Scan one probed bin: `slot_size`-byte slots, each `tag || payload`.
    /// An all-zero slot is empty. The same slot seen twice (the two cuckoo
    /// bins of a script can be one bin) is one match.
    pub(crate) fn scan(&mut self, bin: &[u8], tag: &[u8], slot_size: usize) {
        if slot_size <= tag.len() {
            return;
        }
        for slot in bin.chunks_exact(slot_size) {
            if slot[..tag.len()] != *tag || slot.iter().all(|&b| b == 0) {
                continue;
            }
            let payload = &slot[tag.len()..];
            match &self.first {
                None => self.first = Some(payload.to_vec()),
                Some(first) if first.as_slice() != payload => self.ambiguous = true,
                Some(_) => {}
            }
        }
    }

    pub(crate) fn is_ambiguous(&self) -> bool {
        self.ambiguous
    }
}

/// Return the result of an ambiguous query unverified. A found script has a
/// result already; the `None` arm keeps a caller that passes a not-found
/// slot from reading it as a verified absence.
pub(crate) fn mark_unverified(result: &mut Option<QueryResult>) {
    result
        .get_or_insert_with(QueryResult::merkle_failed)
        .merkle_verified = false;
}

#[cfg(test)]
mod tests;
