//! INDEX slots are told apart by their fingerprint tags alone: a slot holds
//! no script key, and a client takes the slot whose tag matches. Two script
//! keys of one PBC group with the same tag could therefore be served each
//! other's UTXOs, and a key whose tag is zero reads as an empty slot.
//!
//! A tag is a keyed hash under a seed derived from the anchor block, so the
//! build refuses such a group: at another anchor height the tags are
//! different.

/// What is wrong with the tags of one PBC group, if anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagDefect {
    /// Two script keys of the group share this tag.
    Shared(u64),
    /// A script key has the tag 0, the marker of an empty slot.
    Zero,
}

/// The first defect among the tags of one PBC group. Sorts `tags`.
pub fn tag_defect(tags: &mut [u64]) -> Option<TagDefect> {
    tags.sort_unstable();
    if tags.first() == Some(&0) {
        return Some(TagDefect::Zero);
    }
    tags.windows(2)
        .find(|pair| pair[0] == pair[1])
        .map(|pair| TagDefect::Shared(pair[0]))
}

/// Check the tags of the script keys of PBC group `group` of `table`.
/// Panics if two keys share a tag or a key has the tag 0.
pub fn check_group_tags(table: &str, group: usize, tags: &mut [u64]) {
    let Some(defect) = tag_defect(tags) else {
        return;
    };
    let what = match defect {
        TagDefect::Shared(tag) => {
            format!("two script keys share the fingerprint tag {tag:016x}")
        }
        TagDefect::Zero => "a script key has the fingerprint tag 0 (an empty slot)".to_string(),
    };
    panic!(
        "[{table}] PBC group {group}: {what}; a client could not tell their slots apart. \
         DB V3 tags depend on the anchor block: build at another height."
    );
}

#[cfg(test)]
mod tests;
