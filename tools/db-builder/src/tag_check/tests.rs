use super::*;

#[test]
fn finds_a_shared_tag_and_a_zero_tag() {
    assert_eq!(tag_defect(&mut []), None);
    assert_eq!(tag_defect(&mut [7]), None);
    assert_eq!(tag_defect(&mut [9, 3, 7, 1]), None);
    assert_eq!(tag_defect(&mut [9, 3, 7, 3]), Some(TagDefect::Shared(3)));
    assert_eq!(tag_defect(&mut [9, 0, 7]), Some(TagDefect::Zero));
    assert_eq!(
        tag_defect(&mut [u64::MAX, 1, u64::MAX]),
        Some(TagDefect::Shared(u64::MAX))
    );
}

#[test]
fn a_db_v2_group_is_reported_not_refused() {
    check_group_tags("test", 3, &mut [5, 5], false);
    check_group_tags("test", 3, &mut [1, 2, 3], true);
}

#[test]
#[should_panic(
    expected = "PBC group 3: two script keys share the fingerprint tag 0000000000000005"
)]
fn a_db_v3_group_with_a_shared_tag_is_refused() {
    check_group_tags("test", 3, &mut [5, 8, 5], true);
}

#[test]
#[should_panic(expected = "fingerprint tag 0 (an empty slot)")]
fn a_db_v3_group_with_a_zero_tag_is_refused() {
    check_group_tags("test", 0, &mut [5, 0], true);
}
