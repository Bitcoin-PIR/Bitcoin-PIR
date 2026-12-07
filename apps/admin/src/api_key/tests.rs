use super::*;

#[test]
fn minted_line_lists_the_sha256_of_the_key() {
    let (key, line) = mint("ci-canary").unwrap();
    assert!(key.starts_with("bpk_") && key.len() == 4 + 64);
    let (hash, label) = line.split_once(' ').unwrap();
    assert_eq!(hash, hex::encode(Sha256::digest(key.as_bytes())));
    assert_eq!(label, "ci-canary");
    assert_ne!(mint("ci-canary").unwrap().0, key);
}

#[test]
fn labels_the_server_would_refuse_are_refused_here() {
    for label in ["", "has space", "bang!", &"a".repeat(MAX_LABEL_LEN + 1)] {
        assert!(mint(label).is_err(), "{label:?}");
    }
}
